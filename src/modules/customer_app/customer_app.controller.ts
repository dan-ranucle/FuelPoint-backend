import prisma from '../../utils/prisma';
import { Request, Response, NextFunction } from 'express';
import { generateTokens } from '../../utils/jwt';
import crypto from 'crypto';
import { generateNextCustomerId, formatCustomerId, formatTransactionId } from '../../utils/idGenerator';
import { checkStationGeofence } from '../../utils/geofence';
import { notifyAdmins } from '../notification/notification.service';
import { AuthRequest } from '../../middlewares/auth.middleware';


// In-memory store for OTPs (For production, consider using Redis)
const otpStore = new Map<string, { otp: string; expiresAt: number }>();

// Helper to format customer profile with custom display ID (cust001)
const formatCustomerProfile = (profile: any) => {
  if (!profile) return profile;
  const customId = profile.customId || formatCustomerId(1);
  return {
    ...profile,
    customId,
    displayId: customId,
    customerId: customId,
    customerCode: customId
  };
};

// Helper to format transactions: exclude fuel qty (litres) and include customId (TXN00001), discount fields, fuelTotal & groupName
const formatTransactions = (txs: any[], defaultGroupName?: string) =>
  txs.map(({ litres, customer, worker, ...tx }, idx) => {
    const customId = tx.customId || formatTransactionId(txs.length - idx);
    const customerCustomId = customer?.customId || formatCustomerId(1);
    const workerCustomId = worker?.customId || 'Nayra001';
    return {
      ...tx,
      customId,
      displayId: customId,
      transactionId: customId,
      transactionCode: customId,
      customerId: customerCustomId,
      workerId: workerCustomId,
      workerName: worker?.fullName || tx.workerName || 'Nayra Singh',
      groupName: customer?.group?.name || defaultGroupName || 'Standard Group',
      fuelType: tx.fuelType,
      paymentMode: tx.paymentMode ?? null,
      discountPercent: tx.discountPercent || 0,
      discountPercentage: tx.discountPercent || 0,
      fuelTotal: tx.amount,
      originalAmount: tx.amount
    };
  });

// 0. Register Customer
export const register = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { mobile, email, fullName, vehicle } = req.body;

    const cleanMobile = String(mobile || '').trim();
    const cleanName = String(fullName || '').trim();
    const cleanEmail = email && typeof email === 'string' && email.trim() ? email.trim() : null;

    if (!cleanMobile || !cleanName) {
      return res.status(400).json({ success: false, message: 'Mobile and Full Name are required.' });
    }

    const without91 =
      cleanMobile.startsWith('91') && cleanMobile.length > 10 ? cleanMobile.slice(2) : cleanMobile;
    const with91 = cleanMobile.startsWith('91') ? cleanMobile : `91${cleanMobile}`;

    // Check if user already exists (only match email if actually provided)
    const existingUser = await prisma.user.findFirst({
      where: {
        OR: [
          { mobile: cleanMobile },
          { mobile: without91 },
          { mobile: with91 },
          ...(cleanEmail ? [{ email: cleanEmail }] : []),
        ]
      }
    });

    if (existingUser) {
      return res.status(400).json({ success: false, message: 'A user with this mobile number or email already exists.' });
    }

    // Get default group for new customers
    const defaultGroup = await prisma.group.findFirst({
      where: { isDefault: true, isDeleted: false }
    });

    const customId = await generateNextCustomerId(prisma);

    // Create User and CustomerProfile
    const user = await prisma.user.create({
      data: {
        mobile: cleanMobile,
        email: cleanEmail,
        role: 'CUSTOMER',
        status: 'ACTIVE',
        customerProfile: {
          create: {
            customId,
            fullName: cleanName,
            vehicle: vehicle || null,
            groupId: defaultGroup?.id
          } as any
        }
      },
      include: { customerProfile: true }
    });

    // Create admin notification and dispatch push to active admin devices (non-blocking)
    await notifyAdmins({
      type: 'registration',
      title: 'New Customer Registered',
      message: `${cleanName} (${cleanMobile}) has registered on the app.`,
      data: { customerId: (user as any).customerProfile?.id || user.id },
    }).catch((err) => console.error('[Notification] Admin registration notify failed:', err));

    // Generate tokens for auto-login after registration
    const { accessToken, refreshToken } = generateTokens(user.id, user.role);

    res.status(201).json({
      success: true,
      message: 'Registration successful',
      data: {
        token: accessToken,
        refreshToken,
        customer: {
          ...formatCustomerProfile((user as any).customerProfile),
          mobile: user.mobile,
          email: user.email
        }
      }
    });
  } catch (error) {
    next(error);
  }
};

// Middleware to ensure currently authenticated customer is still ACTIVE and not deleted
export const activeCustomerMiddleware = async (req: AuthRequest, res: Response, next: NextFunction) => {
  try {
    const userId = req.user?.userId;
    if (!userId) {
      return res.status(401).json({ success: false, message: 'Unauthorized' });
    }
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: {
        status: true,
        customerProfile: { select: { isDeleted: true } },
      },
    });
    if (!user || user.customerProfile?.isDeleted || user.status !== 'ACTIVE') {
      return res.status(401).json({
        success: false,
        code: 'ACCOUNT_INACTIVE',
        message: 'Your account is inactive. Please contact the administrator.',
      });
    }
    next();
  } catch (error) {
    next(error);
  }
};

// Helper: find customer by exact mobile first, falling back to 91-stripped / 91-prefixed variants
const findCustomerUserByMobile = async (rawMobile: string) => {
  const cleanMobile = String(rawMobile || '').trim();
  const without91 =
    cleanMobile.startsWith('91') && cleanMobile.length > 10 ? cleanMobile.slice(2) : cleanMobile;
  const with91 = cleanMobile.startsWith('91') ? cleanMobile : `91${cleanMobile}`;

  const exact = await prisma.user.findFirst({
    where: { role: 'CUSTOMER', mobile: cleanMobile },
    include: { customerProfile: { include: { group: true } } },
  });
  if (exact && !exact.customerProfile?.isDeleted) {
    return exact;
  }

  const variants = Array.from(new Set([without91, with91].filter((m) => m && m !== cleanMobile)));
  if (variants.length > 0) {
    const variantMatch = await prisma.user.findFirst({
      where: {
        role: 'CUSTOMER',
        mobile: { in: variants },
        customerProfile: { isDeleted: false },
      },
      include: { customerProfile: { include: { group: true } } },
    });
    if (variantMatch) {
      return variantMatch;
    }
  }

  return exact;
};

// 1. Request OTP (Only existing ACTIVE CUSTOMER users)
export const requestOtp = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { mobile } = req.body;
    console.log(`\n[requestOtp] Incoming request for mobile: ${mobile}`);

    const cleanMobile = String(mobile || '').trim();
    const user = await findCustomerUserByMobile(cleanMobile);

    if (!user || user.customerProfile?.isDeleted) {
      console.warn(`[requestOtp] Customer not found for: ${cleanMobile}`);
      return res.status(404).json({ success: false, message: 'Customer not found. Please register first.' });
    }

    if (user.status !== 'ACTIVE') {
      const msg =
        user.status === 'PENDING'
          ? 'Account is pending approval.'
          : 'Your account is inactive. Please contact the administrator.';
      return res.status(403).json({ success: false, code: 'ACCOUNT_INACTIVE', message: msg });
    }

    // Generate a 4-digit OTP
    const otp = Math.floor(1000 + Math.random() * 9000).toString();

    // Store OTP in memory for both forms so verification succeeds
    otpStore.set(cleanMobile, { otp, expiresAt: Date.now() + 5 * 60 * 1000 });
    otpStore.set(user.mobile || cleanMobile, { otp, expiresAt: Date.now() + 5 * 60 * 1000 });

    // Mock sending message by printing to console
    console.log(`\n📲 [SMS MOCK] Sending OTP to Customer ${cleanMobile} (User: ${user.mobile}): ${otp}\n`);

    res.status(200).json({
      success: true,
      message: 'OTP sent successfully to registered mobile number.',
      otp: otp
    });
  } catch (error) {
    console.error('[requestOtp] Error:', error);
    next(error);
  }
};

// 2. Verify OTP and Login
export const verifyOtpAndLogin = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { mobile, otp } = req.body;
    const cleanMobile = String(mobile || '').trim();
    const without91 = cleanMobile.startsWith('91') && cleanMobile.length > 10 ? cleanMobile.slice(2) : cleanMobile;
    const with91 = cleanMobile.startsWith('91') ? cleanMobile : `91${cleanMobile}`;

    const record = otpStore.get(cleanMobile) || otpStore.get(without91) || otpStore.get(with91);

    if (!record) {
      return res.status(400).json({ success: false, message: 'No OTP requested for this mobile number.' });
    }

    if (Date.now() > record.expiresAt) {
      otpStore.delete(cleanMobile);
      return res.status(400).json({ success: false, message: 'OTP has expired.' });
    }

    if (record.otp !== otp) {
      return res.status(400).json({ success: false, message: 'Invalid OTP.' });
    }

    // OTP verified successfully, clear it
    otpStore.delete(cleanMobile);
    otpStore.delete(without91);
    otpStore.delete(with91);

    const user = await findCustomerUserByMobile(cleanMobile);

    if (!user || user.customerProfile?.isDeleted) {
      return res.status(404).json({ success: false, message: 'Customer not found.' });
    }

    if (user.status !== 'ACTIVE') {
      const msg =
        user.status === 'PENDING'
          ? 'Account is pending approval.'
          : 'Your account is inactive. Please contact the administrator.';
      return res.status(403).json({ success: false, code: 'ACCOUNT_INACTIVE', message: msg });
    }

    const { accessToken, refreshToken } = generateTokens(user.id, user.role);

    res.status(200).json({
      success: true,
      message: 'Login successful',
      data: {
        token: accessToken,
        refreshToken,
        customer: {
          ...formatCustomerProfile(user.customerProfile),
          mobile: user.mobile,
          email: user.email
        }
      }
    });
  } catch (error) {
    next(error);
  }
};

// 3. Get Profile (Now includes all Dashboard Stats for Home Screen!)
export const getProfile = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;

    const user = await prisma.user.findUnique({
      where: { id: userId },
      include: {
        customerProfile: {
          include: {
            group: true,
            transactions: {
              where: { status: 'COMPLETED' },
              orderBy: { createdAt: 'desc' }
            }
          }
        }
      }
    });

    if (!user) {
      return res.status(404).json({ success: false, message: 'User not found' });
    }

    const profile = user.customerProfile!;

    // Calculate dates for filters
    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    const startOfMonth = new Date(now.getFullYear(), now.getMonth(), 1);
    const startOfYear = new Date(now.getFullYear(), 0, 1);

    // Helper to calculate stats from an array of transactions
    const calcStats = (txs: any[]) => ({
      visits: txs.length,
      spent: txs.reduce((acc, tx) => acc + tx.finalAmount, 0),
      discountPercent: txs.length > 0 ? Math.round((txs.reduce((acc, tx) => acc + (tx.discountPercent || 0), 0) / txs.length) * 100) / 100 : 0
    });

    const todayTxs = profile.transactions.filter(t => new Date(t.createdAt) >= today);
    const monthTxs = profile.transactions.filter(t => new Date(t.createdAt) >= startOfMonth);
    const yearTxs = profile.transactions.filter(t => new Date(t.createdAt) >= startOfYear);

    const cleanTransactions = formatTransactions(profile.transactions, profile.group?.name);

    res.status(200).json({
      success: true,
      data: {
        ...formatCustomerProfile(profile),
        transactions: cleanTransactions,
        mobile: user.mobile,
        email: user.email,
        stats: {
          today: calcStats(todayTxs),
          thisMonth: calcStats(monthTxs),
          thisYear: calcStats(yearTxs),
          allTime: calcStats(profile.transactions)
        }
      }
    });
  } catch (error) {
    next(error);
  }
};

// 3. Generate QR
export const generateQR = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const { stationId, latitude, longitude, lat, lng } = req.body;

    const profile = await prisma.customerProfile.findUnique({ where: { userId } });
    if (!profile) return res.status(404).json({ success: false, message: 'Profile not found' });

    // 1. Resolve Fuel Station
    let station = null;
    if (stationId) {
      station = await prisma.station.findUnique({ where: { id: stationId } });
    }
    if (!station) {
      station = await prisma.station.findFirst({ where: { active: true } });
    }

    if (!station) {
      return res.status(404).json({ success: false, message: 'Fuel station not found' });
    }

    // 2. Validate location and check station geofence radius
    const userLat = Number(latitude ?? lat);
    const userLng = Number(longitude ?? lng);
    const radiusMeters = station.radiusMeters || 150;
    const isInvalidCoords = isNaN(userLat) || isNaN(userLng) || (userLat === 0 && userLng === 0);

    const geofence = !isInvalidCoords
      ? checkStationGeofence(userLat, userLng, station.latitude, station.longitude, radiusMeters)
      : { isInside: false, distanceMeters: 0 };

    if (!geofence.isInside) {
      return res.status(400).json({
        success: false,
        message: 'You are not at the petrol pump premises!',
        distanceMeters: geofence.distanceMeters,
        radiusMeters
      });
    }

    // 4. Generate QR code if within premises
    const token = crypto.randomBytes(16).toString('hex');
    const expiresAt = new Date(Date.now() + 60 * 1000);

    const qrSession = await prisma.qRSession.create({
      data: {
        token,
        customerId: profile.id,
        stationId: station.id,
        expiresAt,
        status: 'ACTIVE'
      }
    });

    res.status(200).json({
      success: true,
      data: {
        token: qrSession.token,
        qrValue: `fuel://customer/${qrSession.token}`,
        expiresAt: qrSession.expiresAt.getTime(),
        expiresIn: 60 // Provide direct seconds to avoid clock sync issues
      }
    });
  } catch (error) {
    next(error);
  }
};

// 4. Get QR Status
export const getQRStatus = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const token = req.params.token as string;
    const qrSession = await prisma.qRSession.findUnique({
      where: { token }
    });

    if (!qrSession) {
      return res.status(404).json({ success: false, message: 'QR not found' });
    }

    let status = qrSession.status;
    if (status === 'ACTIVE' && new Date() > qrSession.expiresAt) {
      status = 'EXPIRED';
      await prisma.qRSession.update({
        where: { id: qrSession.id },
        data: { status: 'EXPIRED' }
      });
    }

    res.status(200).json({
      success: true,
      data: {
        status,
        expiresAt: qrSession.expiresAt.getTime()
      }
    });
  } catch (error) {
    next(error);
  }
};

// 5. Get Stations
export const getStations = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const stations = await prisma.station.findMany({
      where: { active: true }
    });
    res.status(200).json({ success: true, data: stations });
  } catch (error) {
    next(error);
  }
};

// 6. Unified Dashboard Data
export const getDashboardData = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const profile = await prisma.customerProfile.findUnique({ where: { userId }, include: { group: true } });
    if (!profile) return res.status(404).json({ success: false, message: 'Profile not found.' });

    const period = req.query.period as string || 'today';

    let startDate = new Date();
    if (period === 'today') {
      startDate.setHours(0, 0, 0, 0);
    } else if (period === 'month') {
      startDate = new Date(startDate.getFullYear(), startDate.getMonth(), 1);
    } else if (period === 'year') {
      startDate = new Date(startDate.getFullYear(), 0, 1);
    } else {
      startDate.setHours(0, 0, 0, 0);
    }

    const stats = await prisma.transaction.aggregate({
      where: {
        customerId: profile.id,
        createdAt: { gte: startDate },
        status: 'COMPLETED'
      },
      _count: { id: true },
      _sum: { amount: true, discountAmount: true, finalAmount: true, litres: true }
    });

    const transactions = await prisma.transaction.findMany({
      where: {
        customerId: profile.id,
        createdAt: { gte: startDate },
        status: 'COMPLETED'
      },
      orderBy: { createdAt: 'desc' },
      include: { station: true, worker: { select: { fullName: true } } }
    });



    const avgDiscount = transactions.length > 0
      ? Math.round((transactions.reduce((acc, tx) => acc + (tx.discountPercent || 0), 0) / transactions.length) * 100) / 100
      : 0;

    res.status(200).json({
      success: true,
      data: {
        summary: {
          transactionCount: stats._count.id,
          totalSpent: stats._sum.finalAmount || 0,
          totalDiscountAmount: stats._sum.discountAmount || 0,
          discountPercent: avgDiscount,
          totalFinalAmount: stats._sum.finalAmount || 0
        },
        transactions: formatTransactions(transactions, profile?.group?.name)
      }
    });
  } catch (error) {
    next(error);
  }
};

// 7. Get Today Transactions
export const getTodayTransactions = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const profile = await prisma.customerProfile.findUnique({ where: { userId }, include: { group: true } });
    if (!profile) return res.status(404).json({ success: false, message: 'Profile not found.' });

    const today = new Date();
    today.setHours(0, 0, 0, 0);

    const stats = await prisma.transaction.aggregate({
      where: {
        customerId: profile.id,
        createdAt: { gte: today },
        status: 'COMPLETED'
      },
      _count: { id: true },
      _sum: { amount: true, discountAmount: true, finalAmount: true, litres: true }
    });

    const transactions = await prisma.transaction.findMany({
      where: {
        customerId: profile.id,
        createdAt: { gte: today },
        status: 'COMPLETED'
      },
      orderBy: { createdAt: 'desc' },
      include: { station: true, worker: { select: { fullName: true } } }
    });

    const avgDiscount = transactions.length > 0
      ? Math.round((transactions.reduce((acc, tx) => acc + (tx.discountPercent || 0), 0) / transactions.length) * 100) / 100
      : 0;

    res.status(200).json({
      success: true,
      data: {
        summary: {
          transactionCount: stats._count.id,
          totalSpent: stats._sum.finalAmount || 0,
          totalDiscountAmount: stats._sum.discountAmount || 0,
          discountPercent: avgDiscount,
          totalFinalAmount: stats._sum.finalAmount || 0
        },
        transactions: formatTransactions(transactions, profile?.group?.name)
      }
    });
  } catch (error) {
    next(error);
  }
};

// 8. View Monthly Summary
export const getMonthlySummary = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const profile = await prisma.customerProfile.findUnique({ where: { userId }, include: { group: true } });
    if (!profile) return res.status(404).json({ success: false, message: 'Profile not found.' });

    const now = new Date();
    const startOfMonth = new Date(now.getFullYear(), now.getMonth(), 1);

    const stats = await prisma.transaction.aggregate({
      where: {
        customerId: profile.id,
        createdAt: { gte: startOfMonth },
        status: 'COMPLETED'
      },
      _count: { id: true },
      _sum: { amount: true, discountAmount: true, finalAmount: true, litres: true }
    });

    const transactions = await prisma.transaction.findMany({
      where: {
        customerId: profile.id,
        createdAt: { gte: startOfMonth },
        status: 'COMPLETED'
      },
      orderBy: { createdAt: 'desc' },
      include: { station: true, worker: { select: { fullName: true } } }
    });

    const avgDiscount = transactions.length > 0
      ? Math.round((transactions.reduce((acc, tx) => acc + (tx.discountPercent || 0), 0) / transactions.length) * 100) / 100
      : 0;

    res.status(200).json({
      success: true,
      data: {
        transactionCount: stats._count.id,
        totalSpent: stats._sum.finalAmount || 0,
        totalDiscountAmount: stats._sum.discountAmount || 0,
        discountPercent: avgDiscount,
        totalFinalAmount: stats._sum.finalAmount || 0,
        transactions: formatTransactions(transactions, profile?.group?.name)
      }
    });
  } catch (error) {
    next(error);
  }
};

// 9. View Yearly Summary
export const getYearlySummary = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const profile = await prisma.customerProfile.findUnique({ where: { userId }, include: { group: true } });
    if (!profile) return res.status(404).json({ success: false, message: 'Profile not found.' });

    const now = new Date();
    const startOfYear = new Date(now.getFullYear(), 0, 1);

    const stats = await prisma.transaction.aggregate({
      where: {
        customerId: profile.id,
        createdAt: { gte: startOfYear },
        status: 'COMPLETED'
      },
      _count: { id: true },
      _sum: { amount: true, discountAmount: true, finalAmount: true, litres: true }
    });

    const transactions = await prisma.transaction.findMany({
      where: {
        customerId: profile.id,
        createdAt: { gte: startOfYear },
        status: 'COMPLETED'
      },
      orderBy: { createdAt: 'desc' },
      include: { station: true, worker: { select: { fullName: true } } }
    });

    const avgDiscount = transactions.length > 0
      ? Math.round((transactions.reduce((acc, tx) => acc + (tx.discountPercent || 0), 0) / transactions.length) * 100) / 100
      : 0;

    res.status(200).json({
      success: true,
      data: {
        transactionCount: stats._count.id,
        totalSpent: stats._sum.finalAmount || 0,
        totalDiscountAmount: stats._sum.discountAmount || 0,
        discountPercent: avgDiscount,
        totalFinalAmount: stats._sum.finalAmount || 0,
        transactions: formatTransactions(transactions, profile?.group?.name)
      }
    });
  } catch (error) {
    next(error);
  }
};

// 10. Get All Transactions (with filters)
export const getTransactions = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const profile = await prisma.customerProfile.findUnique({ where: { userId }, include: { group: true } });
    if (!profile) return res.status(404).json({ success: false, message: 'Profile not found.' });

    const filterType = req.query.filterType as string || 'TODAY';

    let whereClause: any = {
      customerId: profile.id,
      status: 'COMPLETED'
    };

    if (filterType === 'TODAY') {
      let startDate = new Date();
      startDate.setHours(0, 0, 0, 0);
      whereClause.createdAt = { gte: startDate };
    } else if (filterType === 'THIS_MONTH') {
      let startDate = new Date();
      startDate = new Date(startDate.getFullYear(), startDate.getMonth(), 1);
      whereClause.createdAt = { gte: startDate };
    } else if (filterType === 'THIS_YEAR') {
      let startDate = new Date();
      startDate = new Date(startDate.getFullYear(), 0, 1);
      whereClause.createdAt = { gte: startDate };
    }

    const transactions = await prisma.transaction.findMany({
      where: whereClause,
      orderBy: { createdAt: 'desc' },
      include: { station: true, worker: { select: { fullName: true } } }
    });

    res.status(200).json({
      success: true,
      data: { transactions: formatTransactions(transactions, profile?.group?.name) }
    });
  } catch (error) {
    next(error);
  }
};

// 11. Get Single Transaction Details
export const getTransactionById = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const transactionId = String(req.params.id);

    const profile = await prisma.customerProfile.findUnique({ where: { userId }, include: { group: true } });
    if (!profile) return res.status(404).json({ success: false, message: 'Profile not found.' });

    const transaction = await prisma.transaction.findFirst({
      where: {
        OR: [
          { id: transactionId },
          { customId: transactionId }
        ],
        customerId: profile.id
      },
      include: {
        station: { select: { name: true, latitude: true, longitude: true } },
        worker: { select: { fullName: true, customId: true } },
        customer: { select: { id: true, customId: true, fullName: true } }
      }
    });

    if (!transaction) {
      return res.status(404).json({ success: false, message: 'Transaction not found.' });
    }

    const txCustomId = transaction.customId || formatTransactionId(1);
    const custCustomId = profile.customId || profile.id || formatCustomerId(1);
    const wrkCustomId = transaction.worker?.customId || 'WRK001';

    res.status(200).json({
      success: true,
      data: {
        ...transaction,
        customId: txCustomId,
        displayId: txCustomId,
        transactionId: txCustomId,
        transactionCode: txCustomId,
        receiptNo: txCustomId,
        customerId: custCustomId,
        customerCustomId: custCustomId,
        customerDisplayId: custCustomId,
        customerCode: custCustomId,
        customerName: profile.fullName,
        customer: {
          id: profile.id,
          uuid: profile.id,
          customId: custCustomId,
          customerId: custCustomId,
          displayId: custCustomId,
          fullName: profile.fullName
        },
        workerId: wrkCustomId,
        workerName: transaction.worker?.fullName || 'Worker',
        groupName: profile.group?.name || 'Standard Group',
        fuelType: transaction.fuelType,
        paymentMode: transaction.paymentMode,
        discountPercent: transaction.discountPercent || 0,
        discountPercentage: transaction.discountPercent || 0,
        fuelTotal: transaction.amount,
        originalAmount: transaction.amount
      }
    });
  } catch (error) {
    console.error('[getTransactionById] Error:', error);
    next(error);
  }
};

// 6. Notifications
export const getNotifications = async (req: any, res: Response, next: NextFunction) => {
  try {
    const userId = req.user?.userId;
    if (!userId) return res.status(401).json({ success: false, message: 'Unauthorized' });

    const notifications = await prisma.notification.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      take: 50
    });

    res.status(200).json({ success: true, data: notifications });
  } catch (error) {
    console.error('[getNotifications] Error:', error);
    next(error);
  }
};

export const markNotificationRead = async (req: any, res: Response, next: NextFunction) => {
  try {
    const userId = req.user?.userId;
    const { id } = req.params;

    if (!userId) return res.status(401).json({ success: false, message: 'Unauthorized' });

    const notif = await prisma.notification.findUnique({ where: { id } });
    if (!notif) return res.status(404).json({ success: false, message: 'Notification not found' });
    if (notif.userId !== userId) return res.status(403).json({ success: false, message: 'Forbidden' });

    const updated = await prisma.notification.update({
      where: { id },
      data: { read: true }
    });

    res.status(200).json({ success: true, data: updated });
  } catch (error) {
    console.error('[markNotificationRead] Error:', error);
    next(error);
  }
};

export const markAllNotificationsRead = async (req: any, res: Response, next: NextFunction) => {
  try {
    const userId = req.user?.userId;
    if (!userId) return res.status(401).json({ success: false, message: 'Unauthorized' });

    await prisma.notification.updateMany({
      where: { userId, read: false },
      data: { read: true }
    });

    res.status(200).json({ success: true, message: 'All notifications marked as read' });
  } catch (error) {
    console.error('[markAllNotificationsRead] Error:', error);
    next(error);
  }
};
