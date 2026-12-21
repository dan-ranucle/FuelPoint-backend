import prisma from '../../utils/prisma';
import { Request, Response, NextFunction } from 'express';
import { FuelType, PaymentMode } from '@prisma/client';

import { generateTokens } from '../../utils/jwt';
import bcrypt from 'bcrypt';
import { generateNextTransactionId } from '../../utils/idGenerator';
import { AppType } from '@prisma/client';
import { sendNotificationToUser } from '../notification/notification.service';



export const login = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { identifier, password } = req.body;
    
    const user = await prisma.user.findFirst({
      where: {
        OR: [{ email: identifier }, { mobile: identifier }],
        role: 'WORKER'
      },
      include: { workerProfile: true }
    });

    if (!user || !user.password || user.workerProfile?.isDeleted) {
      return res.status(401).json({ success: false, message: 'Invalid credentials' });
    }

    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ success: false, message: 'Invalid credentials' });
    }

    if (user.status !== 'ACTIVE') {
      const msg =
        user.status === 'SUSPENDED'
          ? 'Your account has been suspended. Please contact the administrator.'
          : user.status === 'PENDING'
            ? 'Your account is pending approval. Please contact the administrator.'
            : 'Your account is inactive. Please contact the administrator.';
      return res.status(403).json({ success: false, code: 'ACCOUNT_INACTIVE', message: msg });
    }

    const { accessToken, refreshToken } = generateTokens(user.id, user.role);

    res.status(200).json({
      success: true,
      data: {
        token: accessToken,
        user: user.workerProfile
      }
    });
  } catch (error) {
    next(error);
  }
};

export const getProfile = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const user = await prisma.user.findUnique({
      where: { id: userId },
      include: { workerProfile: true }
    });

    res.status(200).json({ success: true, data: user?.workerProfile });
  } catch (error) {
    next(error);
  }
};

export const scanQR = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const { qrToken } = req.body;
    
    const qrSession = await prisma.qRSession.findUnique({
      where: { token: qrToken },
      include: { 
        customer: {
          include: { group: true }
        }
      }
    });

    if (!qrSession) {
      return res.status(400).json({ success: false, message: 'Invalid QR' });
    }

    if (qrSession.status !== 'ACTIVE' || qrSession.expiresAt < new Date()) {
      return res.status(400).json({ success: false, message: 'QR_EXPIRED' });
    }

    await prisma.qRSession.update({
      where: { id: qrSession.id },
      data: { status: 'SCANNED' }
    });

    res.status(200).json({
      success: true,
      data: {
        valid: true,
        qrSessionId: qrSession.id,
        customer: {
          customerId: qrSession.customer.id,
          fullName: qrSession.customer.fullName,
          group: qrSession.customer.group
        },
        discountPercentage: qrSession.customer.group?.discountPercent || 0,
        expiresAt: new Date(Date.now() + 5 * 60000).toISOString()
      }
    });
  } catch (error) {
    next(error);
  }
};

export const redeemTransaction = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const { qrSessionId, customerId, fuelAmount, fuelType, paymentMode, petrolPumpId, idempotencyKey } = req.body;

    if (idempotencyKey) {
      const existingTx = await prisma.transaction.findFirst({
        where: { idempotencyKey }
      });
      if (existingTx) {
        return res.status(200).json({ success: true, data: { transaction: existingTx } });
      }
    }

    const worker = await prisma.workerProfile.findUnique({ where: { userId } });
    const qrSession = await prisma.qRSession.findUnique({ where: { id: qrSessionId } });
    const customer = await prisma.customerProfile.findUnique({ where: { id: customerId }, include: { group: true } });

    if (!worker || !qrSession || !customer) {
      return res.status(400).json({ success: false, message: 'Invalid reference data' });
    }

    if (qrSession.status === 'COMPLETED') {
      return res.status(400).json({ success: false, message: 'QR_ALREADY_USED' });
    }

    const rawFuelType = fuelType ?? req.body.fuel_type ?? req.body.fuel;
    let formattedFuelType: FuelType = FuelType.Petrol;
    if (rawFuelType !== undefined && rawFuelType !== null && String(rawFuelType).trim() !== '') {
      const normFuel = String(rawFuelType).trim().toLowerCase();
      if (normFuel === 'petrol') formattedFuelType = FuelType.Petrol;
      else if (normFuel === 'diesel') formattedFuelType = FuelType.Diesel;
      else if (normFuel === 'cng') formattedFuelType = FuelType.CNG;
      else {
        return res.status(400).json({ success: false, message: 'Invalid fuel type. Allowed values: Petrol, Diesel, CNG.' });
      }
    }

    const rawPaymentMode =
      paymentMode ??
      req.body.payment_mode ??
      req.body.paymentMethod ??
      req.body.payment_method ??
      req.body.paymentType ??
      req.body.payment_type ??
      req.body.mode;
    let formattedPaymentMode: PaymentMode = PaymentMode.Cash;
    if (rawPaymentMode !== undefined && rawPaymentMode !== null && String(rawPaymentMode).trim() !== '') {
      const normMode = String(rawPaymentMode).trim().toLowerCase();
      if (normMode === 'cash') formattedPaymentMode = PaymentMode.Cash;
      else if (normMode === 'upi') formattedPaymentMode = PaymentMode.UPI;
      else if (normMode === 'card') formattedPaymentMode = PaymentMode.Card;
      else {
        return res.status(400).json({ success: false, message: 'Invalid payment mode. Allowed values: Cash, UPI, Card.' });
      }
    }

    const discountPercent = customer.group?.discountPercent || 0;
    const discountAmount = (fuelAmount * discountPercent) / 100;
    const finalAmount = fuelAmount - discountAmount;
    const litres = fuelAmount / 100;

    const customId = await generateNextTransactionId(prisma);
    const transaction = await prisma.$transaction(async (tx) => {
      const newTx = await tx.transaction.create({
        data: {
          customId,
          customerId: customer.id,
          workerId: worker.id,
          stationId: petrolPumpId || worker.stationId || 'default-station',
          fuelType: formattedFuelType,
          paymentMode: formattedPaymentMode,
          amount: fuelAmount,
          discountPercent,
          discountAmount,
          finalAmount,
          litres,
          idempotencyKey
        } as any
      });

      await tx.qRSession.update({
        where: { id: qrSession.id },
        data: { status: 'COMPLETED', consumedAt: new Date() }
      });

      await tx.workerProfile.update({
        where: { id: worker.id },
        data: { scans: { increment: 1 } }
      });

      const txCustomId = (newTx as any).customId || customId;

      return {
        ...newTx,
        customId: txCustomId,
        displayId: txCustomId,
        transactionCode: txCustomId
      };
    });

    if (customer.userId) {
      void sendNotificationToUser({
        userId: customer.userId,
        type: 'TRANSACTION_COMPLETED',
        title: 'Fuel Discount Applied',
        message: `Saved ₹${discountAmount.toFixed(2)} on your ₹${fuelAmount.toFixed(2)} fueling. Final payable: ₹${finalAmount.toFixed(2)}.`,
        data: { transactionId: transaction.id, customId: transaction.customId },
        actionType: 'VIEW_TRANSACTION',
        appTypes: [AppType.CUSTOMER],
      }).catch((err) => console.error('[Notification] Transaction push failed:', err));
    }

    res.status(200).json({
      success: true,
      data: { transaction }
    });
  } catch (error) {
    next(error);
  }
};

export const cancelTransaction = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const id = req.params.id as string;
    const transaction = await prisma.transaction.update({
      where: { id },
      data: { status: 'CANCELLED' }
    });
    res.status(200).json({ success: true, data: transaction });
  } catch (error) {
    next(error);
  }
};

export const getTransactions = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const worker = await prisma.workerProfile.findUnique({ where: { userId } });
    if (!worker) return res.status(404).json({ success: false, message: 'Worker not found' });

    const search = ((req.query.search || req.query.query || req.query.searchQuery || '') as string).trim();
    const filterType = (req.query.filterType as string || 'ALL').toUpperCase();
    const limit = parseInt(req.query.limit as string) || 50;

    let whereClause: any = { workerId: worker.id };

    if (filterType === 'TODAY') {
      let startDate = new Date();
      startDate.setHours(0, 0, 0, 0);
      whereClause.createdAt = { gte: startDate };
    } else if (filterType === 'THIS_MONTH') {
      let startDate = new Date();
      startDate = new Date(startDate.getFullYear(), startDate.getMonth(), 1);
      whereClause.createdAt = { gte: startDate };
    }

    // Only filter if search query has at least 2 characters to prevent single-char API hits
    if (search && search.length >= 2) {
      whereClause.OR = [
        { id: { contains: search, mode: 'insensitive' } },
        { customId: { contains: search, mode: 'insensitive' } },
        { customer: { fullName: { contains: search, mode: 'insensitive' } } },
        { customer: { customId: { contains: search, mode: 'insensitive' } } }
      ];
    }

    const transactions = await prisma.transaction.findMany({
      where: whereClause,
      orderBy: { createdAt: 'desc' },
      take: limit,
      include: { customer: true }
    });

    const formatted = transactions.map(tx => {
      const txCustomId = (tx as any).customId || tx.id;
      const custCustomId = (tx.customer as any)?.customId || tx.customerId;
      return {
        ...tx,
        customId: txCustomId,
        displayId: txCustomId,
        transactionId: txCustomId,
        transactionCode: txCustomId,
        customerId: custCustomId,
        customerCode: custCustomId
      };
    });

    res.status(200).json({ success: true, data: formatted });
  } catch (error) {
    next(error);
  }
};

export const getTodaySummary = async (req: Request, res: Response, next: NextFunction) => {
  try {
    const userId = (req as any).user.userId;
    const worker = await prisma.workerProfile.findUnique({ where: { userId } });
    if (!worker) return res.status(404).json({ success: false, message: 'Worker not found' });

    const today = new Date();
    today.setHours(0, 0, 0, 0);

    const stats = await prisma.transaction.aggregate({
      where: {
        workerId: worker.id,
        createdAt: { gte: today },
        status: 'COMPLETED'
      },
      _count: { id: true },
      _sum: { amount: true, discountAmount: true, finalAmount: true }
    });

    res.status(200).json({
      success: true,
      data: {
        transactionCount: stats._count.id,
        totalFuelAmount: stats._sum.amount || 0,
        totalDiscountAmount: stats._sum.discountAmount || 0,
        totalFinalAmount: stats._sum.finalAmount || 0
      }
    });
  } catch (error) {
    next(error);
  }
};
