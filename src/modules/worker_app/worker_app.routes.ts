import { Router } from 'express';
import {
  activeWorkerMiddleware,
  requestOtp,
  verifyOtpAndLogin,
  scanCustomerQR,
  calculateTransaction,
  submitTransaction,
  getTodayTransactions,
  getWorkerProfile,
  getMonthlySummary,
  getYearlySummary,
  getTransactions,
  getDashboardData,
  getTransactionById,
  getCustomerDetails
} from './worker_app.controller';
import { getShifts } from '../admin/shift.controller';
import { authMiddleware } from '../../middlewares/auth.middleware';
import { roleMiddleware } from '../../middlewares/role.middleware';
import { Role, AppType } from '@prisma/client';
import {
  getUserNotifications,
  markUserNotificationRead,
  markAllUserNotificationsRead,
  registerDeviceTokenHandler,
  refreshDeviceTokenHandler,
  unregisterDeviceTokenHandler,
  listUserDevicesHandler,
  executeNotificationActionHandler,
} from '../notification/notification.controller';

import { getActiveAdvertisements } from '../advertisement/advertisement.controller';

const router = Router();

// ==========================================
// 🔓 PUBLIC ROUTES (No Token Required)
// ==========================================

// 1. Request OTP for Login
router.post('/auth/request-otp', requestOtp);

// 2. Verify OTP & Get Token
router.post('/auth/verify-otp', verifyOtpAndLogin);
router.post('/auth/logout', (_req, res) => res.status(200).json({ success: true, message: 'Logged out successfully.' }));


// ==========================================
// 🔒 PROTECTED ROUTES (Worker Token Required)
// ==========================================
// Apply authentication & role verification for all routes below
router.use(authMiddleware);
router.use(roleMiddleware([Role.WORKER]));
router.use(activeWorkerMiddleware);

// Advertisements (bottom ticker)
router.get('/advertisements', getActiveAdvertisements('WORKER'));

// Notifications & Device Tokens
router.get('/notifications', getUserNotifications);
router.patch('/notifications/:id/read', markUserNotificationRead);
router.post('/notifications/:id/action', executeNotificationActionHandler);
router.post('/notifications/mark-all-read', markAllUserNotificationsRead);
router.post('/notifications/tokens', registerDeviceTokenHandler(AppType.WORKER));
router.put('/notifications/tokens', refreshDeviceTokenHandler(AppType.WORKER));
router.delete('/notifications/tokens', unregisterDeviceTokenHandler);
router.get('/notifications/devices', listUserDevicesHandler(AppType.WORKER));

// 3. Scan Customer QR
router.post('/qr/scan', scanCustomerQR);

// Customer Verification Data Endpoint
router.get('/customer/:id', getCustomerDetails);
router.get('/customer/details/:id', getCustomerDetails);

// 4. Calculate & Submit Fuel Transaction
router.post('/transactions/calculate', calculateTransaction);
router.post('/transactions/submit', submitTransaction);

// 5. View Today's Transactions
router.get('/transactions/today', getTodayTransactions);

// 6. View Monthly & Yearly Summaries
router.get('/transactions/monthly-summary', getMonthlySummary);
router.get('/transactions/yearly-summary', getYearlySummary);

// 7. Get Generic Transactions List
router.get('/transactions', getTransactions);

// 8. Get Single Transaction Details
router.get('/transactions/details/:id', getTransactionById);

// 9. Unified Dashboard
router.get('/transactions/dashboard', getDashboardData);

// 10. Get Profile & Shifts
router.get('/profile', getWorkerProfile);
router.get('/shifts', getShifts);

export default router;
