import { Router } from 'express';
import { 
  activeCustomerMiddleware,
  register,
  requestOtp,
  verifyOtpAndLogin, 
  getProfile, 
  generateQR, 
  getQRStatus, 
  getStations, 
  getDashboardData,
  getTodayTransactions,
  getMonthlySummary,
  getYearlySummary,
  getTransactions,
  getTransactionById,
  getNotifications,
  markNotificationRead,
  markAllNotificationsRead
} from './customer_app.controller';
import { authMiddleware } from '../../middlewares/auth.middleware';
import { roleMiddleware } from '../../middlewares/role.middleware';
import { Role, AppType } from '@prisma/client';
import {
  registerDeviceTokenHandler,
  refreshDeviceTokenHandler,
  unregisterDeviceTokenHandler,
  listUserDevicesHandler,
  executeNotificationActionHandler,
} from '../notification/notification.controller';

import { getActiveAdvertisements } from '../advertisement/advertisement.controller';

const router = Router();

// 1. Auth
router.post('/auth/register', register);
router.post('/auth/request-otp', requestOtp);
router.post('/auth/verify-otp', verifyOtpAndLogin);

// Protected routes
router.use(authMiddleware);
router.use(roleMiddleware([Role.CUSTOMER]));
router.use(activeCustomerMiddleware);

// 2. Profile
router.get('/profile', getProfile);

// 3. QR & Stations
router.post('/qr/generate', generateQR);
router.get('/qr/status/:token', getQRStatus);
router.get('/stations', getStations);

// 4. Summaries & Dashboards
router.get('/dashboard', getDashboardData); // e.g. ?period=today
router.get('/transactions/today', getTodayTransactions);
router.get('/transactions/monthly-summary', getMonthlySummary);
router.get('/transactions/yearly-summary', getYearlySummary);

// 5. General Transactions
router.get('/transactions', getTransactions); // e.g. ?filterType=ALL
router.get('/transactions/:id', getTransactionById);

// 7. Advertisements (bottom ticker)
router.get('/advertisements', getActiveAdvertisements('CUSTOMER'));

// 6. Notifications
router.get('/notifications', getNotifications);
router.patch('/notifications/:id/read', markNotificationRead);
router.post('/notifications/:id/action', executeNotificationActionHandler);
router.post('/notifications/mark-all-read', markAllNotificationsRead);
router.post('/notifications/tokens', registerDeviceTokenHandler(AppType.CUSTOMER));
router.put('/notifications/tokens', refreshDeviceTokenHandler(AppType.CUSTOMER));
router.delete('/notifications/tokens', unregisterDeviceTokenHandler);
router.get('/notifications/devices', listUserDevicesHandler(AppType.CUSTOMER));

export default router;
