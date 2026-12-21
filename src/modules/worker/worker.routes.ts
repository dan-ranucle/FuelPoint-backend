import { Router } from 'express';
import { login, getProfile, scanQR, redeemTransaction, cancelTransaction, getTransactions, getTodaySummary } from './worker.controller';
import { authMiddleware } from '../../middlewares/auth.middleware';
import { roleMiddleware } from '../../middlewares/role.middleware';
import { activeWorkerMiddleware } from '../worker_app/worker_app.controller';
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

router.post('/auth/login', login);

router.use(authMiddleware);
router.use(roleMiddleware([Role.WORKER]));
router.use(activeWorkerMiddleware);

router.get('/advertisements', getActiveAdvertisements('WORKER'));

router.get('/profile', getProfile);
router.post('/qr/validate', scanQR);
router.post('/transactions/redeem', redeemTransaction);
router.post('/transactions/:id/cancel', cancelTransaction);
router.get('/transactions', getTransactions);
router.get('/transactions/today-summary', getTodaySummary);

// Notifications & Device Tokens
router.get('/notifications', getUserNotifications);
router.patch('/notifications/:id/read', markUserNotificationRead);
router.post('/notifications/:id/action', executeNotificationActionHandler);
router.post('/notifications/mark-all-read', markAllUserNotificationsRead);
router.post('/notifications/tokens', registerDeviceTokenHandler(AppType.WORKER));
router.put('/notifications/tokens', refreshDeviceTokenHandler(AppType.WORKER));
router.delete('/notifications/tokens', unregisterDeviceTokenHandler);
router.get('/notifications/devices', listUserDevicesHandler(AppType.WORKER));

export default router;

