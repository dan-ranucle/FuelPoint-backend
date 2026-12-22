import 'dotenv/config';
import app from './app';
import prisma from './utils/prisma';
import { backfillCustomIds } from './utils/idGenerator';
import { initFirebase } from './services/firebase.service';
import {
  startNotificationScheduler,
  stopNotificationScheduler,
} from './modules/notification/notification.scheduler';

const PORT = process.env.PORT || 5000;

const startServer = async () => {
  try {
    // Complete customId backfill before accepting any incoming requests
    const summary = await backfillCustomIds(prisma);
    if (!summary.ok) {
      console.error('❌ Auto customId sync failed; aborting server startup.', summary);
      await prisma.$disconnect().catch(() => {});
      process.exit(1);
    }

    console.log('✅ Auto customId sync verified in database.');

    const server = app.listen(Number(PORT), '0.0.0.0', () => {
      console.log(`Server is running on port ${PORT} (all interfaces)`);
      initFirebase();
      startNotificationScheduler();
    });

    server.on('error', (error: NodeJS.ErrnoException) => {
      console.error('Server failed to start:', error);
      process.exit(1);
    });

    // Graceful shutdown so tsx watch can restart without EADDRINUSE
    const shutdown = () => {
      stopNotificationScheduler();
      server.close(() => {
        void prisma.$disconnect().finally(() => process.exit(0));
      });
    };

    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
  } catch (error) {
    console.error('❌ Failed to run custom ID backfill; aborting server startup:', error);
    await prisma.$disconnect().catch(() => {});
    process.exit(1);
  }
};

void startServer();
