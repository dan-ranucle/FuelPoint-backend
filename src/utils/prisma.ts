import { PrismaClient } from '@prisma/client';
import {
  generateNextCustomerId,
  generateNextWorkerId,
  generateNextTransactionId,
} from './idGenerator';

const globalForPrisma = global as unknown as { prisma: PrismaClient };

export const prisma =
  globalForPrisma.prisma ||
  new PrismaClient({
    log: process.env.NODE_ENV === 'development' ? ['error', 'warn'] : ['error'],
  });

if (process.env.NODE_ENV !== 'production') globalForPrisma.prisma = prisma;

const MAX_CUSTOM_ID_CONFLICT_RETRIES = 3;

const isCustomIdUniqueConflict = (error: any): boolean => {
  if (error?.code !== 'P2002') return false;
  const target = error?.meta?.target;
  if (Array.isArray(target)) return target.includes('customId');
  if (typeof target === 'string') return target.includes('customId');
  return false;
};

const assignMissingCustomId = async (params: any, forceRegenerate: boolean): Promise<boolean> => {
  if (params.model === 'CustomerProfile') {
    if (forceRegenerate || !params.args.data?.customId) {
      params.args.data = params.args.data || {};
      params.args.data.customId = await generateNextCustomerId(prisma);
      return true;
    }
  } else if (params.model === 'WorkerProfile') {
    if (forceRegenerate || !params.args.data?.customId) {
      params.args.data = params.args.data || {};
      params.args.data.customId = await generateNextWorkerId(prisma, params.args.data.fullName);
      return true;
    }
  } else if (params.model === 'Transaction') {
    if (forceRegenerate || !params.args.data?.customId) {
      params.args.data = params.args.data || {};
      params.args.data.customId = await generateNextTransactionId(prisma);
      return true;
    }
  } else if (params.model === 'User' && params.args.data) {
    let assigned = false;
    if (
      params.args.data.customerProfile?.create &&
      (forceRegenerate || !params.args.data.customerProfile.create.customId)
    ) {
      params.args.data.customerProfile.create.customId = await generateNextCustomerId(prisma);
      assigned = true;
    }
    if (
      params.args.data.workerProfile?.create &&
      (forceRegenerate || !params.args.data.workerProfile.create.customId)
    ) {
      const name = params.args.data.workerProfile.create.fullName;
      params.args.data.workerProfile.create.customId = await generateNextWorkerId(prisma, name);
      assigned = true;
    }
    return assigned;
  }
  return false;
};

// Auto-generate customId on create. Only retry customId P2002 conflicts for standalone
// (non-transactional) creates; inside interactive PostgreSQL transactions a failed query
// aborts the transaction block, so retrying is unsafe and the original error is preserved.
prisma.$use(async (params, next) => {
  if (
    params.action !== 'create' ||
    !['CustomerProfile', 'WorkerProfile', 'Transaction', 'User'].includes(params.model || '')
  ) {
    return next(params);
  }

  await assignMissingCustomId(params, false);

  if (params.runInTransaction) {
    return next(params);
  }

  for (let attempt = 0; attempt <= MAX_CUSTOM_ID_CONFLICT_RETRIES; attempt++) {
    try {
      return await next(params);
    } catch (error: any) {
      if (attempt < MAX_CUSTOM_ID_CONFLICT_RETRIES && isCustomIdUniqueConflict(error)) {
        const regenerated = await assignMissingCustomId(params, true);
        if (regenerated) {
          continue;
        }
      }
      throw error;
    }
  }
});

export default prisma;
