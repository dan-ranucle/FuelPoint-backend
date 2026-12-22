import { PrismaClient } from '@prisma/client';

type EntityKey = 'customer' | 'worker' | 'transaction';

export interface BackfillEntityResult {
  updated: number;
  skipped: boolean;
  error?: string;
}

export interface BackfillSummary {
  ok: boolean;
  customers: BackfillEntityResult;
  workers: BackfillEntityResult;
  transactions: BackfillEntityResult;
}

const MAX_GENERATION_ATTEMPTS = 500;
const MAX_BACKFILL_ROW_RETRIES = 25;

// In-process async mutexes and monotonic high-water marks prevent concurrent
// requests within the same Node process from receiving the same candidate ID
// before earlier inserts commit.
const locks = new Map<EntityKey, Promise<void>>();
const lastAssignedSeq: Record<EntityKey, number> = {
  customer: 0,
  worker: 0,
  transaction: 0,
};

const withLock = async <T>(key: EntityKey, fn: () => Promise<T>): Promise<T> => {
  const prev = locks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const queued = prev.then(() => current);
  locks.set(key, queued);

  await prev;
  try {
    return await fn();
  } finally {
    release();
    if (locks.get(key) === queued) {
      locks.delete(key);
    }
  }
};

const isUniqueConstraintError = (error: any): boolean =>
  error?.code === 'P2002' || error?.meta?.code === '23505';

export const formatCustomerId = (seq: number): string => {
  const padded = String(seq).padStart(3, '0');
  return `cust${padded}`;
};

export const formatWorkerId = (fullName: string | null | undefined, seq: number): string => {
  const padded = String(seq).padStart(3, '0');
  if (!fullName || !fullName.trim()) {
    return `WRK${padded}`;
  }
  const cleanFirstName = fullName.trim().split(/\s+/)[0].replace(/[^a-zA-Z0-9]/g, '');
  const capitalized = cleanFirstName
    ? cleanFirstName.charAt(0).toUpperCase() + cleanFirstName.slice(1)
    : 'Worker';
  return `${capitalized}${padded}`;
};

export const formatTransactionId = (seq: number): string => {
  const padded = String(seq).padStart(5, '0');
  return `TXN${padded}`;
};

const getMaxCustomerSeqFromDb = async (prisma: PrismaClient): Promise<number> => {
  const result = await prisma.$queryRaw<{ max_seq: number | bigint | null }[]>`
    SELECT COALESCE(MAX(CAST(SUBSTRING("customId" FROM 5) AS INTEGER)), 0) AS max_seq
    FROM "CustomerProfile"
    WHERE "customId" ~ '^cust[0-9]{1,9}$'
  `;
  return Number(result?.[0]?.max_seq ?? 0);
};

const getMaxWorkerSeqFromDb = async (prisma: PrismaClient): Promise<number> => {
  const result = await prisma.$queryRaw<{ max_seq: number | bigint | null }[]>`
    SELECT COALESCE(MAX(CAST((REGEXP_MATCH("customId", '^[A-Za-z]+([0-9]{1,9})$'))[1] AS INTEGER)), 0) AS max_seq
    FROM "WorkerProfile"
    WHERE "customId" ~ '^[A-Za-z]+[0-9]{1,9}$'
  `;
  return Number(result?.[0]?.max_seq ?? 0);
};

const getMaxTransactionSeqFromDb = async (prisma: PrismaClient): Promise<number> => {
  const result = await prisma.$queryRaw<{ max_seq: number | bigint | null }[]>`
    SELECT COALESCE(MAX(CAST(SUBSTRING("customId" FROM 4) AS INTEGER)), 0) AS max_seq
    FROM "Transaction"
    WHERE "customId" ~ '^TXN[0-9]{1,9}$'
  `;
  return Number(result?.[0]?.max_seq ?? 0);
};

export const generateNextCustomerId = async (prisma: PrismaClient): Promise<string> => {
  return withLock('customer', async () => {
    const dbMax = await getMaxCustomerSeqFromDb(prisma);
    let seq = Math.max(dbMax, lastAssignedSeq.customer) + 1;

    for (let attempt = 0; attempt < MAX_GENERATION_ATTEMPTS; attempt++) {
      const candidate = formatCustomerId(seq);
      const exists = await prisma.customerProfile.findFirst({
        where: { customId: candidate },
        select: { id: true },
      });
      if (!exists) {
        lastAssignedSeq.customer = seq;
        return candidate;
      }
      seq++;
    }

    throw new Error('Exhausted attempts while generating unique customer customId.');
  });
};

export const generateNextWorkerId = async (
  prisma: PrismaClient,
  fullName?: string,
): Promise<string> => {
  return withLock('worker', async () => {
    const dbMax = await getMaxWorkerSeqFromDb(prisma);
    let seq = Math.max(dbMax, lastAssignedSeq.worker) + 1;

    for (let attempt = 0; attempt < MAX_GENERATION_ATTEMPTS; attempt++) {
      const candidate = formatWorkerId(fullName, seq);
      const exists = await prisma.workerProfile.findFirst({
        where: { customId: candidate },
        select: { id: true },
      });
      if (!exists) {
        lastAssignedSeq.worker = seq;
        return candidate;
      }
      seq++;
    }

    throw new Error('Exhausted attempts while generating unique worker customId.');
  });
};

export const generateNextTransactionId = async (prisma: PrismaClient): Promise<string> => {
  return withLock('transaction', async () => {
    const dbMax = await getMaxTransactionSeqFromDb(prisma);
    let seq = Math.max(dbMax, lastAssignedSeq.transaction) + 1;

    for (let attempt = 0; attempt < MAX_GENERATION_ATTEMPTS; attempt++) {
      const candidate = formatTransactionId(seq);
      const exists = await prisma.transaction.findFirst({
        where: { customId: candidate },
        select: { id: true },
      });
      if (!exists) {
        lastAssignedSeq.transaction = seq;
        return candidate;
      }
      seq++;
    }

    throw new Error('Exhausted attempts while generating unique transaction customId.');
  });
};

interface BackfillRow {
  id: string;
  fullName?: string | null;
}

interface EntityBackfillConfig {
  key: EntityKey;
  label: string;
  seqRegex: RegExp;
  findNullRows: () => Promise<BackfillRow[]>;
  findExistingIds: () => Promise<{ customId: string | null }[]>;
  formatId: (row: BackfillRow, seq: number) => string;
  updateRowIfNull: (id: string, customId: string) => Promise<{ count: number }>;
}

const runEntityBackfill = async (config: EntityBackfillConfig): Promise<BackfillEntityResult> => {
  try {
    return await withLock(config.key, async () => {
      const nullRows = await config.findNullRows();
      if (nullRows.length === 0) {
        return { updated: 0, skipped: true };
      }

      const existingRows = await config.findExistingIds();
      const existingIds = new Set<string>();
      let dbMax = 0;

      for (const row of existingRows) {
        if (!row.customId) continue;
        existingIds.add(row.customId);
        const match = config.seqRegex.exec(row.customId);
        if (match) {
          const n = Number(match[1]);
          if (n > dbMax) dbMax = n;
        }
      }

      let seq = Math.max(dbMax, lastAssignedSeq[config.key]) + 1;
      let updated = 0;

      for (const row of nullRows) {
        let assigned = false;
        for (let retry = 0; retry < MAX_BACKFILL_ROW_RETRIES; retry++) {
          while (existingIds.has(config.formatId(row, seq))) {
            seq++;
          }
          const candidate = config.formatId(row, seq);
          existingIds.add(candidate);
          const candidateSeq = seq;
          seq++;

          try {
            // Only populate when customId is still NULL so existing non-null IDs are never overwritten
            const res = await config.updateRowIfNull(row.id, candidate);
            if (res.count > 0) {
              updated += res.count;
              lastAssignedSeq[config.key] = Math.max(lastAssignedSeq[config.key], candidateSeq);
            }
            assigned = true;
            break;
          } catch (err: any) {
            if (isUniqueConstraintError(err)) {
              continue;
            }
            throw err;
          }
        }

        if (!assigned) {
          throw new Error(`Could not assign unique customId to ${config.label} ${row.id}`);
        }
      }

      return { updated, skipped: false };
    });
  } catch (error: any) {
    console.error(`[idGenerator] ${config.label} backfill failed:`, error);
    return { updated: 0, skipped: false, error: error?.message || String(error) };
  }
};

export const backfillCustomIds = async (prisma: PrismaClient): Promise<BackfillSummary> => {
  // Run each entity independently so a failure in one does not skip the others
  const customers = await runEntityBackfill({
    key: 'customer',
    label: 'CustomerProfile',
    seqRegex: /^cust([0-9]{1,9})$/,
    findNullRows: () =>
      prisma.customerProfile.findMany({
        where: { customId: null },
        orderBy: [{ joinedAt: 'asc' }, { id: 'asc' }],
        select: { id: true },
      }),
    findExistingIds: () =>
      prisma.customerProfile.findMany({
        where: { customId: { not: null } },
        select: { customId: true },
      }),
    formatId: (_row, seq) => formatCustomerId(seq),
    updateRowIfNull: (id, customId) =>
      prisma.customerProfile.updateMany({
        where: { id, customId: null },
        data: { customId },
      }),
  });

  const workers = await runEntityBackfill({
    key: 'worker',
    label: 'WorkerProfile',
    seqRegex: /^[A-Za-z]+([0-9]{1,9})$/,
    findNullRows: () =>
      prisma.workerProfile.findMany({
        where: { customId: null },
        orderBy: [{ joinedAt: 'asc' }, { id: 'asc' }],
        select: { id: true, fullName: true },
      }),
    findExistingIds: () =>
      prisma.workerProfile.findMany({
        where: { customId: { not: null } },
        select: { customId: true },
      }),
    formatId: (row, seq) => formatWorkerId(row.fullName, seq),
    updateRowIfNull: (id, customId) =>
      prisma.workerProfile.updateMany({
        where: { id, customId: null },
        data: { customId },
      }),
  });

  const transactions = await runEntityBackfill({
    key: 'transaction',
    label: 'Transaction',
    seqRegex: /^TXN([0-9]{1,9})$/,
    findNullRows: () =>
      prisma.transaction.findMany({
        where: { customId: null },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
        select: { id: true },
      }),
    findExistingIds: () =>
      prisma.transaction.findMany({
        where: { customId: { not: null } },
        select: { customId: true },
      }),
    formatId: (_row, seq) => formatTransactionId(seq),
    updateRowIfNull: (id, customId) =>
      prisma.transaction.updateMany({
        where: { id, customId: null },
        data: { customId },
      }),
  });

  const ok = !customers.error && !workers.error && !transactions.error;
  const totalUpdated = customers.updated + workers.updated + transactions.updated;

  if (ok) {
    if (totalUpdated > 0) {
      console.log(
        `[idGenerator] Backfill completed: customers=${customers.updated}, workers=${workers.updated}, transactions=${transactions.updated}.`,
      );
    } else {
      console.log('[idGenerator] All customIds already populated; no backfill updates required.');
    }
  } else {
    console.error('[idGenerator] Backfill completed with errors:', {
      customers: customers.error || `updated ${customers.updated}`,
      workers: workers.error || `updated ${workers.updated}`,
      transactions: transactions.error || `updated ${transactions.updated}`,
    });
  }

  return { ok, customers, workers, transactions };
};
