import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

export interface StoredRecoveryCode {
  id: string;
  hash: string;
  usedAt: Date | null;
}

export function hashRecoveryCode(plainCode: string): string {
  return createHash('sha256').update(plainCode.trim().toUpperCase()).digest('hex');
}

export function generateRecoveryCodeSet(count = 8): {
  plainCodes: string[];
  storedRecords: StoredRecoveryCode[];
} {
  const plainCodes: string[] = [];
  const storedRecords: StoredRecoveryCode[] = [];

  for (let i = 0; i < count; i++) {
    const raw = randomBytes(5).toString('hex').toUpperCase();
    const formatted = `${raw.slice(0, 5)}-${raw.slice(5, 10)}`;
    plainCodes.push(formatted);
    storedRecords.push({
      id: `rc_${i + 1}`,
      hash: hashRecoveryCode(formatted),
      usedAt: null,
    });
  }

  return { plainCodes, storedRecords };
}

export function consumeRecoveryCode(
  records: StoredRecoveryCode[],
  candidate: string,
  now = new Date(),
): boolean {
  const candidateBuf = Buffer.from(hashRecoveryCode(candidate), 'hex');
  for (const record of records) {
    if (record.usedAt !== null) continue;
    const recordBuf = Buffer.from(record.hash, 'hex');
    if (
      recordBuf.length === candidateBuf.length &&
      timingSafeEqual(recordBuf, candidateBuf)
    ) {
      record.usedAt = now;
      return true;
    }
  }
  return false;
}