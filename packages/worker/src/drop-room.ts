import { constantTimeEqualHexHash, verifyBurnTokenHeader } from "./auth.ts";
import type { DropRecord, Env } from "./types.ts";

const RECORD_KEY = "drop";
const QUOTA_KEY = "quota";
const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
const EXHAUSTED_CLEANUP_DELAY_MS = 60_000;

interface QuotaState {
  /** Timestamps (ms) of uploads in the last 1h. */
  hourTimestamps: number[];
  /** Entries of { ts, bytes } in the last 24h. */
  dayEntries: Array<{ ts: number; bytes: number }>;
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export class DropRoom implements DurableObject {
  private readonly state: DurableObjectState;
  private readonly env: Env;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "POST" && path === "/init") {
      return this.handleInit(request);
    }
    if (request.method === "POST" && path === "/verify-pending") {
      return this.handleVerifyPending(request);
    }
    if (request.method === "POST" && path === "/commit") {
      return this.handleCommit(request);
    }
    if (request.method === "POST" && path === "/download") {
      return this.handleDownload(request);
    }
    if (request.method === "POST" && path === "/delete") {
      return this.handleDelete(request);
    }
    if (request.method === "POST" && path === "/quota/check") {
      return this.handleQuotaCheck(request);
    }

    return json({ error: "Not found" }, 404);
  }

  private async handleInit(request: Request): Promise<Response> {
    const existing = await this.state.storage.get<DropRecord>(RECORD_KEY);
    if (existing) {
      return json({ error: "Drop ID collision" }, 409);
    }
    const record = (await request.json()) as DropRecord;
    await this.state.storage.put(RECORD_KEY, record);
    await this.state.storage.setAlarm(record.uploadExpiresAt);
    return json({ ok: true, record }, 201);
  }

  private async handleVerifyPending(request: Request): Promise<Response> {
    const { uploaderTokenHash } = (await request.json()) as { uploaderTokenHash: string };
    const record = await this.state.storage.get<DropRecord>(RECORD_KEY);
    const now = Date.now();
    if (!record || record.status !== "pending") {
      return json({ error: "Upload not found or already committed" }, 404);
    }
    if (now > record.uploadExpiresAt) {
      await this.purgeRecord(record);
      return json({ error: "Upload session expired" }, 410);
    }
    if (!constantTimeEqualHexHash(uploaderTokenHash, record.uploaderTokenHash)) {
      return json({ error: "Forbidden" }, 403);
    }
    return json({
      ok: true,
      objectKey: record.objectKey,
      expectedSize: record.expectedSize,
    });
  }

  private async handleCommit(request: Request): Promise<Response> {
    const { uploaderTokenHash } = (await request.json()) as { uploaderTokenHash: string };
    const record = await this.state.storage.get<DropRecord>(RECORD_KEY);
    const now = Date.now();
    if (!record) {
      return json({ error: "Upload not found" }, 404);
    }
    if (record.status !== "pending") {
      return json({ error: "Upload already committed" }, 409);
    }
    if (now > record.uploadExpiresAt) {
      await this.purgeRecord(record);
      return json({ error: "Upload session expired" }, 410);
    }
    if (!constantTimeEqualHexHash(uploaderTokenHash, record.uploaderTokenHash)) {
      return json({ error: "Forbidden" }, 403);
    }

    const expiresAt = now + record.ttlSeconds * 1000;
    const activeRecord: DropRecord = {
      ...record,
      status: "active",
      expiresAt,
    };

    await this.state.storage.put(RECORD_KEY, activeRecord);
    await this.state.storage.setAlarm(expiresAt);

    return json({
      ok: true,
      id: activeRecord.id,
      objectKey: activeRecord.objectKey,
      expectedSize: activeRecord.expectedSize,
      expiresAt: activeRecord.expiresAt,
    });
  }

  private async handleDownload(request: Request): Promise<Response> {
    const { countDownload } = (await request.json()) as { countDownload: boolean };
    const record = await this.state.storage.get<DropRecord>(RECORD_KEY);
    const now = Date.now();

    if (!record || record.status !== "active") {
      return json({ error: "Drop not found" }, 404);
    }
    if (now >= record.expiresAt) {
      await this.purgeRecord(record);
      return json({ error: "Drop expired" }, 404);
    }
    if (record.maxDownloads !== null && record.downloads >= record.maxDownloads) {
      return json({ error: "Drop download limit reached" }, 404);
    }

    let updatedDownloads = record.downloads;
    if (countDownload) {
      updatedDownloads += 1;
      const updated: DropRecord = {
        ...record,
        downloads: updatedDownloads,
      };
      await this.state.storage.put(RECORD_KEY, updated);

      if (updated.maxDownloads !== null && updatedDownloads >= updated.maxDownloads) {
        const cleanupAt = Math.min(updated.expiresAt, now + EXHAUSTED_CLEANUP_DELAY_MS);
        await this.state.storage.setAlarm(cleanupAt);
      }
    }

    return json({
      ok: true,
      objectKey: record.objectKey,
      expectedSize: record.expectedSize,
      expiresAt: record.expiresAt,
      downloads: updatedDownloads,
      maxDownloads: record.maxDownloads,
    });
  }

  private async handleDelete(request: Request): Promise<Response> {
    const { burnTokenHeader, uploaderTokenHash } = (await request.json()) as {
      burnTokenHeader: string | null;
      uploaderTokenHash: string | null;
    };

    const record = await this.state.storage.get<DropRecord>(RECORD_KEY);
    if (!record) {
      return json({ error: "Drop not found" }, 404);
    }

    const burnValid = await verifyBurnTokenHeader(burnTokenHeader, record.burnTokenHash);
    const uploaderValid =
      uploaderTokenHash !== null &&
      constantTimeEqualHexHash(uploaderTokenHash, record.uploaderTokenHash);

    if (!burnValid && !uploaderValid) {
      return json({ error: "Unauthorized" }, 403);
    }

    await this.purgeRecord(record);
    return json({ deleted: true, id: record.id });
  }

  private async handleQuotaCheck(request: Request): Promise<Response> {
    const { size, maxUploadsPerHour, maxBytesPerDay } = (await request.json()) as {
      size: number;
      maxUploadsPerHour: number;
      maxBytesPerDay: number;
    };

    const now = Date.now();
    const prev = (await this.state.storage.get<QuotaState>(QUOTA_KEY)) ?? {
      hourTimestamps: [],
      dayEntries: [],
    };

    const hourCutoff = now - HOUR_MS;
    const dayCutoff = now - DAY_MS;

    const hourTimestamps = prev.hourTimestamps.filter((ts) => ts > hourCutoff);
    const dayEntries = prev.dayEntries.filter((e) => e.ts > dayCutoff);

    if (hourTimestamps.length >= maxUploadsPerHour) {
      return json({ error: "Hourly upload rate limit exceeded" }, 429);
    }

    const usedBytes24h = dayEntries.reduce((sum, e) => sum + e.bytes, 0);
    if (usedBytes24h + size > maxBytesPerDay) {
      return json({ error: "Daily byte quota exceeded" }, 429);
    }

    hourTimestamps.push(now);
    dayEntries.push({ ts: now, bytes: size });

    await this.state.storage.put(QUOTA_KEY, { hourTimestamps, dayEntries });
    await this.state.storage.setAlarm(now + DAY_MS + 60_000);

    return json({ ok: true });
  }

  private async purgeRecord(record: DropRecord): Promise<void> {
    try {
      await this.env.DROPS_BUCKET.delete(record.objectKey);
    } catch {
      // Best-effort R2 deletion; bucket lifecycle rule (expire-days: 1) guarantees cleanup.
    }
    await this.state.storage.deleteAlarm();
    await this.state.storage.deleteAll();
  }

  async alarm(): Promise<void> {
    const record = await this.state.storage.get<DropRecord>(RECORD_KEY);
    if (record) {
      try {
        await this.env.DROPS_BUCKET.delete(record.objectKey);
      } catch {
        // R2 lifecycle rule guarantees 24h max retention even on transient error.
      }
    }
    await this.state.storage.deleteAll();
  }
}
