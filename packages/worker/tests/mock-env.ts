import { DropRoom } from "../src/drop-room.ts";
import type { Env } from "../src/types.ts";

export class MemoryR2Bucket {
  readonly objects = new Map<string, Uint8Array>();

  async put(
    key: string,
    value: ReadableStream<Uint8Array> | ArrayBuffer | ArrayBufferView | string | Blob | null,
  ): Promise<{ key: string; size: number }> {
    let bytes: Uint8Array;
    if (value === null) {
      bytes = new Uint8Array(0);
    } else if (typeof value === "string") {
      bytes = new TextEncoder().encode(value);
    } else if (value instanceof ArrayBuffer) {
      bytes = new Uint8Array(value.slice(0));
    } else if (ArrayBuffer.isView(value)) {
      bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice();
    } else if (value instanceof Blob) {
      bytes = new Uint8Array(await value.arrayBuffer());
    } else {
      const chunks: Uint8Array[] = [];
      let total = 0;
      const reader = value.getReader();
      while (true) {
        const { done, value: chunk } = await reader.read();
        if (done) break;
        chunks.push(chunk);
        total += chunk.byteLength;
      }
      bytes = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        bytes.set(c, off);
        off += c.byteLength;
      }
    }
    this.objects.set(key, bytes);
    return { key, size: bytes.byteLength };
  }

  async head(key: string): Promise<{ key: string; size: number } | null> {
    const data = this.objects.get(key);
    if (!data) return null;
    return { key, size: data.byteLength };
  }

  async get(key: string): Promise<{
    key: string;
    size: number;
    body: ReadableStream<Uint8Array>;
    arrayBuffer: () => Promise<ArrayBuffer>;
  } | null> {
    const data = this.objects.get(key);
    if (!data) return null;
    const copy = new Uint8Array(data);
    return {
      key,
      size: copy.byteLength,
      body: new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(copy);
          controller.close();
        },
      }),
      async arrayBuffer() {
        return copy.buffer.slice(copy.byteOffset, copy.byteOffset + copy.byteLength);
      },
    };
  }

  async delete(keys: string | string[]): Promise<void> {
    const list = Array.isArray(keys) ? keys : [keys];
    for (const k of list) {
      this.objects.delete(k);
    }
  }
}

export class MemoryDurableObjectStorage {
  readonly data = new Map<string, unknown>();
  alarmTime: number | null = null;

  async get<T>(key: string): Promise<T | undefined> {
    return this.data.get(key) as T | undefined;
  }

  async put(key: string, value: unknown): Promise<void> {
    this.data.set(key, structuredClone(value));
  }

  async delete(key: string): Promise<boolean> {
    return this.data.delete(key);
  }

  async deleteAll(): Promise<void> {
    this.data.clear();
  }

  async setAlarm(scheduledTime: number | Date): Promise<void> {
    this.alarmTime = scheduledTime instanceof Date ? scheduledTime.getTime() : scheduledTime;
  }

  async getAlarm(): Promise<number | null> {
    return this.alarmTime;
  }

  async deleteAlarm(): Promise<void> {
    this.alarmTime = null;
  }
}

export interface TestRoomInstance {
  room: DropRoom;
  storage: MemoryDurableObjectStorage;
}

export function createTestEnv(overrides: Partial<Env> = {}): {
  env: Env;
  bucket: MemoryR2Bucket;
  rooms: Map<string, TestRoomInstance>;
  triggerAlarm: (name: string) => Promise<void>;
} {
  const bucket = new MemoryR2Bucket();
  const rooms = new Map<string, TestRoomInstance>();

  const envRef: { current?: Env } = {};

  const namespace = {
    idFromName(name: string) {
      return { toString: () => name, name } as unknown as DurableObjectId;
    },
    get(id: DurableObjectId) {
      const name = id.toString();
      let instance = rooms.get(name);
      if (!instance) {
        const storage = new MemoryDurableObjectStorage();
        const state = { storage } as unknown as DurableObjectState;
        const room = new DropRoom(state, envRef.current!);
        instance = { room, storage };
        rooms.set(name, instance);
      }
      return {
        fetch(input: RequestInfo | URL, init?: RequestInit) {
          const req = input instanceof Request ? input : new Request(input, init);
          return instance!.room.fetch(req);
        },
      } as unknown as DurableObjectStub;
    },
  } as unknown as DurableObjectNamespace;

  const env: Env = {
    DROPS_BUCKET: bucket as unknown as R2Bucket,
    DROP_ROOM: namespace,
    SLUSS_UPLOAD_TOKENS: "test-upload-token",
    ...overrides,
  };
  envRef.current = env;

  return {
    env,
    bucket,
    rooms,
    async triggerAlarm(name: string) {
      const inst = rooms.get(name);
      if (!inst) throw new Error(`No DO room found for ${name}`);
      inst.storage.alarmTime = null;
      await inst.room.alarm();
    },
  };
}
