import { concatBytes } from "@noble/hashes/utils.js";
import { bytesEqual } from "../../internal/bytes.js";
import { digestBytes } from "../../suite/hash.js";
import { ReplayMap } from "./replay-map.js";
import { validBlock } from "./rings.js";
import type {
  LedgerCoord,
  LedgerHandleReport,
  LedgerWorkCounts,
} from "./index.js";

/** A failed page operation or corrupt persisted evaluator. Roll back and discard the evaluator. */
export class LedgerStorageError extends Error {
  override readonly name: string = "LedgerStorageError";
}

/** Transactional pages scoped by handle. Only external evidence fetches may fail softly. */
export interface LedgerPageStore {
  load(handle: string, key: string): Promise<Uint8Array | undefined>;
  save(handle: string, key: string, value: Uint8Array | null): Promise<void>;
  copy(value: Uint8Array): Uint8Array;
  fetch?(cid: string): Promise<Uint8Array | undefined>;
}
// A transaction never forks. Cache touched keys directly instead of
// building a second persistent trie on top of the durable index.
/** Transaction-local cache of persisted map entries. */
export class PageMap<T> extends ReplayMap<T> {
  private readonly cache = new Map<string, T>();
  constructor(
    readonly table: string,
    private readonly pages: Pages,
    private readonly counts: LedgerWorkCounts,
  ) {
    super(counts);
  }
  override get(key: string): T | undefined {
    this.counts.stateVisits++;
    return this.cache.get(key);
  }
  fill(key: string, value: T): void {
    this.counts.stateVisits++;
    this.cache.set(key, value);
  }
  override set(key: string, value: T | undefined): void {
    this.counts.stateVisits++;
    if (value === undefined) this.cache.delete(key);
    else this.cache.set(key, value);
    this.pages.write(this.table, key, value);
  }
  override entries(): [string, T][] {
    this.counts.stateVisits += this.cache.size;
    return [...this.cache];
  }
}

/** Staged writes and integrity checks for a single transaction. */
export class Pages {
  aboveTip?: { prior: LedgerCoord | null; index: number } | undefined;
  hold?:
    | {
        prior: LedgerCoord | null;
        index: number;
        ownership: LedgerHandleReport["ownership"];
        version: string;
      }
    | undefined;
  nextNode = 0;
  ignored = 0;
  get changed(): boolean {
    return this.dirty.size > 0;
  }
  block?: Uint8Array | undefined;
  private dirty = new Map<string, unknown>();
  private loaded = new Set<string>();
  constructor(
    readonly handle: string,
    readonly io: LedgerPageStore,
  ) {}
  async fetch(cid: string): Promise<void> {
    try {
      this.block = await this.io.fetch!(cid);
    } catch {
      this.block = undefined;
    }
  }
  write(table: string, id: string, value: unknown): void {
    const key = table + "/" + id;
    this.loaded.add(key);
    this.dirty.set(key, value);
  }
  async load<T>(key: string): Promise<T | undefined> {
    if (this.dirty.has(key)) return this.dirty.get(key) as T;
    try {
      const bytes = await this.io.load(this.handle, key);
      if (bytes !== undefined && !(bytes instanceof Uint8Array))
        throw new TypeError();
      if (key.startsWith("fetched/")) {
        if (!bytes) return;
        // A hit carries a tag even when the block itself has zero bytes.
        if (!bytes.length) return null as T;
        const block = bytes.subarray(1);
        if (bytes[0] !== 1 || !validBlock(block, key.slice(8))) return;
        return this.io.copy(block) as T;
      }
      // A sparse lookup can legitimately miss. A surviving checksum distinguishes
      // a lost index entry from a key that has never been written.
      const expected = await this.io.load(this.handle, "checksum/" + key);
      if (!bytes && expected === undefined) return;
      if (
        !bytes ||
        !(expected instanceof Uint8Array) ||
        !bytesEqual(digestBytes(bytes), expected)
      ) {
        if (key.startsWith("parsed/")) return;
        throw new LedgerStorageError("Damaged ledger page " + key);
      }
      return JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
        (_, v) =>
          v?.$map ? new Map(v.$map) : v?.$bytes ? Uint8Array.from(v.$bytes) : v,
      );
    } catch (cause) {
      throw new LedgerStorageError("Cannot read ledger page " + key, { cause });
    }
  }
  async required<T>(key: string): Promise<T> {
    const value = await this.load<T>(key);
    if (value == null)
      throw new LedgerStorageError("Missing ledger page " + key);
    return value;
  }
  async fault<T>(map: ReplayMap<T>, id: string): Promise<void> {
    if (!(map instanceof PageMap)) throw new Error("Expected paged replay");
    const key = map.table + "/" + id;
    if (this.loaded.has(key)) return;
    const value = await this.load<T>(key);
    this.loaded.add(key);
    if (value !== undefined) {
      map.fill(id, value);
    }
  }
  async flush(): Promise<void> {
    for (const [key, value] of this.dirty) {
      const bytes =
        value === undefined
          ? null
          : key.startsWith("fetched/")
            ? value instanceof Uint8Array
              ? concatBytes(Uint8Array.of(1), value)
              : new Uint8Array()
            : new TextEncoder().encode(
                JSON.stringify(value, (_, v) =>
                  v instanceof Map
                    ? { $map: [...v] }
                    : v instanceof Uint8Array
                      ? { $bytes: [...v] }
                      : v,
                ),
              );
      try {
        if (!key.startsWith("fetched/")) {
          await this.io.save(
            this.handle,
            "checksum/" + key,
            bytes && digestBytes(bytes),
          );
        }
        await this.io.save(this.handle, key, bytes);
      } catch (cause) {
        throw new LedgerStorageError("Cannot save ledger page " + key, {
          cause,
        });
      }
    }
    this.dirty.clear();
  }
}
