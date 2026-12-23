/**
 * File-based license cache with HMAC sealing for corruption detection.
 *
 * Each cached entry is serialized to JSON, then sealed with an HMAC-SHA256
 * tag derived from a stable device/license context key.
 *
 * ⚠️ The seal is tamper-EVIDENCE only — it is NOT tamper-PROOF against a local
 * attacker. The seal key is derived from `sha256("cache:" + deviceHash)`
 * where `deviceHash = sha256(productSlug + ":" + hostname)` — all inputs are
 * locally reconstructable, so a local attacker can recompute the key and forge
 * a valid MAC. The seal's honest value is catching (a) accidental file
 * corruption and (b) a cache file copied from a different machine. The
 * effective local control is filesystem permissions (cache files 0600, dir
 * 0700; best-effort no-op on Windows), applied below.
 *
 * Tamper-PROOFING is layered on top of this seal: the cached
 * `signedEntitlement` (an Ed25519 envelope, public key pinned in the client)
 * is re-verified on cache load by `LicenseClient` via
 * `./entitlement.js#verifyEntitlement`. A forged cache entry no longer carries
 * a valid server signature, so it is rejected regardless of the (forgeable)
 * HMAC seal. The seal remains as cheap corruption/cross-machine evidence; the
 * signature is the real anti-tamper control.
 *
 * Concurrency: no lock, anywhere. Node's standard library has no OS file
 * lock, and a lock FILE reclaimed when it looks old cannot tell a crashed holder
 * from a paused one — it let two processes in at once and lost usage. So the
 * cache is built from operations the operating system already makes atomic:
 *
 *  - every file is written to a unique temp name and `rename()`d into place, so
 *    a reader sees the old file or the new one, never half of one;
 *  - the token entry is one such file: last writer wins, which is right for a
 *    token. Nothing but `saveToken` and `invalidate` ever writes or removes it;
 *  - offline usage is ONE FILE PER RECORDED EVENT, in a per-licence `events/`
 *    directory. Two writers never touch the same file, so neither can erase the
 *    other's event. An event file NEVER MOVES: it is created when the event is
 *    recorded and deleted once the server has acknowledged it, so one listing
 *    of that one directory is every unacknowledged event — which is what a
 *    quota has to count;
 *  - whether an event is being sent is a separate MARKER file of the same name
 *    in `sending/`, created with exclusive create (`open(…, "wx")`): exactly one
 *    process wins it, the others get EEXIST. Releasing an event deletes its
 *    marker; acknowledging it deletes the event, then the marker.
 *
 * Anything marked as sending is sent again by the next replay, from any
 * process. That is safe because it carries the same idempotency key, and the
 * engine dedupes on UNIQUE(license_id, idempotency_key).
 */

import * as fsp from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { timingSafeEqual, randomUUID } from "node:crypto";
import { sha256Hex, hmacSha256 } from "./crypto.js";
import type { CachedToken, UsageBucket } from "./types.js";

/** Default cache directory. */
export const DEFAULT_CACHE_DIR = path.join(os.homedir(), ".sawabona_license_cache");

/** Restrictive perms — the effective local control (see module docstring). */
const CACHE_FILE_MODE = 0o600;
const CACHE_DIR_MODE = 0o700;

/** Named default; env-overridable per the no-hardcoded-caps rule. */
const DEFAULT_OFFLINE_USAGE_MAX_EVENTS = 256;

/** A temp file older than this was left by a crashed writer and is removed. */
const ORPHAN_TEMP_MS = 3_600_000;

/** One usage event file: `<evtHash>.<bucketHash>.<unique>.json`. */
const EVENT_NAME = /^[0-9a-f]{16}\.[0-9a-f]{32}\.[A-Za-z0-9-]+\.json$/;

function envPositiveInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw) {
    const val = Number.parseInt(raw, 10);
    if (Number.isFinite(val) && val > 0) {
      return val;
    }
  }
  return fallback;
}

function maxOfflineUsageEvents(): number {
  return envPositiveInt("SAWABONA_OFFLINE_USAGE_MAX_EVENTS", DEFAULT_OFFLINE_USAGE_MAX_EVENTS);
}

/** Delay helper wrapping setTimeout in a Promise. */
function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function errCode(err: unknown): string | undefined {
  return (err as NodeJS.ErrnoException | undefined)?.code;
}

/**
 * Retry an fs call that Windows refuses while another process briefly has the
 * file open (antivirus, indexer, a concurrent reader): EPERM, EBUSY, EACCES.
 * Everywhere else those codes are real answers and are returned at once.
 */
async function retryBusy<T>(op: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await op();
    } catch (err) {
      const code = errCode(err);
      const busy = code === "EPERM" || code === "EBUSY" || code === "EACCES";
      if (process.platform !== "win32" || !busy || attempt >= 5) {
        throw err;
      }
      await sleep(10 * 2 ** attempt);
    }
  }
}

/** Best-effort async chmod — no-op on platforms (e.g. Windows) that reject it. */
async function chmodBestEffort(target: string, mode: number): Promise<void> {
  try {
    await fsp.chmod(target, mode);
  } catch {
    // Windows / non-owner — POSIX bits are not meaningful; ignore.
  }
}

/** Names in `dir`, or none when it does not exist. */
async function listDir(dir: string): Promise<string[]> {
  try {
    return await retryBusy(() => fsp.readdir(dir));
  } catch (err) {
    if (errCode(err) === "ENOENT" || errCode(err) === "ENOTDIR") return [];
    throw err;
  }
}

async function isRegularFile(target: string): Promise<boolean> {
  try {
    return (await fsp.lstat(target)).isFile();
  } catch {
    return false;
  }
}

/** Remove a file; a file already gone is not a failure. */
async function unlinkIfPresent(target: string): Promise<void> {
  try {
    await retryBusy(() => fsp.unlink(target));
  } catch (err) {
    if (errCode(err) !== "ENOENT") throw err;
  }
}

/**
 * Stall between writing a usage event and publishing it, for the concurrency
 * tests only. `SAWABONA_CACHE_TEST_PUBLISH_DELAY_MS` is read nowhere else and is
 * unset in production, where this returns at once. It stages a writer paused in
 * the middle of its write — the case that used to lose other processes' usage.
 */
async function testOnlyPublishDelay(): Promise<void> {
  const ms = Number.parseInt(process.env.SAWABONA_CACHE_TEST_PUBLISH_DELAY_MS ?? "", 10);
  if (Number.isFinite(ms) && ms > 0) {
    await sleep(ms);
  }
}

interface SealedData {
  data: string;
  mac: string;
}

/** One recorded usage event, as stored in its own file. */
interface UsageEvent {
  eventType: string;
  units: number;
  idempotencyKey: string;
}

/** Events grouped into buckets, and the files behind each bucket. */
interface Grouped {
  deltas: Record<string, UsageBucket[]>;
  files: Map<string, string[]>;
}

/** Identity of one bucket: an event type and an idempotency key. */
function bucketId(eventType: string, key: string): string {
  return `${eventType}\0${key}`;
}

/** Sum events into one bucket per (event type, key), keeping first-seen order. */
function group(events: Array<{ name: string; ev: UsageEvent }>): Grouped {
  const deltas: Record<string, UsageBucket[]> = {};
  const byId = new Map<string, UsageBucket>();
  const files = new Map<string, string[]>();
  for (const { name, ev } of events) {
    const id = bucketId(ev.eventType, ev.idempotencyKey);
    const bucket = byId.get(id);
    if (bucket != null) {
      bucket.units += ev.units;
      files.get(id)?.push(name);
      continue;
    }
    const fresh = { units: ev.units, idempotencyKey: ev.idempotencyKey };
    byId.set(id, fresh);
    files.set(id, [name]);
    (deltas[ev.eventType] ??= []).push(fresh);
  }
  return { deltas, files };
}

/** JSON-file token cache with HMAC sealing for tamper detection. */
export class TokenCache {
  private readonly cacheDir: string;
  private readonly sealKey: Buffer;
  /**
   * Which event files this instance's claims put behind each bucket it
   * returned, so acknowledging or releasing that bucket acts on exactly those
   * files — not on a same-key file another process claimed since.
   */
  private readonly claimed = new Map<string, Set<string>>();

  constructor(cacheDir: string, deviceHash: string) {
    this.cacheDir = cacheDir;
    this.sealKey = Buffer.from(sha256Hex("cache:" + deviceHash));
  }

  /** Get the cache file path for a license key. */
  private cacheFile(licenseKey: string): string {
    const keyHash = sha256Hex(licenseKey).slice(0, 16);
    return path.join(this.cacheDir, `license_${keyHash}.json`);
  }

  /**
   * The usage spool of an earlier version: ONE sealed file holding every
   * buffered (`usageDeltas`) and in-flight (`inFlight`) bucket, guarded by a
   * lock file. Read only to migrate it; never written. Mirrors
   * `_cache.py::_spool_file`.
   */
  private spoolFile(licenseKey: string): string {
    return this.cacheFile(licenseKey).replace(/\.json$/, ".usage.json");
  }

  /**
   * The layout of one short-lived earlier version: `…​.events/buffered/` and
   * `…​.events/inflight/`, an event MOVING between the two by rename — so a
   * reader scanning both could miss one in transit. Read only to migrate it.
   */
  private movingEventsDir(licenseKey: string): string {
    return this.cacheFile(licenseKey).replace(/\.json$/, ".events");
  }

  /**
   * Where offline usage lives now: one directory per licence, SEPARATE from
   * the cached token — a usage event happens before anything has been
   * validated, which is the normal order, so its home cannot be the token's.
   *
   *  - `events/` holds every recorded, unacknowledged event, one file each;
   *  - `sending/` holds a marker per event a replay has claimed;
   *  - `migrated/` holds a marker per batch of deltas moved out of the token
   *    entry, so the entry itself never has to be rewritten. It is removed
   *    once the entry no longer carries that batch.
   */
  private usageDir(licenseKey: string): string {
    return this.cacheFile(licenseKey).replace(/\.json$/, ".outbox");
  }

  private eventsDir(licenseKey: string): string {
    return path.join(this.usageDir(licenseKey), "events");
  }

  private sendingDir(licenseKey: string): string {
    return path.join(this.usageDir(licenseKey), "sending");
  }

  private migratedDir(licenseKey: string): string {
    return path.join(this.usageDir(licenseKey), "migrated");
  }

  /** Seal data with HMAC-SHA256 — returns `{ data, mac }`. */
  private seal(data: object): SealedData {
    const serialized = JSON.stringify(data, (_key, value) => {
      if (value != null && typeof value === "object" && !Array.isArray(value)) {
        const sorted: Record<string, unknown> = {};
        for (const k of Object.keys(value).sort()) {
          sorted[k] = value[k];
        }
        return sorted;
      }
      return value;
    });
    const mac = hmacSha256(this.sealKey, Buffer.from(serialized)).toString("hex");
    return { data: serialized, mac };
  }

  /** Verify HMAC and deserialize. Returns `null` on tamper. */
  private unseal(sealed: SealedData): Record<string, unknown> | null {
    const serialized = sealed.data;
    const storedMac = sealed.mac;
    if (serialized == null || storedMac == null) {
      return null;
    }

    const computedMac = hmacSha256(this.sealKey, Buffer.from(serialized)).toString("hex");

    // Constant-time comparison
    try {
      if (!timingSafeEqual(Buffer.from(computedMac), Buffer.from(storedMac))) {
        return null;
      }
    } catch {
      // Length mismatch — tampered
      return null;
    }

    try {
      return JSON.parse(serialized);
    } catch {
      return null;
    }
  }

  /** Unseal a file's raw text; `null` when it is not a valid sealed object. */
  private unsealRaw(raw: string): Record<string, unknown> | null {
    try {
      const data = this.unseal(JSON.parse(raw) as SealedData);
      return data != null && typeof data === "object" ? data : null;
    } catch {
      return null;
    }
  }

  /** Create the cache dir with 0700 perms (best-effort tighten if it exists). */
  private async mkdirPrivate(): Promise<void> {
    await fsp.mkdir(this.cacheDir, { recursive: true, mode: CACHE_DIR_MODE });
    await chmodBestEffort(this.cacheDir, CACHE_DIR_MODE);
  }

  /**
   * Create a usage directory. Retried on ENOENT: an `invalidate` in another
   * process can move the parent away between the two levels being created.
   */
  private async mkdirUsage(dir: string): Promise<void> {
    await this.mkdirPrivate();
    for (let attempt = 0; ; attempt++) {
      try {
        await fsp.mkdir(dir, { recursive: true, mode: CACHE_DIR_MODE });
        return;
      } catch (err) {
        if (errCode(err) !== "ENOENT" || attempt >= 4) throw err;
      }
    }
  }

  /**
   * Read a file's raw text. `undefined` when it does not exist; any other
   * read failure is thrown, so a file that was merely busy is never mistaken
   * for a corrupt one and deleted.
   */
  private async readRaw(filePath: string): Promise<string | undefined> {
    try {
      return await retryBusy(() => fsp.readFile(filePath, "utf-8"));
    } catch (err) {
      if (errCode(err) === "ENOENT") return undefined;
      throw err;
    }
  }

  /**
   * Atomically put `content` at `target`: write a UNIQUE temp file beside it
   * (0600), then rename over the target. A reader sees the old file or the new
   * one, never a partial one. A fixed temp name would collide with a crashed
   * writer's; the unique name mirrors `cache.go#writeEntryLocked`.
   */
  private async writeAtomic(
    target: string,
    content: string,
    beforePublish?: () => Promise<void>,
  ): Promise<void> {
    const tmpPath = path.join(path.dirname(target), `.${randomUUID()}.tmp`);
    try {
      await fsp.writeFile(tmpPath, content, { encoding: "utf-8", mode: CACHE_FILE_MODE });
      await chmodBestEffort(tmpPath, CACHE_FILE_MODE);
      if (beforePublish != null) await beforePublish();
      await retryBusy(() => fsp.rename(tmpPath, target));
    } catch (err) {
      await fsp.rm(tmpPath, { force: true }).catch(() => undefined);
      throw err;
    }
  }

  /** Seal `data` and write it to the token entry atomically. */
  private async writeEntry(filePath: string, data: object): Promise<void> {
    try {
      await this.writeAtomic(filePath, JSON.stringify(this.seal(data)));
    } catch {
      throw new Error("Failed to write cache file");
    }
  }

  /** File name of one event: groupable by event type and bucket from a listing. */
  private eventName(eventType: string, key: string, unique: string): string {
    const evtHash = sha256Hex(`evt\0${eventType}`).slice(0, 16);
    const bucketHash = sha256Hex(`bucket\0${eventType}\0${key}`).slice(0, 32);
    return `${evtHash}.${bucketHash}.${unique}.json`;
  }

  /** Publish one event file into `dir`, creating the directory if needed. */
  private async publishEvent(dir: string, name: string, ev: UsageEvent): Promise<void> {
    const content = JSON.stringify(this.seal(ev));
    const target = path.join(dir, name);
    for (let attempt = 0; ; attempt++) {
      try {
        await this.writeAtomic(target, content, attempt === 0 ? testOnlyPublishDelay : undefined);
        return;
      } catch (err) {
        // The directory may have been moved away under us (an `invalidate` in
        // another process). Recreate it and try again.
        if (errCode(err) !== "ENOENT" || attempt >= 4) throw err;
        await this.mkdirUsage(dir);
      }
    }
  }

  /**
   * Read one event file. `undefined` when it is gone (another process claimed
   * or acknowledged it); `null` when it is corrupt or tampered.
   */
  private async readEvent(filePath: string): Promise<UsageEvent | null | undefined> {
    const raw = await this.readRaw(filePath);
    if (raw === undefined) return undefined;
    const data = this.unsealRaw(raw);
    if (
      data == null ||
      typeof data.eventType !== "string" ||
      typeof data.idempotencyKey !== "string" ||
      typeof data.units !== "number" ||
      !Number.isFinite(data.units)
    ) {
      return null;
    }
    return {
      eventType: data.eventType,
      units: data.units,
      idempotencyKey: data.idempotencyKey,
    };
  }

  /**
   * Every unacknowledged event of a licence, from ONE listing of `events/`.
   *
   * Strict: a listing or a read that fails for any reason but "gone" rejects,
   * so a caller counting usage never mistakes "could not read" for "nothing
   * there". A file that vanished between the listing and its read was
   * acknowledged meanwhile and is no longer owed. A corrupt one is removed, with
   * its marker: it cannot be replayed.
   */
  private async readAllEvents(licenseKey: string): Promise<Array<{ name: string; ev: UsageEvent }>> {
    const dir = this.eventsDir(licenseKey);
    const out: Array<{ name: string; ev: UsageEvent }> = [];
    for (const name of (await listDir(dir)).filter((n) => EVENT_NAME.test(n))) {
      const ev = await this.readEvent(path.join(dir, name));
      if (ev === null) {
        await this.dropEvent(licenseKey, name).catch(() => undefined);
      } else if (ev !== undefined) {
        out.push({ name, ev });
      }
    }
    return out;
  }

  /** Delete an event, then its marker. The order matters: see `sweepOrphanMarkers`. */
  private async dropEvent(licenseKey: string, name: string): Promise<void> {
    await unlinkIfPresent(path.join(this.eventsDir(licenseKey), name));
    await unlinkIfPresent(path.join(this.sendingDir(licenseKey), name));
  }

  /**
   * Create the `sending/` marker of one event, exclusively. True when this call
   * created it — exactly one process can — false when it already existed.
   */
  private async markSending(licenseKey: string, name: string): Promise<boolean> {
    const marker = path.join(this.sendingDir(licenseKey), name);
    for (let attempt = 0; ; attempt++) {
      try {
        const handle = await retryBusy(() => fsp.open(marker, "wx", CACHE_FILE_MODE));
        await handle.close();
        return true;
      } catch (err) {
        if (errCode(err) === "EEXIST") return false;
        if (errCode(err) !== "ENOENT" || attempt >= 4) throw err;
        await this.mkdirUsage(this.sendingDir(licenseKey));
      }
    }
  }

  /**
   * Remove markers whose event is gone: left by an acknowledgement that died
   * between its two deletions. A marker is only ever created for an event that
   * exists, and an event is deleted before its marker, so a marker without an
   * event can only be such a leftover.
   */
  private async sweepOrphanMarkers(licenseKey: string, markers: string[]): Promise<void> {
    for (const name of markers) {
      if (!EVENT_NAME.test(name)) continue;
      if (await isRegularFile(path.join(this.eventsDir(licenseKey), name))) continue;
      await unlinkIfPresent(path.join(this.sendingDir(licenseKey), name)).catch(() => undefined);
    }
  }

  /** Remove temp files a crashed writer left in `dir` long ago. */
  private async sweepOrphanTemps(dir: string): Promise<void> {
    for (const name of await listDir(dir)) {
      if (!name.startsWith(".") || !name.endsWith(".tmp")) continue;
      const target = path.join(dir, name);
      try {
        const st = await fsp.stat(target);
        if (Date.now() - st.mtimeMs > ORPHAN_TEMP_MS) await unlinkIfPresent(target);
      } catch {
        // Published or removed meanwhile — nothing to sweep.
      }
    }
  }

  // ------------------------------------------------------------------
  // Migration from earlier on-disk formats
  // ------------------------------------------------------------------

  /**
   * Move usage earlier versions left behind into per-event files: the
   * `…​.events/` directories of the version before this one, the spool
   * (`…​.usage.json`) of the one before that and, older still, deltas kept
   * inside the token entry itself. Run whenever those are seen, because a
   * process still running an earlier version can write them again at any time.
   */
  private async migrateLegacy(licenseKey: string): Promise<void> {
    await this.migrateMovingEvents(licenseKey);
    await this.migrateLegacySpool(licenseKey);
    await this.migrateLegacyEntry(licenseKey);
  }

  /**
   * Bring events from `…​.events/inflight` and `…​.events/buffered` into
   * `events/`, by rename — one winner per file, and the same file name, so an
   * event two migrators race for lands once. An in-flight one gets its
   * `sending/` marker FIRST, so it is never seen in `events/` looking unclaimed;
   * a marker left behind by a rename that lost is swept as an orphan.
   */
  private async migrateMovingEvents(licenseKey: string): Promise<void> {
    const root = this.movingEventsDir(licenseKey);
    try {
      if (!(await fsp.lstat(root)).isDirectory()) return;
    } catch (err) {
      if (errCode(err) === "ENOENT") return;
      throw err;
    }
    const events = this.eventsDir(licenseKey);
    for (const sub of ["inflight", "buffered"]) {
      const dir = path.join(root, sub);
      const names = (await listDir(dir)).filter((n) => EVENT_NAME.test(n));
      if (names.length > 0) await this.mkdirUsage(events);
      for (const name of names) {
        if (sub === "inflight") await this.markSending(licenseKey, name);
        try {
          await retryBusy(() => fsp.rename(path.join(dir, name), path.join(events, name)));
        } catch (err) {
          if (errCode(err) !== "ENOENT") throw err; // another migrator took it
        }
      }
      await fsp.rmdir(dir).catch(() => undefined); // busy or not empty: next time
    }
    await fsp.rmdir(root).catch(() => undefined);
  }

  /**
   * Take the legacy spool by renaming it to a unique `…​.<uuid>.migrating`
   * name — a single winner, and never over another migrator's file — then
   * explode it into event files and remove it.
   *
   * A `…​.migrating` file found at the start was left by a migrator that
   * crashed (or is still running): it is redone. Redoing is harmless because
   * each migrated event's file name is derived from its content, so a second
   * pass writes the same files again instead of adding new ones.
   */
  private async migrateLegacySpool(licenseKey: string): Promise<void> {
    const spool = this.spoolFile(licenseKey);
    const prefix = `${path.basename(spool)}.`;
    for (const name of await listDir(this.cacheDir)) {
      if (name.startsWith(prefix) && name.endsWith(".migrating")) {
        await this.explodeMigrating(licenseKey, path.join(this.cacheDir, name));
      }
    }
    // Only a regular file is a spool; anything else is left for `invalidate`
    // to report.
    if (!(await isRegularFile(spool))) return;
    const migrating = `${spool}.${randomUUID()}.migrating`;
    try {
      await retryBusy(() => fsp.rename(spool, migrating));
    } catch (err) {
      if (errCode(err) === "ENOENT") return; // another process took it
      throw err;
    }
    await this.explodeMigrating(licenseKey, migrating);
  }

  private async explodeMigrating(licenseKey: string, migrating: string): Promise<void> {
    const raw = await this.readRaw(migrating);
    if (raw === undefined) return; // another process finished it
    const data = this.unsealRaw(raw);
    if (data != null) {
      await this.explodeBuckets(licenseKey, data.usageDeltas, false);
      await this.explodeBuckets(licenseKey, data.inFlight, true);
    }
    // A spool that does not unseal held nothing the previous version would
    // have replayed either.
    await unlinkIfPresent(migrating);
  }

  /**
   * Write each legacy bucket as one event file, under a name derived from
   * (event type, key, units). The same bucket seen again — a crashed migration
   * redone, or an earlier version rewriting a spool it had read before the
   * migration took it — lands on the same name and is skipped, instead of
   * being counted twice. `sending` marks it as already in flight.
   */
  private async explodeBuckets(licenseKey: string, section: unknown, sending: boolean): Promise<void> {
    const dir = this.eventsDir(licenseKey);
    for (const { name, ev } of this.legacyBuckets(section)) {
      if (await isRegularFile(path.join(dir, name))) continue;
      await this.mkdirUsage(dir);
      await this.publishEvent(dir, name, ev);
      if (sending) await this.markSending(licenseKey, name);
    }
  }

  /**
   * The events a legacy section of buckets becomes, each under the name its
   * migration gives it: derived from (event type, key, units), and keeping the
   * bucket's own idempotency key.
   */
  private legacyBuckets(section: unknown): Array<{ name: string; ev: UsageEvent }> {
    const out: Array<{ name: string; ev: UsageEvent }> = [];
    if (section == null || typeof section !== "object") return out;
    for (const [eventType, buckets] of Object.entries(section as Record<string, unknown>)) {
      if (!Array.isArray(buckets)) continue;
      for (const b of buckets as Array<Partial<UsageBucket>>) {
        if (typeof b?.units !== "number" || !Number.isFinite(b.units)) continue;
        if (typeof b.idempotencyKey !== "string") continue;
        const key = b.idempotencyKey;
        const digest = sha256Hex(`migrated\0${eventType}\0${key}\0${b.units}`).slice(0, 32);
        out.push({
          name: this.eventName(eventType, key, `m-${digest}`),
          ev: { eventType, units: b.units, idempotencyKey: key },
        });
      }
    }
    return out;
  }

  /**
   * The marker recording that one batch of in-entry deltas has been moved into
   * `events/`: named after a digest of exactly those deltas.
   */
  private entryMigratedMarker(licenseKey: string, deltas: unknown): string {
    const digest = sha256Hex(`entry-deltas\0${this.seal({ deltas }).data}`).slice(0, 32);
    return path.join(this.migratedDir(licenseKey), `${digest}.done`);
  }

  /**
   * Deltas an even older version kept inside the token entry: exploded into
   * event files, then recorded as moved by a marker of their own.
   *
   * The entry is NOT rewritten. Rewriting it meant reading it, comparing, then
   * writing — and a token another process published between the compare and
   * the write was replaced by the older one. Instead, readers ignore in-entry
   * deltas whose marker exists, even after their events are acknowledged and
   * deleted, and the next `saveToken` replaces the entry with one that carries
   * none. A migration that dies before its marker is redone; the event names
   * are derived from content, so events still present are not duplicated.
   *
   * A marker is needed only while the entry still carries its deltas, so every
   * other marker is removed here. If an older SDK then writes the same deltas
   * back into the entry, they are exploded again under the same names: events
   * still pending are not duplicated, and events already acknowledged and
   * deleted are recreated and sent again under the bucket's ORIGINAL
   * idempotency key, which the engine dedupes on UNIQUE(license_id,
   * idempotency_key). Until that replay is acknowledged the local quota counts
   * those units a second time — the safe side.
   */
  private async migrateLegacyEntry(licenseKey: string): Promise<void> {
    const raw = await this.readRaw(this.cacheFile(licenseKey));
    const deltas = raw === undefined ? undefined : this.unsealRaw(raw)?.usageDeltas;
    if (deltas == null || typeof deltas !== "object" || Object.keys(deltas).length === 0) {
      await this.pruneEntryMarkers(licenseKey);
      return;
    }
    const marker = this.entryMigratedMarker(licenseKey, deltas);
    await this.pruneEntryMarkers(licenseKey, path.basename(marker));
    if (await isRegularFile(marker)) return;
    await this.explodeBuckets(licenseKey, deltas, false);
    await this.mkdirUsage(path.dirname(marker));
    await this.writeAtomic(marker, "");
  }

  /** Remove every migration marker but `keep`: no entry carries their deltas. */
  private async pruneEntryMarkers(licenseKey: string, keep?: string): Promise<void> {
    const dir = this.migratedDir(licenseKey);
    for (const name of await listDir(dir)) {
      if (name.endsWith(".done") && name !== keep) await unlinkIfPresent(path.join(dir, name));
    }
  }

  /**
   * In-entry deltas NOT yet recorded as migrated — which a reader must count
   * itself, since they are in no event file. Rejects when the marker cannot be
   * checked.
   */
  private async unmigratedEntryDeltas(
    licenseKey: string,
    deltas: unknown,
  ): Promise<Record<string, UsageBucket[]>> {
    if (deltas == null || typeof deltas !== "object" || Object.keys(deltas).length === 0) return {};
    try {
      if ((await fsp.lstat(this.entryMigratedMarker(licenseKey, deltas))).isFile()) return {};
    } catch (err) {
      if (errCode(err) !== "ENOENT") throw err;
    }
    return deltas as Record<string, UsageBucket[]>;
  }

  /**
   * Every unacknowledged usage event of a licence, whatever format it is still
   * stored in, each counted once.
   *
   * Usage of an earlier format only moves forward, and never changes name on
   * the way: in-entry deltas and the spool become a `…​.migrating` file, then
   * event files named after their content; the previous layout's files are
   * renamed into `events/` as they are. So the stages are read in that same
   * order — entry, spool, `…​.migrating` files, the previous layout, `events/`
   * last — and kept in one map keyed by event name. A bucket in transit was in
   * some stage when that stage was read, or has reached a later one, read
   * afterwards: it is seen at least once. Every copy carries the same name: it
   * is counted at most once. A file gone between its listing and its read has
   * moved to a later stage, or was acknowledged.
   *
   * Rejects only when something on disk could not be read: a count that left
   * it out would be short.
   */
  private async readPendingUsage(licenseKey: string, inEntry: unknown): Promise<Grouped> {
    const seen = new Map<string, { name: string; ev: UsageEvent }>();
    const add = (name: string, ev: UsageEvent): void => {
      if (!seen.has(name)) seen.set(name, { name, ev });
    };
    const addSpool = (raw: string): void => {
      // A spool that does not unseal is discarded by its migration too.
      const data = this.unsealRaw(raw);
      for (const section of [data?.inFlight, data?.usageDeltas]) {
        for (const { name, ev } of this.legacyBuckets(section)) add(name, ev);
      }
    };

    for (const { name, ev } of this.legacyBuckets(await this.unmigratedEntryDeltas(licenseKey, inEntry))) {
      add(name, ev);
    }
    const spool = this.spoolFile(licenseKey);
    const spoolRaw = await this.readRaw(spool);
    if (spoolRaw !== undefined) addSpool(spoolRaw);
    const prefix = `${path.basename(spool)}.`;
    for (const name of await listDir(this.cacheDir)) {
      if (!name.startsWith(prefix) || !name.endsWith(".migrating")) continue;
      const raw = await this.readRaw(path.join(this.cacheDir, name));
      if (raw !== undefined) addSpool(raw);
    }
    // The previous layout also moved events BACK, from `inflight/` to
    // `buffered/`, when a replay of that version released them; reading
    // `inflight/` on both sides of `buffered/` sees an event that makes one such
    // move while it is being read.
    const moving = this.movingEventsDir(licenseKey);
    for (const sub of ["inflight", "buffered", "inflight"]) {
      const dir = path.join(moving, sub);
      for (const name of (await listDir(dir)).filter((n) => EVENT_NAME.test(n))) {
        if (seen.has(name)) continue;
        // Gone: moved on. Corrupt: its migration carries it into `events/`,
        // where it is dropped — so it counts nothing here either.
        const ev = await this.readEvent(path.join(dir, name));
        if (ev != null) add(name, ev);
      }
    }
    for (const { name, ev } of await this.readAllEvents(licenseKey)) add(name, ev);
    return group([...seen.values()]);
  }

  // ------------------------------------------------------------------
  // Token entry
  // ------------------------------------------------------------------

  /**
   * Save a cached token (atomic write via temp + rename). Last writer wins,
   * which is right for a token: each one is a complete, verified answer.
   *
   * Usage no longer lives in the entry, so a refresh cannot erase it. Usage an
   * older version left INSIDE the entry is moved out first; if that fails, the
   * old merge applies — the on-disk buckets are carried into the new token
   * rather than dropped with their idempotency keys.
   */
  async saveToken(licenseKey: string, token: CachedToken): Promise<void> {
    try {
      await this.mkdirPrivate();
      const filePath = this.cacheFile(licenseKey);
      let merged = token;
      try {
        await this.migrateLegacy(licenseKey);
      } catch {
        const incoming = token.usageDeltas ?? {};
        const raw = await this.readRaw(filePath).catch(() => undefined);
        const existing = (raw == null ? null : this.unsealRaw(raw))?.usageDeltas as
          | Record<string, UsageBucket[]>
          | undefined;
        if (Object.keys(incoming).length === 0 && existing != null && Object.keys(existing).length > 0) {
          merged = { ...token, usageDeltas: existing };
        }
      }
      await this.writeEntry(filePath, merged);
      if (Object.keys(merged.usageDeltas ?? {}).length === 0) {
        // No in-entry deltas left for a marker to guard (see `migrateLegacyEntry`).
        await this.pruneEntryMarkers(licenseKey).catch(() => undefined);
      }
    } catch {
      // Silently fail on cache write errors (mirrors Python behavior)
    }
  }

  /**
   * Load a cached token, returning `null` if expired, missing, or tampered.
   *
   * With `usage` (the default), `usageDeltas` is every unacknowledged event —
   * buffered AND being sent — read from one listing of one directory, plus any
   * usage of an earlier format not yet moved there (see `readPendingUsage`).
   * When that cannot be read completely the
   * call REJECTS: a quota given a partial count fails open. Without `usage`
   * (a validation, which needs only the token), usage is not read at all and
   * `usageDeltas` is empty.
   */
  async loadToken(
    licenseKey: string,
    maxAgeHours: number,
    { usage = true }: { usage?: boolean } = {},
  ): Promise<CachedToken | null> {
    await this.migrateLegacy(licenseKey).catch(() => undefined);
    const filePath = this.cacheFile(licenseKey);
    let raw: string | undefined;
    try {
      raw = await this.readRaw(filePath);
    } catch {
      return null; // unreadable right now — not evidence of corruption
    }
    if (raw === undefined) return null;
    const data = this.unsealRaw(raw);
    const cached = data as unknown as CachedToken | null;
    if (cached == null || cached.cachedAt == null) {
      // Tampered or malformed — delete it.
      await fsp.rm(filePath, { force: true }).catch(() => undefined);
      return null;
    }

    const ageHours = (Date.now() / 1000 - cached.cachedAt) / 3600;
    if (ageHours > maxAgeHours) {
      return null; // stale (left in place — a fresh validation may refresh it)
    }
    const inEntry = cached.usageDeltas;
    cached.usageDeltas = {};
    if (!usage) return cached;

    // Events being sent count too. They are units the customer has used and
    // the server has not yet acknowledged; leaving them out would make
    // consumption invisible for the length of a replay, and a quota that
    // cannot see usage FAILS OPEN — it lets through exactly what it exists to
    // stop. So does usage still on its way out of an earlier format, which is
    // counted where it is rather than waited for.
    cached.usageDeltas = (await this.readPendingUsage(licenseKey, inEntry)).deltas;
    return cached;
  }

  /**
   * Invalidate (delete) the cached token for a license key, and every piece of
   * usage buffered for it.
   *
   * Rejects when something could not be removed. A missing file is not a
   * failure (`force`); one still there is, because whoever reads this
   * directory next would find the refused licence in it. Every removal is
   * attempted before the first failure is reported.
   */
  async invalidate(licenseKey: string): Promise<void> {
    const failures: unknown[] = [];
    const remove = (target: string, recursive = false): Promise<void> =>
      retryBusy(() =>
        // `maxRetries` covers a recursive removal racing a writer that adds a
        // file to the tree being removed (ENOTEMPTY).
        fsp.rm(target, { force: true, recursive, maxRetries: recursive ? 5 : 0 }),
      ).catch((err) => {
        failures.push(err);
      });
    await remove(this.cacheFile(licenseKey));
    // The licence is refused; usage buffered for it is owed to nobody and must
    // not be replayed under a later token — in any format.
    await remove(this.spoolFile(licenseKey));
    const listing = await listDir(this.cacheDir).catch(() => [] as string[]);
    const spoolPrefix = `${path.basename(this.spoolFile(licenseKey))}.`;
    for (const name of listing) {
      if (name.startsWith(spoolPrefix) && name.endsWith(".migrating")) {
        await remove(path.join(this.cacheDir, name));
      }
    }
    // A usage directory is first renamed out of the way — atomic, so a writer
    // recording at this moment either landed before (and goes with it) or
    // recreates a fresh directory after — and only then removed. Removing it
    // in place raced those writers and failed with ENOTEMPTY.
    for (const usageDir of [this.usageDir(licenseKey), this.movingEventsDir(licenseKey)]) {
      const trash = `${usageDir}.${randomUUID()}.trash`;
      try {
        await retryBusy(() => fsp.rename(usageDir, trash));
      } catch (err) {
        if (errCode(err) !== "ENOENT") failures.push(err);
      }
      const trashPrefix = `${path.basename(usageDir)}.`;
      for (const name of listing) {
        // Left by an `invalidate` that died before finishing.
        if (name.startsWith(trashPrefix) && name.endsWith(".trash")) {
          await remove(path.join(this.cacheDir, name), true);
        }
      }
      await remove(trash, true);
    }
    for (const id of [...this.claimed.keys()]) {
      if (id.startsWith(`${licenseKey}\0`)) this.claimed.delete(id);
    }
    if (failures.length > 0) {
      const first = failures[0];
      throw first instanceof Error ? first : new Error(String(first));
    }
  }

  // ------------------------------------------------------------------
  // Offline usage
  // ------------------------------------------------------------------

  /**
   * Record one usage event: a new file of its own, published atomically.
   *
   * The idempotency key is the bucket's identity:
   *  - several events under the SAME key are one logical event (a re-buffer
   *    after a lost replay, or the offline fallback of a live POST that already
   *    sent this key, so the server dedupes the retry). They are summed into
   *    one bucket when read or claimed;
   *  - a DIFFERENT key is never merged into another bucket — otherwise a
   *    committed-but-response-lost key A could absorb new usage under key B and
   *    have it dropped or double-charged on replay;
   *  - no key → a fresh `randomUUID()`: new usage with no dedup identity.
   *
   * The buffer is bounded: at most `SAWABONA_OFFLINE_USAGE_MAX_EVENTS`
   * distinct event types, and as many buckets per type, counting events being
   * sent; a key already buffered still accumulates. The caps are counted from
   * a directory listing without a lock, so they are ADVISORY: processes
   * recording at the same moment can each pass the check and overshoot by
   * their number.
   *
   * Returns false when the event was not recorded, so the caller is never told
   * it is safe when it is not.
   */
  async updateUsageDelta(
    licenseKey: string,
    eventType: string,
    quantity: number,
    idempotencyKey?: string,
  ): Promise<boolean> {
    if (typeof quantity !== "number" || !Number.isFinite(quantity)) {
      // NaN or Infinity is written to JSON as `null`: an event no replay could
      // ever send, and no quota could ever sum.
      return false;
    }
    try {
      await this.migrateLegacy(licenseKey).catch(() => undefined);
      const dir = this.eventsDir(licenseKey);
      await this.mkdirUsage(dir);
      const key = idempotencyKey ?? randomUUID();
      const name = this.eventName(eventType, key, randomUUID());
      const evtHash = name.slice(0, 16);
      const bucketPrefix = name.slice(0, 16 + 1 + 32 + 1);

      const listed = (await listDir(dir)).filter((n) => EVENT_NAME.test(n));
      if (!listed.some((n) => n.startsWith(bucketPrefix))) {
        const cap = maxOfflineUsageEvents();
        const types = new Set(listed.map((n) => n.slice(0, 16)));
        if (!types.has(evtHash) && types.size >= cap) {
          return false;
        }
        const buckets = new Set(
          listed.filter((n) => n.startsWith(`${evtHash}.`)).map((n) => n.slice(17, 49)),
        );
        if (buckets.size >= cap) {
          return false;
        }
      }
      await this.publishEvent(dir, name, { eventType, units: quantity, idempotencyKey: key });
      return true;
    } catch {
      // Reported, not swallowed: the caller decides what to do about an event
      // it could not record, instead of being told it was safe.
      return false;
    }
  }

  /**
   * Claim every unclaimed event for replay, and return it together with
   * anything already being sent.
   *
   * An event is claimed by creating its `sending/` marker with exclusive
   * create — exactly one process wins; the others get EEXIST and skip it. The
   * event file itself stays where it is until the server acknowledges it, so
   * the units are never held only in memory: a process that dies here — or
   * after a POST the server committed but whose response was lost — leaves
   * them on disk, marked, and the next claim returns them.
   *
   * Anything already marked comes back FIRST: it is the older debt, and
   * re-sending it is safe because it carries the SAME idempotency key, so the
   * server dedupes on UNIQUE(license_id, idempotency_key). That includes events
   * another live process is sending right now.
   *
   * Events under the same (event type, key) come back as ONE bucket with their
   * units summed; acknowledging or releasing that bucket acts on all of them.
   */
  async claimUsageDeltas(licenseKey: string): Promise<Record<string, UsageBucket[]>> {
    await this.migrateLegacy(licenseKey).catch(() => undefined);
    const eventsDir = this.eventsDir(licenseKey);
    const names = (await listDir(eventsDir)).filter((n) => EVENT_NAME.test(n));
    const markers = await listDir(this.sendingDir(licenseKey));
    const marked = new Set(markers);

    const sending: Array<{ name: string; ev: UsageEvent }> = [];
    const fresh: Array<{ name: string; ev: UsageEvent }> = [];
    for (const name of names) {
      const already = marked.has(name);
      if (!already) {
        try {
          if (!(await this.markSending(licenseKey, name))) continue; // another process won
        } catch {
          continue; // not claimable now; the next claim tries again
        }
      }
      const ev = await this.readEvent(path.join(eventsDir, name)).catch(() => undefined);
      if (ev === null) {
        await this.dropEvent(licenseKey, name).catch(() => undefined);
      } else if (ev === undefined) {
        // Acknowledged meanwhile (or unreadable right now). A marker this call
        // created for it is removed again; one that was there is left to the
        // orphan sweep, which checks first.
        if (!already) {
          await this.sweepOrphanMarkers(licenseKey, [name]).catch(() => undefined);
        }
      } else {
        (already ? sending : fresh).push({ name, ev });
      }
    }

    const listed = new Set(names);
    await this.sweepOrphanMarkers(licenseKey, markers.filter((m) => !listed.has(m))).catch(
      () => undefined,
    );
    await this.sweepOrphanTemps(eventsDir).catch(() => undefined);
    await this.sweepOrphanTemps(this.migratedDir(licenseKey)).catch(() => undefined);

    const { deltas, files } = group([...sending, ...fresh]);
    for (const [id, groupNames] of files) {
      const tracked = this.claimed.get(`${licenseKey}\0${id}`) ?? new Set<string>();
      for (const n of groupNames) tracked.add(n);
      this.claimed.set(`${licenseKey}\0${id}`, tracked);
    }
    return deltas;
  }

  /**
   * The marked events behind one bucket: the ones this instance claimed for
   * it, or — for a bucket claimed elsewhere — every marked event under that
   * (event type, key).
   */
  private async claimedFilesFor(licenseKey: string, eventType: string, key: string): Promise<string[]> {
    const id = `${licenseKey}\0${bucketId(eventType, key)}`;
    const tracked = this.claimed.get(id);
    this.claimed.delete(id);
    if (tracked != null && tracked.size > 0) return [...tracked];
    const prefix = this.eventName(eventType, key, "x").slice(0, 16 + 1 + 32 + 1);
    return (await listDir(this.sendingDir(licenseKey))).filter(
      (n) => EVENT_NAME.test(n) && n.startsWith(prefix),
    );
  }

  /** Drop one claimed bucket: the server has taken it. */
  async acknowledgeDelta(licenseKey: string, eventType: string, key: string): Promise<void> {
    try {
      for (const name of await this.claimedFilesFor(licenseKey, eventType, key)) {
        // Gone already is fine: another process acknowledged the same event.
        await this.dropEvent(licenseKey, name).catch(() => undefined);
      }
    } catch {
      // The bucket stays marked; the next claim re-sends it and the server
      // dedupes it.
    }
  }

  /**
   * Put one claimed bucket back in the buffer, under its own key, by removing
   * its markers. `units` is what the caller sent; the event files keep their
   * own units, so two processes releasing the same bucket cannot double it.
   *
   * A release that does not land is not a loss: the bucket stays marked and
   * the next claim returns it.
   */
  async releaseDelta(
    licenseKey: string,
    eventType: string,
    _units: number,
    key: string,
  ): Promise<void> {
    try {
      for (const name of await this.claimedFilesFor(licenseKey, eventType, key)) {
        await unlinkIfPresent(path.join(this.sendingDir(licenseKey), name)).catch(() => undefined);
      }
    } catch {
      // The bucket stays marked; the next claim returns it.
    }
  }

  /**
   * Remove and return every unclaimed event (not the ones being sent). Each
   * event is claimed by its marker first, so it is taken by exactly one
   * process, then deleted.
   */
  async takeUsageDeltas(licenseKey: string): Promise<Record<string, UsageBucket[]>> {
    await this.migrateLegacy(licenseKey).catch(() => undefined);
    const dir = this.eventsDir(licenseKey);
    const marked = new Set(await listDir(this.sendingDir(licenseKey)));
    const taken: Array<{ name: string; ev: UsageEvent }> = [];
    for (const name of (await listDir(dir)).filter((n) => EVENT_NAME.test(n) && !marked.has(n))) {
      try {
        if (!(await this.markSending(licenseKey, name))) continue; // claimed elsewhere
      } catch {
        continue;
      }
      const ev = await this.readEvent(path.join(dir, name)).catch(() => undefined);
      if (ev === null) {
        await this.dropEvent(licenseKey, name).catch(() => undefined); // corrupt
        continue;
      }
      if (ev === undefined) {
        // Gone, or unreadable right now: release the claim, never the event.
        await unlinkIfPresent(path.join(this.sendingDir(licenseKey), name)).catch(() => undefined);
        continue;
      }
      try {
        await retryBusy(() => fsp.unlink(path.join(dir, name)));
      } catch {
        // Not removable: leave it buffered for the next replay.
        await unlinkIfPresent(path.join(this.sendingDir(licenseKey), name)).catch(() => undefined);
        continue;
      }
      await unlinkIfPresent(path.join(this.sendingDir(licenseKey), name)).catch(() => undefined);
      taken.push({ name, ev });
    }
    return group(taken).deltas;
  }
}
