/**
 * In-memory (or optionally file-backed) fake at-rest storage provider for tests
 * and child crash harnesses.
 *
 * Never touches an OS key store, never spawns a subprocess. Without `stateFile`,
 * state lives in memory. With `stateFile`, simulated key-store state is persisted
 * to that test-only path (place it OUTSIDE the simulated live state directory to
 * model an external OS keystore that survives a process crash) and refreshed
 * before each operation so parent and child processes share it like a real OS
 * key store.
 *
 * Two archetypes model real backends:
 * - `model: "blob"` (DPAPI / TPM-sealed blob archetype): wraps the 32-byte DEK
 *   under a 32-byte `masterSecret` with AES-256-GCM and returns a self-contained
 *   `{ wrapped }` blob in `keyRef`. Changing `masterSecret` (wrong machine /
 *   wrong Windows logon profile / password-reset orphan) makes unwrap fail with
 *   `PROVIDER_KEY_MISSING`. No external entries exist; `removeKey` is omitted.
 * - `model: "keystore"` (Keychain / Secret Service item archetype): stores the DEK
 *   in an entry map and returns a non-secret `{ entryId }` locator in `keyRef`.
 *   `removeKey` deletes entries; `lock()` / `setAvailable(false)` and `loseEntry`
 *   simulate locked keyrings and deleted keychain items.
 *
 * Not a `*.test.mjs` file so both test suites and spawned child scripts can import
 * it without registering tests in child processes.
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";

const FORMAT = "peerhailer-identity-at-rest";
const VERSION = 1;

/** @param {string} code @param {string} message */
function providerError(code, message) {
  return Object.assign(new Error(message), { code });
}

/** @param {unknown} value */
function toInjectedError(value, fallbackCode = "PROVIDER_UNAVAILABLE") {
  if (value instanceof Error) return value;
  if (typeof value === "string" && value.length > 0) return providerError(value, `injected ${value}`);
  return providerError(fallbackCode, "injected provider failure");
}

/**
 * @param {{ id?: string, model?: "blob" | "keystore", masterSecret?: Buffer, sharedState?: any, stateFile?: string }} [options]
 */
export function createFakeProvider({ id, model = "blob", masterSecret, sharedState, stateFile } = {}) {
  if (model !== "blob" && model !== "keystore") throw new Error(`unknown fake provider model ${model}`);
  const providerId = id ?? (model === "blob" ? "fake-blob" : "fake-keystore");

  /** @param {Record<string, string>} entriesObj */
  function entriesToMap(entriesObj) {
    const map = new Map();
    for (const [key, value] of Object.entries(entriesObj ?? {})) {
      map.set(key, Buffer.from(value, "base64"));
    }
    return map;
  }

  /** @param {Map<string, Buffer>} map */
  function mapToEntriesObj(map) {
    /** @type {Record<string, string>} */
    const obj = {};
    for (const [key, value] of map.entries()) obj[key] = value.toString("base64");
    return obj;
  }

  const initialState = {
    available: true,
    locked: false,
    masterSecret: masterSecret ? Buffer.from(masterSecret) : randomBytes(32),
    entries: entriesToMap({}),
  };

  if (stateFile && !existsSync(stateFile)) {
    const initialDisk = {
      masterSecret: initialState.masterSecret.toString("base64"),
      entries: mapToEntriesObj(initialState.entries),
      removedRefs: [],
    };
    writeFileSync(stateFile, JSON.stringify(initialDisk), { encoding: "utf8", mode: 0o600 });
  }

  const state = sharedState ?? initialState;
  const fake = {
    id: providerId,
    model,
    state,
    calls: { protect: 0, open: 0, remove: 0 },
    removedRefs: /** @type {Record<string, any>[]} */ ([]),
    protectDekDigests: /** @type {string[]} */ ([]),
    openedDekDigests: /** @type {string[]} */ ([]),
    failNextProtect: /** @type {unknown} */ (null),
    failNextOpen: /** @type {unknown} */ (null),
    failRemove: false,

    /** @internal */
    _refresh() {
      if (!stateFile) return;
      const disk = JSON.parse(readFileSync(stateFile, "utf8"));
      state.masterSecret = Buffer.from(disk.masterSecret, "base64");
      state.entries.clear();
      for (const [key, value] of Object.entries(disk.entries ?? {})) {
        state.entries.set(key, Buffer.from(/** @type {string} */ (value), "base64"));
      }
      fake.removedRefs.splice(0, fake.removedRefs.length, ...(disk.removedRefs ?? []));
    },

    /** @internal */
    _persist() {
      if (!stateFile) return;
      const body = JSON.stringify({
        masterSecret: state.masterSecret.toString("base64"),
        entries: mapToEntriesObj(state.entries),
        removedRefs: fake.removedRefs,
      });
      const temporary = `${stateFile}.tmp-${process.pid}`;
      writeFileSync(temporary, body, { encoding: "utf8", mode: 0o600 });
      renameSync(temporary, stateFile);
    },

    /** Simulate moving the ciphertext file to another machine / user profile. */
    simulateWrongMachine() {
      fake._refresh();
      state.masterSecret = randomBytes(32);
      state.entries.clear();
      fake._persist();
    },

    lock() {
      state.locked = true;
    },

    unlock() {
      state.locked = false;
    },

    /** @param {boolean} available */
    setAvailable(available) {
      state.available = Boolean(available);
    },

    /** Delete a key-store item (e.g. operator deleted Keychain item). */
    loseEntry(keyRef) {
      fake._refresh();
      if (keyRef && typeof keyRef.entryId === "string") state.entries.delete(keyRef.entryId);
      fake._persist();
    },

    /** Flip a byte of a stored DEK so openKey returns a valid-length wrong DEK. */
    corruptEntry(keyRef) {
      fake._refresh();
      if (keyRef && typeof keyRef.entryId === "string") {
        const entry = state.entries.get(keyRef.entryId);
        if (entry) {
          const copy = Buffer.from(entry);
          copy[0] = (copy[0] ?? 0) ^ 0xff;
          state.entries.set(keyRef.entryId, copy);
        }
      }
      fake._persist();
    },

    entryCount() {
      fake._refresh();
      return state.entries.size;
    },

    hasEntry(keyRef) {
      fake._refresh();
      return Boolean(keyRef && typeof keyRef.entryId === "string" && state.entries.has(keyRef.entryId));
    },

    /**
     * A second handle backed by the exact same in-memory store, with independent
     * counters. (For cross-process sharing use `stateFile` instead.)
     */
    reattach(newId = providerId) {
      fake._refresh();
      return createFakeProvider({ id: newId, model, sharedState: state, stateFile });
    },

    async protectKey({ dek, context }) {
      fake._refresh();
      fake.calls.protect += 1;
      if (fake.failNextProtect !== null) {
        const injected = fake.failNextProtect;
        fake.failNextProtect = null;
        throw toInjectedError(injected, "PROVIDER_UNAVAILABLE");
      }
      if (!state.available) throw providerError("PROVIDER_UNAVAILABLE", "fake provider unavailable");
      if (state.locked) throw providerError("PROVIDER_LOCKED", "fake provider locked");
      if (!context || context.format !== FORMAT || context.version !== VERSION) {
        throw providerError("PROVIDER_ERROR", "unexpected wrap context for fake provider");
      }
      const input = Buffer.from(dek);
      try {
        if (input.length !== 32) throw providerError("PROVIDER_ERROR", "DEK must be 32 bytes");
        fake.protectDekDigests.push(createHash("sha256").update(input).digest("hex"));
        if (model === "blob") {
          const iv = randomBytes(12);
          const cipher = createCipheriv("aes-256-gcm", state.masterSecret, iv);
          const ct = Buffer.concat([cipher.update(input), cipher.final()]);
          const tag = cipher.getAuthTag();
          return { wrapped: Buffer.concat([iv, tag, ct]).toString("base64") };
        }
        const entryId = randomUUID();
        state.entries.set(entryId, Buffer.from(input));
        fake._persist();
        return { entryId };
      } finally {
        input.fill(0);
      }
    },

    async openKey({ keyRef }) {
      fake._refresh();
      fake.calls.open += 1;
      if (fake.failNextOpen !== null) {
        const injected = fake.failNextOpen;
        fake.failNextOpen = null;
        throw toInjectedError(injected, "PROVIDER_UNAVAILABLE");
      }
      if (!state.available) throw providerError("PROVIDER_UNAVAILABLE", "fake provider unavailable");
      if (state.locked) throw providerError("PROVIDER_LOCKED", "fake provider locked");

      let dek;
      if (model === "blob") {
        if (!keyRef || typeof keyRef.wrapped !== "string") {
          throw providerError("PROVIDER_KEY_MISSING", "wrapped blob missing from keyRef");
        }
        const packed = Buffer.from(keyRef.wrapped, "base64");
        if (packed.length !== 12 + 16 + 32) {
          throw providerError("PROVIDER_KEY_MISSING", "wrapped blob has invalid size");
        }
        const iv = packed.subarray(0, 12);
        const tag = packed.subarray(12, 28);
        const ct = packed.subarray(28);
        try {
          const decipher = createDecipheriv("aes-256-gcm", state.masterSecret, iv);
          decipher.setAuthTag(tag);
          dek = Buffer.concat([decipher.update(ct), decipher.final()]);
        } catch {
          throw providerError("PROVIDER_KEY_MISSING", "wrapped blob cannot be unwrapped by this master key");
        }
      } else {
        if (!keyRef || typeof keyRef.entryId !== "string" || !state.entries.has(keyRef.entryId)) {
          throw providerError("PROVIDER_KEY_MISSING", "key-store entry is missing");
        }
        dek = Buffer.from(state.entries.get(keyRef.entryId));
      }
      fake.openedDekDigests.push(createHash("sha256").update(dek).digest("hex"));
      return dek;
    },
  };

  fake._refresh();

  // `blob` providers are self-contained: removeKey is omitted entirely, matching
  // backends (like DPAPI) that allocate no external key-store item.
  if (model === "keystore") {
    fake.removeKey = async ({ keyRef }) => {
      fake._refresh();
      fake.calls.remove += 1;
      fake.removedRefs.push(structuredClone(keyRef));
      fake._persist();
      if (fake.failRemove) throw providerError("PROVIDER_UNAVAILABLE", "injected removeKey failure");
      if (!state.available) throw providerError("PROVIDER_UNAVAILABLE", "fake provider unavailable");
      if (keyRef && typeof keyRef.entryId === "string") state.entries.delete(keyRef.entryId);
      fake._persist();
    };
  }

  return fake;
}
