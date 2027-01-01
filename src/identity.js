/**
 * Who this machine is, cryptographically.
 *
 * A name is a label a person chose; the **identity is the public key**. Two
 * machines may both call themselves `laptop`, and a peer may rename itself
 * tomorrow, but a key either signed something or did not. So names are for
 * humans and keys are for decisions.
 *
 * That is what makes a record's metadata worth anything. Addresses arrive from
 * the network and would otherwise be a stranger's suggestion about where to
 * find your machine — signed, they are a claim only the holder of that key
 * could make.
 *
 * Ed25519, from Node's own crypto: small keys, small signatures, no
 * dependencies, and no parameters to get wrong.
 *
 * The private key lives apart from the directory. The directory is meant to be
 * read, diffed and pasted into a bug report; a secret in a file people are
 * invited to `cat` is a secret with a short life.
 *
 * The file is written mode 600, and that is worth less on Windows than it reads
 * as: NTFS permissions come from the inherited ACL, and Node's chmod there sets
 * little more than the read-only flag. On Windows the key is protected by the
 * user profile being private, which it normally is and which is not the same
 * guarantee. Anyone who needs a stronger one should keep the state directory
 * somewhere with an ACL they chose, via PEERHAILER_HOME.
 *
 * @module identity
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  verify,
} from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";

import { defaultStatePath } from "./state.js";
import { generateSealKeyPair } from "./sealing.js";

/** @param {string} [statePath] */
export function defaultIdentityPath(statePath = defaultStatePath()) {
  return join(dirname(statePath), "identity.json");
}

const OFFLINE_IDENTITY_MAX_BYTES = 64 * 1024;

/**
 * Read a bounded regular file without first blocking on a FIFO or other special
 * file. O_NONBLOCK is harmless for regular files and is used where Node exposes it;
 * the descriptor is checked before any read. The size is checked again through the
 * read bound so growth after fstat cannot produce an unbounded allocation or read.
 *
 * This is an internal shared boundary for offline backup files, not a replacement
 * for the normal initializing/migrating identity loader.
 *
 * @param {string} path
 * @param {number} maxBytes
 * @param {string} label
 * @returns {string}
 */
export function readBoundedRegularFile(path, maxBytes, label) {
  let fd;
  try {
    fd = openSync(path, fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0));
  } catch (cause) {
    const error = new Error(`could not read ${label} ${path}`, { cause });
    const code = /** @type {NodeJS.ErrnoException} */ (cause)?.code;
    if (code !== undefined) Object.assign(error, { code });
    throw error;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error(`${label} must be a regular file`);
    if (stat.size > maxBytes) throw new Error(`${label} exceeds ${maxBytes} bytes`);
    const buffer = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const count = readSync(fd, buffer, offset, buffer.length - offset, null);
      if (count === 0) break;
      offset += count;
    }
    if (offset > maxBytes) throw new Error(`${label} exceeds ${maxBytes} bytes`);
    return buffer.subarray(0, offset).toString("utf8");
  } finally {
    closeSync(fd);
  }
}

/**
 * One spelling of a key, so comparisons mean what they look like.
 *
 * PEM text differs harmlessly between sources: a generated key ends with a
 * newline, one read from a file may not, and one pasted through a form may have
 * either. Comparing raw strings makes a key unequal to itself and surfaces as a
 * peer being refused for presenting "a different key" — true only of the
 * whitespace.
 *
 * @param {unknown} key
 * @returns {string | null}
 */
export function normalizeKey(key) {
  if (typeof key !== "string") return null;
  const trimmed = key.trim();
  return trimmed.length > 0 ? trimmed.replace(/\r\n/g, "\n") : null;
}

/**
 * @param {unknown} left
 * @param {unknown} right
 */
export function sameKey(left, right) {
  const a = normalizeKey(left);
  const b = normalizeKey(right);
  return a !== null && a === b;
}

/**
 * Whether two keys are the same *identity* — compared by their canonical SPKI DER, not
 * their PEM text. Two valid PEM encodings of one key (different line wrapping) are equal
 * here though `sameKey` (PEM-text) calls them different. Use this wherever a *key*, not a
 * byte-identical record, is what matters — e.g. matching a routing destination (keyed by
 * the DER-canonical key id) to the admitted records that prove it. A key that will not
 * parse compares unequal rather than throwing.
 *
 * @param {unknown} left
 * @param {unknown} right
 */
export function sameCanonicalKey(left, right) {
  try {
    const a = createPublicKey(/** @type {any} */ (left)).export({ type: "spki", format: "der" });
    const b = createPublicKey(/** @type {any} */ (right)).export({ type: "spki", format: "der" });
    return a.equals(b);
  } catch {
    return false;
  }
}

/**
 * A stable, human-checkable short form of a public key.
 *
 * For reading down a phone line or comparing on a screen — the moment where a
 * person decides whether the machine answering is the one they meant.
 *
 * @param {string} publicKey
 */
export function fingerprint(publicKey) {
  // A hash, not a slice of the key: every Ed25519 SPKI key begins with the same
  // ASN.1 header, so the first characters are identical across all of them and
  // a fingerprint made from them would compare equal between different
  // machines — exactly backwards from the job.
  const digest = createHash("sha256")
    .update(normalizeKey(publicKey) ?? "")
    .digest("base64url")
    .slice(0, 20);
  return digest.match(/.{1,5}/g)?.join("-") ?? digest;
}

/**
 * A machine's identity: the Ed25519 signing key that *is* the identity, plus an
 * X25519 **sealing** key. The signing key signs (hails, and seal-then-sign, so a
 * sealed block's `from` is this identity); the sealing key is what peers encrypt to
 * when they seal content for this machine (docs/sealing.md, suite A).
 * @returns {{publicKey: string, privateKey: string, sealPublicKey: string, sealPrivateKey: string}}
 */
export function generateIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const seal = generateSealKeyPair();
  return {
    publicKey: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    sealPublicKey: seal.publicKey,
    sealPrivateKey: seal.privateKey,
  };
}

/**
 * Exactly one SPKI public-key PEM block, with no private key, second key, or
 * other trailing material. Node's createPublicKey deliberately accepts all of
 * those and takes the first usable key, so parsing alone is not a representation
 * boundary. The decoded payload is also checked below against the parsed key's
 * canonical SPKI DER, so extra bytes cannot hide inside an otherwise single block.
 * Formatting remains liberal: LF/CRLF, alternate base64 line wrapping, and
 * surrounding whitespace are valid and their original text is retained for
 * fingerprint compatibility.
 */
const SINGLE_PUBLIC_KEY_PEM =
  /^\s*-----BEGIN PUBLIC KEY-----[ \t]*\r?\n([A-Za-z0-9+/= \t\r\n]+)-----END PUBLIC KEY-----[ \t]*\s*$/;
const STRICT_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * Check that a persisted pair has the expected algorithm and that the private key
 * actually derives the public key beside it. Parsing alone is not enough: a valid
 * but mismatched pair would make the node publish one identity and sign as another.
 *
 * @param {unknown} publicPem
 * @param {unknown} privatePem
 * @param {"ed25519" | "x25519"} algorithm
 * @param {string} label
 */
function validateKeyPair(publicPem, privatePem, algorithm, label) {
  if (typeof publicPem !== "string" || typeof privatePem !== "string") {
    throw new Error(`${label} public and private keys must be strings`);
  }
  const pem = SINGLE_PUBLIC_KEY_PEM.exec(publicPem);
  if (!pem) {
    throw new Error(`${label} public key must contain exactly one PEM public-key block and no additional material`);
  }
  const base64 = (pem[1] ?? "").replace(/[ \t\r\n]/g, "");
  if (base64.length === 0 || !STRICT_BASE64.test(base64)) {
    throw new Error(`${label} public key PEM payload is not strict canonical base64`);
  }
  const decoded = Buffer.from(base64, "base64");
  // The round-trip also rejects non-zero unused bits in the final base64
  // character, which Buffer's deliberately lenient decoder would otherwise hide.
  if (decoded.toString("base64") !== base64) {
    throw new Error(`${label} public key PEM payload is not strict canonical base64`);
  }

  let publicKey;
  let privateKey;
  try {
    publicKey = createPublicKey(publicPem);
    privateKey = createPrivateKey(privatePem);
  } catch (cause) {
    throw new Error(`${label} key material is malformed`, { cause });
  }
  if (publicKey.asymmetricKeyType !== algorithm || privateKey.asymmetricKeyType !== algorithm) {
    throw new Error(`${label} keys must both be ${algorithm}`);
  }

  const published = publicKey.export({ type: "spki", format: "der" });
  if (!decoded.equals(published)) {
    throw new Error(`${label} public key PEM payload must equal its canonical SPKI DER bytes`);
  }
  const derived = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  if (!published.equals(derived)) throw new Error(`${label} public and private keys do not match`);
}

/**
 * Validate the key material shared by the daemon loader and offline backups.
 * Legacy loading may permit two absent sealing fields; backup and recovery never
 * may, because they must neither migrate nor silently drop half of the identity.
 *
 * @param {any} stored
 * @param {boolean} requireSealing
 */
function validateIdentityFields(stored, requireSealing) {
  validateKeyPair(stored.publicKey, stored.privateKey, "ed25519", "identity");
  const hasSealPublic = stored.sealPublicKey !== undefined;
  const hasSealPrivate = stored.sealPrivateKey !== undefined;
  if (hasSealPublic !== hasSealPrivate) {
    throw new Error("sealing public and private keys must either both be present or both be absent (legacy)");
  }
  if (requireSealing && !hasSealPublic) {
    throw new Error("a complete identity requires both Ed25519 and X25519 key pairs");
  }
  if (hasSealPublic) {
    validateKeyPair(stored.sealPublicKey, stored.sealPrivateKey, "x25519", "sealing");
  }
}

/**
 * Validate and return exactly the four fields carried by a version-1 backup.
 * The original public PEM strings are returned verbatim, including line endings
 * and wrapping, so their existing fingerprints remain unchanged.
 *
 * @param {unknown} stored
 * @returns {{publicKey: string, privateKey: string, sealPublicKey: string, sealPrivateKey: string}}
 */
export function validateCompleteIdentity(stored) {
  if (stored === null || typeof stored !== "object" || Array.isArray(stored)) {
    throw new Error("identity is not an identity object");
  }
  const value = /** @type {any} */ (stored);
  validateIdentityFields(value, true);
  return {
    publicKey: value.publicKey,
    privateKey: value.privateKey,
    sealPublicKey: value.sealPublicKey,
    sealPrivateKey: value.sealPrivateKey,
  };
}

/**
 * Read and validate an existing identity. Null means only ENOENT; every other
 * outcome is either a sound identity (possibly a legacy one) or a loud error.
 *
 * @param {string} path
 * @param {{offline?: boolean}} [options]
 */
function readIdentity(path, { offline = false } = {}) {
  const refusal = offline ? "refusing to use it offline" : "refusing to replace it";
  let text;
  try {
    text = offline
      ? readBoundedRegularFile(path, OFFLINE_IDENTITY_MAX_BYTES, "offline identity")
      : readFileSync(path, "utf8");
  } catch (cause) {
    const code = /** @type {NodeJS.ErrnoException} */ (cause)?.code;
    if (code === "ENOENT") return null;
    // Never overwrite a key we merely failed to read: a transient error must
    // not become a new identity that every peer then rejects. Offline callers
    // also need the bounded-reader cause to distinguish special files and size
    // failures from an ordinary open error.
    if (offline) {
      const detail = cause instanceof Error ? cause.message : String(cause);
      throw new Error(`[identity] ${path}: ${detail}; ${refusal}`, { cause });
    }
    throw new Error(`[identity] could not read ${path}; ${refusal}`, { cause });
  }

  let stored;
  try {
    stored = JSON.parse(text);
  } catch (cause) {
    throw new Error(`[identity] ${path} is malformed; ${refusal}`, { cause });
  }
  if (stored === null || typeof stored !== "object" || Array.isArray(stored)) {
    throw new Error(`[identity] ${path} is not an identity object; ${refusal}`);
  }

  try {
    validateIdentityFields(stored, false);
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new Error(`[identity] ${path}: ${detail}; ${refusal}`, { cause });
  }
  return stored;
}

/**
 * Read an existing complete identity without initialization, migration, an
 * EXPECT_ID check, or any write. This is the offline backup/recovery boundary:
 * missing and legacy files are errors here rather than loadIdentity triggers.
 *
 * @param {string} [path]
 * @returns {{publicKey: string, privateKey: string, sealPublicKey: string, sealPrivateKey: string}}
 */
export function readCompleteIdentity(path = defaultIdentityPath()) {
  const stored = readIdentity(path, { offline: true });
  if (stored === null) {
    throw new Error(`[identity] ${path} is missing; refusing to use it offline`);
  }
  try {
    return validateCompleteIdentity(stored);
  } catch (cause) {
    const detail = cause instanceof Error ? cause.message : String(cause);
    throw new Error(`[identity] ${path}: ${detail}; refusing to use it offline`, { cause });
  }
}

/**
 * Check an operator-pinned fingerprint before migration or any directory write.
 * EXPECT_ID is a prefix so an operator can copy a shortened fingerprint, but an
 * empty prefix is not a meaningful pin and must never become a match-everything.
 *
 * @param {any} stored
 * @param {string} path
 * @param {string | undefined} expectId
 */
function checkExpectedFingerprint(stored, path, expectId) {
  if (expectId === undefined) return;
  const actual = fingerprint(stored.publicKey);
  if (!actual.startsWith(expectId)) {
    throw new Error(`[identity] ${path} fingerprint ${actual} does not match expected ${expectId}; refusing to start`);
  }
}

const MIGRATION_LOCK_RETRY_MS = 25;
const MIGRATION_LOCK_TIMEOUT_MS = 10_000;

/**
 * Serialize legacy sealing-key migration. Unlike the directory's best-effort
 * writer lock, identity migration never proceeds lock-less and never steals a
 * lock: an unexplained holder fails closed instead of risking two persisted
 * sealing keys. The caller re-reads the identity inside this critical section.
 *
 * @template T
 * @param {string} path
 * @param {() => T} migrate
 * @returns {T}
 */
function withMigrationLock(path, migrate) {
  const lockPath = `${path}.migration.lock`;
  mkdirSync(dirname(path), { recursive: true });
  const deadline = Date.now() + MIGRATION_LOCK_TIMEOUT_MS;

  for (;;) {
    try {
      closeSync(openSync(lockPath, "wx", 0o600));
      break;
    } catch (cause) {
      if (/** @type {NodeJS.ErrnoException} */ (cause)?.code !== "EEXIST") throw cause;
      if (Date.now() >= deadline) {
        throw new Error(`[identity] timed out waiting to migrate ${path}; refusing to replace it`, { cause });
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, MIGRATION_LOCK_RETRY_MS);
    }
  }

  try {
    return migrate();
  } finally {
    rmSync(lockPath, { force: true });
  }
}

/**
 * Load this machine's identity, generating one the first time.
 *
 * Generating on first use rather than asking: a key nobody has to think about
 * is a key that exists, and a setup step people skip protects nothing. An
 * established node can opt out of that convenience with `refuseNewIdentity`.
 * Existing files are never replaced just because they are malformed or invalid.
 * `expectId` defaults to the deployment's EXPECT_ID environment pin, so a daemon
 * launched with that environment enforces the same pre-write check as its preflight.
 *
 * @param {string} [path]
 * @param {{log?: (message: string) => void, refuseNewIdentity?: boolean, expectId?: string | undefined}} [options]
 * @returns {{publicKey: string, privateKey: string, sealPublicKey: string, sealPrivateKey: string, created: boolean}}
 */
export function loadIdentity(
  path = defaultIdentityPath(),
  { log = () => {}, refuseNewIdentity = false, expectId = process.env.EXPECT_ID || undefined } = {},
) {
  if (expectId !== undefined && (typeof expectId !== "string" || expectId.length === 0)) {
    throw new Error("[identity] expected identity fingerprint prefix must not be empty");
  }

  const stored = readIdentity(path);
  if (stored === null) {
    if (expectId !== undefined) {
      throw new Error(`[identity] ${path} is missing; cannot match EXPECT_ID, refusing to create a new identity`);
    }
    if (refuseNewIdentity) {
      throw new Error(`[identity] ${path} is missing; refusing to create a new identity (--refuse-new-identity)`);
    }

    const identity = generateIdentity();
    try {
      createIdentity(identity, path);
    } catch (cause) {
      const code = /** @type {NodeJS.ErrnoException} */ (cause)?.code;
      if (code !== "EEXIST") throw cause;
      // Another process won first initialization. Its fully-written file was
      // linked into place atomically, so load that one rather than returning a
      // private key which the next restart would no longer find.
      return loadIdentity(path, { log, refuseNewIdentity: true, expectId });
    }
    log(`[identity] generated ${fingerprint(identity.publicKey)}`);
    return { ...identity, created: true };
  }

  // This check deliberately precedes legacy migration. The CLI also loads its
  // identity before constructing or persisting directory state, so an EXPECT_ID
  // mismatch cannot mutate either file before refusing startup.
  checkExpectedFingerprint(stored, path, expectId);

  if (stored.sealPublicKey !== undefined) {
    return {
      publicKey: stored.publicKey,
      privateKey: stored.privateKey,
      sealPublicKey: stored.sealPublicKey,
      sealPrivateKey: stored.sealPrivateKey,
      created: false,
    };
  }

  return withMigrationLock(path, () => {
    // Another process may have completed migration while this one waited. Its
    // persisted pair is authoritative; never return this process's losing key.
    const current = readIdentity(path);
    if (current === null) {
      throw new Error(`[identity] ${path} disappeared during migration; refusing to replace it`);
    }
    checkExpectedFingerprint(current, path, expectId);
    if (current.sealPublicKey !== undefined) {
      return {
        publicKey: current.publicKey,
        privateKey: current.privateKey,
        sealPublicKey: current.sealPublicKey,
        sealPrivateKey: current.sealPrivateKey,
        created: false,
      };
    }

    // A valid identity created before sealing existed gains an X25519 sealing
    // key exactly once, saved beside unchanged signing keys. Invalid signing
    // material or half a sealing pair never reaches this migration.
    const seal = generateSealKeyPair();
    const migrated = { ...current, sealPublicKey: seal.publicKey, sealPrivateKey: seal.privateKey };
    saveIdentity(migrated, path);
    log(`[identity] added an X25519 sealing key to ${fingerprint(current.publicKey)}`);
    return { ...migrated, created: false };
  });
}

/**
 * Write a complete temporary identity, ready for an atomic rename or link.
 * @param {{publicKey: string, privateKey: string, sealPublicKey?: string, sealPrivateKey?: string}} identity
 * @param {string} path
 */
function writeTemporaryIdentity(identity, path) {
  mkdirSync(dirname(path), { recursive: true });
  const temporary = `${path}.tmp-${process.pid}-${randomUUID()}`;
  writeFileSync(temporary, `${JSON.stringify(identity, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
  chmodSync(temporary, 0o600);
  return temporary;
}

/**
 * Claim a missing identity path without replacing another initializer's file.
 * A hard link publishes only a complete temporary file and fails with EEXIST if
 * another process got there first; rename alone would be last-writer-wins.
 *
 * @param {{publicKey: string, privateKey: string, sealPublicKey: string, sealPrivateKey: string}} identity
 * @param {string} path
 */
function createIdentity(identity, path) {
  const temporary = writeTemporaryIdentity(identity, path);
  try {
    linkSync(temporary, path);
  } finally {
    rmSync(temporary, { force: true });
  }
}

/**
 * @param {{publicKey: string, privateKey: string, sealPublicKey?: string, sealPrivateKey?: string}} identity
 * @param {string} [path]
 */
export function saveIdentity(identity, path = defaultIdentityPath()) {
  const temporary = writeTemporaryIdentity(identity, path);
  try {
    renameSync(temporary, path);
  } finally {
    rmSync(temporary, { force: true });
  }
  return path;
}

/**
 * Canonical bytes for a payload, so both sides sign the same thing.
 *
 * Key order and absent-versus-null are exactly the differences that make a
 * signature verify on one machine and fail on another, so neither is left to
 * `JSON.stringify`.
 *
 * @param {unknown} payload
 * @returns {string}
 */
export function canonicalize(payload) {
  if (payload === null || typeof payload !== "object") return JSON.stringify(payload) ?? "null";
  if (Array.isArray(payload)) return `[${payload.map(canonicalize).join(",")}]`;
  const entries = Object.entries(/** @type {Record<string, unknown>} */ (payload))
    .filter(([, value]) => value !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  return `{${entries.map(([key, value]) => `${JSON.stringify(key)}:${canonicalize(value)}`).join(",")}}`;
}

/**
 * @param {unknown} payload
 * @param {string} privateKey
 * @returns {string} base64 signature
 */
export function signPayload(payload, privateKey) {
  return sign(null, Buffer.from(canonicalize(payload), "utf8"), createPrivateKey(privateKey)).toString(
    "base64",
  );
}

/**
 * @param {unknown} payload
 * @param {string} signature base64
 * @param {string} publicKey
 */
export function verifyPayload(payload, signature, publicKey) {
  if (typeof signature !== "string" || typeof publicKey !== "string") return false;
  try {
    return verify(
      null,
      Buffer.from(canonicalize(payload), "utf8"),
      createPublicKey(publicKey),
      Buffer.from(signature, "base64"),
    );
  } catch {
    // A malformed key or signature is a failed verification, not a crash: it
    // arrives from the network, where malformed is a thing that happens.
    return false;
  }
}
