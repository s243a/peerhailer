/**
 * Machine-local encrypted identity storage at rest — isolated prototype.
 *
 * NOT WIRED. Nothing in `src/identity.js`, `bin/hail.js`, `src/index.js`, or
 * `package.json` imports this module. There is no default path, no default
 * provider, no subprocess or OS keystore call, and no fallback to plaintext or
 * identity generation. Every function requires an explicit path and an explicit
 * storage provider supplied by the caller.
 *
 * What is protected: the complete four-field identity (Ed25519 public/private
 * PEM and X25519 sealing public/private PEM) encrypted as one payload under one
 * fresh 32-byte data-encryption key (DEK) and one fresh 12-byte IV per seal with
 * AES-256-GCM. A fresh DEK per seal means no DEK is ever reused across two
 * encryptions, so nonce reuse is impossible by construction without counters.
 *
 * What wraps the DEK is a provider's business. Two archetypes fit one interface:
 * - `blob`: the provider returns a self-contained wrapped-DEK blob in `keyRef`
 *   (DPAPI, TPM-sealed blob). Nothing external is allocated, so no cleanup of
 *   external key entries is needed.
 * - `keystore`: the provider stores the DEK as an item in an OS key store and
 *   returns a non-secret locator in `keyRef` (Keychain / Secret Service item).
 *   Uncommitted locators can be cleaned up best-effort via `removeKey`, and only
 *   when they are provably not referenced by live or retained ciphertext.
 *
 * Portable passphrase backups (`peerhailer-identity-backup` in
 * `src/identityBackup.js`) are a different format and threat boundary. They are
 * deliberately cross-machine; this envelope is bound to one machine/user's
 * provider and must never decrypt as a backup or vice versa.
 *
 * @module identityAtRest
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  randomUUID,
} from "node:crypto";
import {
  closeSync,
  fchmodSync,
  fsyncSync,
  lstatSync,
  linkSync,
  openSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";

import { fingerprint, readBoundedRegularFile, validateCompleteIdentity } from "./identity.js";

export const AT_REST_FORMAT = "peerhailer-identity-at-rest";
export const AT_REST_VERSION = 1;
export const MIGRATION_FORMAT = "peerhailer-identity-at-rest-migration";
export const MIGRATION_VERSION = 1;

export const AT_REST_LIMITS = Object.freeze({
  archiveBytes: 64 * 1024,
  plaintextBytes: 16 * 1024,
  keyRefBytes: 32 * 1024,
  keyRefMaxDepth: 16,
  journalBytes: 16 * 1024,
  keyBytes: 32,
  ivBytes: 12,
  tagBytes: 16,
});

const AES_256_GCM = "aes-256-gcm";
const STRICT_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const HEX_256 = /^[0-9a-f]{64}$/;
const PROVIDER_ID = /^[A-Za-z0-9._-]{1,128}$/;
const IDENTITY_FIELDS = ["publicKey", "privateKey", "sealPublicKey", "sealPrivateKey"];
const JOURNAL_FIELDS = [
  "format",
  "version",
  "state",
  "providerId",
  "identityDigest",
  "publicFingerprint",
  "stagingSha256",
];

/**
 * @typedef {Object} CompleteIdentity
 * @property {string} publicKey
 * @property {string} privateKey
 * @property {string} sealPublicKey
 * @property {string} sealPrivateKey
 */

/**
 * @typedef {Object} AtRestKeyProvider
 * @property {string} id
 * @property {(request: { dek: Buffer, context: { format: string, version: number } }) => Promise<Record<string, any>>} protectKey
 * @property {(request: { keyRef: Record<string, any> }) => Promise<Buffer | Uint8Array>} openKey
 * @property {(request: { keyRef: Record<string, any> }) => Promise<void>} [removeKey]
 */

/**
 * @typedef {Object} AtRestEnvelope
 * @property {string} format
 * @property {number} version
 * @property {{ id: string }} provider
 * @property {Record<string, any>} keyRef
 * @property {{ name: string, iv: string, tag: string }} cipher
 * @property {string} ciphertext
 */

/**
 * @typedef {Object} MigrationJournal
 * @property {string} format
 * @property {number} version
 * @property {"prepared" | "verified"} state
 * @property {string} providerId
 * @property {string} identityDigest
 * @property {string} publicFingerprint
 * @property {string | null} stagingSha256
 */

/**
 * @param {string} code
 * @param {string} message
 * @param {{ cause?: unknown }} [options]
 */
function atRestError(code, message, options = {}) {
  const error =
    options.cause === undefined
      ? new Error(message)
      : new Error(message, { cause: options.cause });
  return Object.assign(error, { code });
}

/** @param {unknown} cause */
function codeOf(cause) {
  return /** @type {NodeJS.ErrnoException | undefined} */ (cause)?.code;
}

/**
 * @param {unknown} cause
 * @returns {cause is Error & { code: string }}
 */
function isAtRestCodeError(cause) {
  return cause instanceof Error && typeof codeOf(cause) === "string" && String(codeOf(cause)).startsWith("ERR_AT_REST_");
}

/**
 * @param {unknown} value
 * @param {string[]} fields
 * @param {string} label
 * @param {string} [code]
 */
function exactObject(value, fields, label, code = "ERR_AT_REST_INVALID_ENVELOPE") {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw atRestError(code, `${label} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...fields].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw atRestError(code, `${label} must contain exactly: ${fields.join(", ")}`);
  }
  return /** @type {Record<string, any>} */ (value);
}

/**
 * @param {unknown} value
 * @returns {value is Record<string, any>}
 */
function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Validate that a `keyRef` is bounded plain JSON and return a copy whose object
 * keys are sorted recursively. Canonical key order means harmless JSON
 * reformatting (or a reordered locator object) does not change the AAD bytes,
 * while any change to a key or value still fails GCM authentication.
 *
 * @param {unknown} value
 * @param {number} [depth]
 * @returns {any}
 */
function canonicalKeyRef(value, depth = 1) {
  if (depth > AT_REST_LIMITS.keyRefMaxDepth) {
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", `keyRef exceeds maximum depth ${AT_REST_LIMITS.keyRefMaxDepth}`);
  }
  if (value === null || typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", "keyRef numbers must be finite");
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((entry) => canonicalKeyRef(entry, depth + 1));
  }
  if (isPlainObject(value)) {
    const record = /** @type {Record<string, unknown>} */ (value);
    /** @type {Record<string, any>} */
    const out = {};
    for (const key of Object.keys(record).sort()) {
      out[key] = canonicalKeyRef(record[key], depth + 1);
    }
    return out;
  }
  throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", "keyRef must be plain JSON");
}

/** @param {unknown} rawKeyRef */
function normalizeKeyRef(rawKeyRef) {
  if (!isPlainObject(rawKeyRef)) {
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", "provider keyRef must be a plain object");
  }
  const keyRef = canonicalKeyRef(rawKeyRef);
  const encoded = Buffer.from(JSON.stringify(keyRef), "utf8");
  const byteLength = encoded.length;
  encoded.fill(0);
  if (byteLength === 0 || byteLength > AT_REST_LIMITS.keyRefBytes) {
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", `keyRef exceeds ${AT_REST_LIMITS.keyRefBytes} bytes`);
  }
  return keyRef;
}

/**
 * @param {unknown} value
 * @param {string} label
 * @param {number} minBytes
 * @param {number} maxBytes
 */
function decodeBase64(value, label, minBytes, maxBytes) {
  const maxChars = Math.ceil(maxBytes / 3) * 4;
  if (typeof value !== "string" || value.length > maxChars || !STRICT_BASE64.test(value)) {
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", `${label} is not canonical base64`);
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.length < minBytes || decoded.length > maxBytes || decoded.toString("base64") !== value) {
    decoded.fill(0);
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", `${label} has an invalid decoded length`);
  }
  return decoded;
}

/**
 * @param {string} value
 * @param {string} label
 */
function requireExplicitPath(value, label) {
  if (typeof value !== "string" || value.length === 0 || value.includes("\0")) {
    throw atRestError("ERR_AT_REST_INVALID_PATH", `${label} must be a non-empty path without NUL bytes`);
  }
  if (value.endsWith("/") || value.endsWith("\\")) {
    throw atRestError("ERR_AT_REST_INVALID_PATH", `${label} must not end with a path separator: ${value}`);
  }
  return value;
}

/** @param {string} targetPath */
function requireExistingParent(targetPath) {
  const parent = dirname(targetPath);
  let stat;
  try {
    stat = statSync(parent);
  } catch (cause) {
    throw atRestError("ERR_AT_REST_INVALID_PATH", `parent directory does not exist for ${targetPath}`, {
      cause,
    });
  }
  if (!stat.isDirectory()) {
    throw atRestError("ERR_AT_REST_INVALID_PATH", `parent is not a directory for ${targetPath}`);
  }
}

/**
 * Write via an unpredictable same-directory temporary file (0600, fsync'd), then
 * publish with hard-link no-overwrite or atomic rename. Parent directories are
 * never created implicitly. `targetPath` itself is replaced, never written
 * through a symlink.
 *
 * @param {string} targetPath
 * @param {string} body
 * @param {{ overwrite: boolean, conflictCode?: string }} options
 */
function writeFileAtomicDurable(targetPath, body, options) {
  requireExplicitPath(targetPath, "output path");
  requireExistingParent(targetPath);
  const temporary = `${targetPath}.tmp-${process.pid}-${randomUUID()}`;
  let created = false;
  try {
    const fd = openSync(temporary, "wx", 0o600);
    created = true;
    try {
      fchmodSync(fd, 0o600);
      writeFileSync(fd, body, "utf8");
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    if (options.overwrite) {
      renameSync(temporary, targetPath);
    } else {
      try {
        linkSync(temporary, targetPath);
      } catch (cause) {
        if (codeOf(cause) === "EEXIST") {
          throw atRestError(
            options.conflictCode ?? "ERR_AT_REST_ALREADY_EXISTS",
            `refusing to overwrite existing file ${targetPath}`,
            { cause },
          );
        }
        throw cause;
      }
    }
    bestEffortDirFsync(dirname(targetPath));
  } catch (cause) {
    if (isAtRestCodeError(cause)) throw cause;
    throw atRestError("ERR_AT_REST_WRITE", `could not write ${targetPath}`, { cause });
  } finally {
    if (created) rmSync(temporary, { force: true });
  }
}

/** @param {string} directory */
function bestEffortDirFsync(directory) {
  try {
    const fd = openSync(directory, "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    /* directory fsync is unsupported on some platforms; atomicity is unchanged */
  }
}

/**
 * @param {string} path
 * @param {number} maxBytes
 * @param {string} label
 * @returns {string | null} null only for ENOENT
 */
function readOptionalBounded(path, maxBytes, label) {
  try {
    return readBoundedRegularFile(path, maxBytes, label);
  } catch (cause) {
    if (codeOf(cause) === "ENOENT") return null;
    throw atRestError("ERR_AT_REST_READ", `could not safely read ${label} ${path}`, { cause });
  }
}

/** @param {string} identityPath */
export function atRestJournalPath(identityPath) {
  return `${requireExplicitPath(identityPath, "identityPath")}.at-rest-migration.json`;
}

/** @param {string} identityPath */
export function atRestStagingPath(identityPath) {
  return `${requireExplicitPath(identityPath, "identityPath")}.at-rest-staging`;
}

/**
 * Bind AAD to format, version, provider id, canonical keyRef, cipher and IV.
 * @param {string} providerId
 * @param {Record<string, any>} keyRef
 * @param {string} ivBase64
 */
function buildAad(providerId, keyRef, ivBase64) {
  return Buffer.from(
    JSON.stringify([
      AT_REST_FORMAT,
      AT_REST_VERSION,
      providerId,
      keyRef,
      AES_256_GCM,
      ivBase64,
    ]),
    "utf8",
  );
}

/** @param {unknown} provider */
function validateProvider(provider) {
  if (!isPlainObject(provider) || typeof provider.id !== "string" || !PROVIDER_ID.test(provider.id)) {
    throw atRestError("ERR_AT_REST_PROVIDER_INVALID", "provider.id must be a non-empty token");
  }
  if (typeof provider.protectKey !== "function" || typeof provider.openKey !== "function") {
    throw atRestError("ERR_AT_REST_PROVIDER_INVALID", "provider must implement protectKey and openKey");
  }
  if (provider.removeKey !== undefined && typeof provider.removeKey !== "function") {
    throw atRestError("ERR_AT_REST_PROVIDER_INVALID", "provider.removeKey must be a function when present");
  }
  return /** @type {AtRestKeyProvider} */ (provider);
}

/** @param {unknown} expectId */
function validateExpectId(expectId) {
  if (expectId !== undefined && (typeof expectId !== "string" || expectId.length === 0)) {
    throw atRestError("ERR_AT_REST_INVALID_ARGUMENT", "expectId must be a non-empty fingerprint prefix");
  }
}

/**
 * Encrypt one complete identity (Ed25519 + X25519, exact PEM strings) into a
 * version-1 machine-local envelope. Pure in memory: no filesystem or OS access.
 *
 * @param {{ identity: unknown, provider: AtRestKeyProvider }} options
 * @returns {Promise<AtRestEnvelope>}
 */
export async function sealIdentityAtRest({ identity, provider }) {
  const p = validateProvider(provider);
  /** @type {CompleteIdentity} */
  let validated;
  try {
    validated = validateCompleteIdentity(identity);
  } catch (cause) {
    throw atRestError("ERR_AT_REST_INVALID_IDENTITY", "identity is not a complete valid Ed25519 + X25519 identity", {
      cause,
    });
  }
  const plaintext = Buffer.from(JSON.stringify(validated), "utf8");
  const dek = randomBytes(AT_REST_LIMITS.keyBytes);
  const iv = randomBytes(AT_REST_LIMITS.ivBytes);
  try {
    if (plaintext.length > AT_REST_LIMITS.plaintextBytes) {
      throw atRestError("ERR_AT_REST_INVALID_IDENTITY", "identity plaintext exceeds size limit");
    }
    /** @type {Record<string, any>} */
    let rawKeyRef;
    try {
      rawKeyRef = await p.protectKey({
        dek: Buffer.from(dek),
        context: { format: AT_REST_FORMAT, version: AT_REST_VERSION },
      });
    } catch (cause) {
      throw mapProviderError(cause, "protectKey");
    }
    try {
      const keyRef = normalizeKeyRef(rawKeyRef);
      const ivBase64 = iv.toString("base64");
      const aad = buildAad(p.id, keyRef, ivBase64);
      const cipher = createCipheriv(AES_256_GCM, dek, iv);
      cipher.setAAD(aad);
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      return {
        format: AT_REST_FORMAT,
        version: AT_REST_VERSION,
        provider: { id: p.id },
        keyRef,
        cipher: { name: AES_256_GCM, iv: ivBase64, tag: tag.toString("base64") },
        ciphertext: ciphertext.toString("base64"),
      };
    } catch (cause) {
      await bestEffortRemoveKey(p, rawKeyRef);
      throw cause;
    }
  } finally {
    dek.fill(0);
    plaintext.fill(0);
  }
}

/**
 * @param {unknown} cause
 * @param {string} operation
 */
function mapProviderError(cause, operation) {
  const code = codeOf(cause);
  if (code === "PROVIDER_KEY_MISSING") {
    return atRestError(
      "ERR_AT_REST_PROVIDER_KEY_MISSING",
      `at-rest provider key is missing (cannot unwrap DEK during ${operation})`,
      { cause },
    );
  }
  if (code === "PROVIDER_LOCKED") {
    return atRestError("ERR_AT_REST_PROVIDER_LOCKED", `at-rest provider is locked (during ${operation})`, {
      cause,
    });
  }
  if (code === "PROVIDER_UNAVAILABLE") {
    return atRestError("ERR_AT_REST_PROVIDER_UNAVAILABLE", `at-rest provider is unavailable (during ${operation})`, {
      cause,
    });
  }
  if (isAtRestCodeError(cause)) return cause;
  return atRestError("ERR_AT_REST_PROVIDER_ERROR", `at-rest provider failed during ${operation}`, { cause });
}

/**
 * Best-effort cleanup of an uncommitted external key entry. Never throws: a
 * cleanup failure must never block aborting a migration or turn a safe failure
 * into a crash loop. Callers must only pass keyRefs not referenced by live or
 * retained ciphertext.
 *
 * @param {AtRestKeyProvider} provider
 * @param {unknown} rawKeyRef
 */
async function bestEffortRemoveKey(provider, rawKeyRef) {
  if (typeof provider.removeKey !== "function" || !isPlainObject(rawKeyRef)) return;
  try {
    // Shallow copy, NOT canonicalKeyRef: cleanup is often needed precisely when
    // keyRef failed strict JSON validation (e.g. an extra undefined property).
    await provider.removeKey({ keyRef: { ...rawKeyRef } });
  } catch {
    /* orphan key-store entry is harmless metadata without a usable reference */
  }
}

/**
 * Validate an envelope's untrusted outer shape before any provider call or
 * allocation. Returns canonical pieces and decoded iv/tag/ciphertext.
 *
 * @param {unknown} envelope
 */
function validateEnvelopeShape(envelope) {
  const outer = exactObject(
    envelope,
    ["format", "version", "provider", "keyRef", "cipher", "ciphertext"],
    "identity at-rest envelope",
  );
  if (outer.format !== AT_REST_FORMAT || outer.version !== AT_REST_VERSION) {
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", "identity at-rest format or version is not supported");
  }
  const providerRef = exactObject(outer.provider, ["id"], "identity at-rest provider");
  if (typeof providerRef.id !== "string" || !PROVIDER_ID.test(providerRef.id)) {
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", "identity at-rest provider id is invalid");
  }
  const keyRef = normalizeKeyRef(outer.keyRef);
  const cipher = exactObject(outer.cipher, ["name", "iv", "tag"], "identity at-rest cipher");
  if (cipher.name !== AES_256_GCM) {
    throw atRestError("ERR_AT_REST_INVALID_ENVELOPE", "identity at-rest cipher is not supported");
  }
  const iv = decodeBase64(cipher.iv, "identity at-rest iv", AT_REST_LIMITS.ivBytes, AT_REST_LIMITS.ivBytes);
  const tag = decodeBase64(cipher.tag, "identity at-rest tag", AT_REST_LIMITS.tagBytes, AT_REST_LIMITS.tagBytes);
  const ciphertext = decodeBase64(
    outer.ciphertext,
    "identity at-rest ciphertext",
    1,
    AT_REST_LIMITS.plaintextBytes,
  );
  return { providerId: providerRef.id, keyRef, iv, tag, ciphertext };
}

/**
 * Open a machine-local envelope with its explicit provider. Authentication
 * failure is uniform: wrong machine/key, wrong provider key material, and
 * tampering all produce `ERR_AT_REST_AUTH`.
 *
 * @param {{ envelope: unknown, provider: AtRestKeyProvider, expectId?: string | undefined }} options
 * @returns {Promise<CompleteIdentity>}
 */
export async function openIdentityAtRest({ envelope, provider, expectId }) {
  const p = validateProvider(provider);
  validateExpectId(expectId);
  const { providerId, keyRef, iv, tag, ciphertext } = validateEnvelopeShape(envelope);
  if (providerId !== p.id) {
    throw atRestError(
      "ERR_AT_REST_PROVIDER_MISMATCH",
      `envelope requires provider "${providerId}" but "${p.id}" was supplied; refusing any fallback`,
    );
  }

  /** @type {Buffer | undefined} */
  let dek;
  try {
    try {
      const opened = await p.openKey({ keyRef: structuredClone(keyRef) });
      dek = Buffer.from(opened);
    } catch (cause) {
      throw mapProviderError(cause, "openKey");
    }
    if (dek.length !== AT_REST_LIMITS.keyBytes) {
      throw atRestError("ERR_AT_REST_PROVIDER_ERROR", "at-rest provider returned a DEK of invalid length");
    }

    /** @type {Buffer} */
    let plaintext;
    try {
      const decipher = createDecipheriv(AES_256_GCM, dek, iv);
      decipher.setAAD(buildAad(providerId, keyRef, iv.toString("base64")));
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch (cause) {
      throw atRestError(
        "ERR_AT_REST_AUTH",
        "identity at-rest authentication failed: wrong key, wrong machine, or corrupt ciphertext",
        { cause },
      );
    }

    try {
      let parsed;
      try {
        parsed = JSON.parse(plaintext.toString("utf8"));
      } catch (cause) {
        throw atRestError("ERR_AT_REST_PAYLOAD_INVALID", "decrypted at-rest payload is not valid JSON", { cause });
      }
      exactObject(parsed, IDENTITY_FIELDS, "decrypted at-rest identity", "ERR_AT_REST_PAYLOAD_INVALID");
      /** @type {CompleteIdentity} */
      let validated;
      try {
        validated = validateCompleteIdentity(parsed);
      } catch (cause) {
        throw atRestError("ERR_AT_REST_PAYLOAD_INVALID", "decrypted at-rest identity failed validation", {
          cause,
        });
      }
      if (expectId !== undefined && !fingerprint(validated.publicKey).startsWith(expectId)) {
        throw atRestError(
          "ERR_AT_REST_FINGERPRINT_MISMATCH",
          "decrypted identity fingerprint does not match expectId; refusing to use it",
        );
      }
      return validated;
    } finally {
      plaintext.fill(0);
    }
  } finally {
    if (dek) dek.fill(0);
  }
}

/**
 * Seal an identity to an explicit new (or explicitly overwritable) file path.
 * This is a primitive for tests and future staging tooling, NOT a backup and
 * NOT a migration: it never reads, replaces, or deletes any source identity.
 *
 * @param {{ path: string, identity: unknown, provider: AtRestKeyProvider, overwrite?: boolean }} options
 * @returns {Promise<{ path: string, fingerprint: string }>}
 */
export async function sealIdentityAtRestToFile({ path, identity, provider, overwrite = false }) {
  requireExplicitPath(path, "path");
  requireExistingParent(path);
  let validated;
  try {
    validated = validateCompleteIdentity(identity);
  } catch (cause) {
    throw atRestError("ERR_AT_REST_INVALID_IDENTITY", "identity is not a complete valid identity", { cause });
  }
  const envelope = await sealIdentityAtRest({ identity: validated, provider });
  writeFileAtomicDurable(path, `${JSON.stringify(envelope, null, 2)}\n`, { overwrite });
  return { path, fingerprint: fingerprint(validated.publicKey) };
}

/**
 * Non-initializing, non-migrating, write-free load of an encrypted identity.
 * Refuses if a migration journal exists, if the file is missing, if the file is
 * plaintext or a portable backup, if the provider differs/locked/unavailable,
 * or if authentication or expectId fails. Never mints a key.
 *
 * @param {{ identityPath: string, provider: AtRestKeyProvider, expectId?: string | undefined }} options
 * @returns {Promise<CompleteIdentity & { created: false }>}
 */
export async function loadIdentityAtRest({ identityPath, provider, expectId }) {
  requireExplicitPath(identityPath, "identityPath");
  requireExistingParent(identityPath);
  validateProvider(provider);
  validateExpectId(expectId);

  const journal = readJournal(atRestJournalPath(identityPath));
  if (journal !== null) {
    throw atRestError(
      "ERR_AT_REST_MIGRATION_IN_PROGRESS",
      `migration journal ${atRestJournalPath(identityPath)} is present; run explicit recovery before loading`,
    );
  }

  const text = readOptionalBounded(identityPath, AT_REST_LIMITS.archiveBytes, "identity at-rest envelope");
  if (text === null) {
    throw atRestError("ERR_AT_REST_IDENTITY_MISSING", `encrypted identity ${identityPath} is missing; refusing to create one`);
  }
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw atRestError("ERR_AT_REST_EXPECTED_ENCRYPTED", `${identityPath} is not a valid at-rest JSON envelope`, {
      cause,
    });
  }
  if (!isPlainObject(parsed) || parsed.format !== AT_REST_FORMAT) {
    throw atRestError(
      "ERR_AT_REST_EXPECTED_ENCRYPTED",
      `${identityPath} is not an encrypted at-rest envelope; refusing plaintext fallback`,
    );
  }
  const identity = await openIdentityAtRest({ envelope: parsed, provider, expectId });
  return { ...identity, created: false };
}

/**
 * Hash of the exact four identity strings in fixed field order. Never stored
 * with any private key material; used to prove staging and post-rename identity
 * equivalence without putting private keys in the journal.
 *
 * @param {CompleteIdentity} identity
 */
function identityDigestOf(identity) {
  return createHash("sha256")
    .update(
      JSON.stringify([
        identity.publicKey,
        identity.privateKey,
        identity.sealPublicKey,
        identity.sealPrivateKey,
      ]),
      "utf8",
    )
    .digest("hex");
}

/** @param {string} text */
function sha256HexOfText(text) {
  return createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
}

/**
 * @param {string | null} text
 * @param {string} expectedDigest
 */
function textMatchesIdentityDigest(text, expectedDigest) {
  if (text === null) return false;
  try {
    const parsed = JSON.parse(text);
    exactObject(parsed, IDENTITY_FIELDS, "identity", "ERR_AT_REST_SOURCE_INVALID");
    return identityDigestOf(validateCompleteIdentity(parsed)) === expectedDigest;
  } catch {
    return false;
  }
}

/**
 * @param {string | null} text
 * @param {string | null} expectedSha256
 */
function textMatchesSha256(text, expectedSha256) {
  return text !== null && expectedSha256 !== null && sha256HexOfText(text) === expectedSha256;
}

/**
 * Read and strictly validate a migration journal. Returns null only on ENOENT.
 * A corrupt or unexpected journal is never ignored or deleted automatically.
 *
 * @param {string} journalPath
 * @returns {MigrationJournal | null}
 */
function readJournal(journalPath) {
  const text = readOptionalBounded(journalPath, AT_REST_LIMITS.journalBytes, "migration journal");
  if (text === null) return null;
  /** @type {unknown} */
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw atRestError("ERR_AT_REST_JOURNAL_INVALID", `migration journal ${journalPath} is not valid JSON`, {
      cause,
    });
  }
  try {
    const j = exactObject(parsed, JOURNAL_FIELDS, "migration journal", "ERR_AT_REST_JOURNAL_INVALID");
    if (
      j.format !== MIGRATION_FORMAT ||
      j.version !== MIGRATION_VERSION ||
      (j.state !== "prepared" && j.state !== "verified") ||
      typeof j.providerId !== "string" ||
      !PROVIDER_ID.test(j.providerId) ||
      typeof j.identityDigest !== "string" ||
      !HEX_256.test(j.identityDigest) ||
      typeof j.publicFingerprint !== "string" ||
      j.publicFingerprint.length === 0 ||
      j.publicFingerprint.length > 64
    ) {
      throw new Error("invalid journal fields");
    }
    if (j.state === "prepared" && j.stagingSha256 !== null) {
      throw new Error("prepared journal must have stagingSha256 null");
    }
    if (j.state === "verified" && (typeof j.stagingSha256 !== "string" || !HEX_256.test(j.stagingSha256))) {
      throw new Error("verified journal requires stagingSha256 hex");
    }
    return {
      format: j.format,
      version: j.version,
      state: j.state,
      providerId: j.providerId,
      identityDigest: j.identityDigest,
      publicFingerprint: j.publicFingerprint,
      stagingSha256: j.stagingSha256,
    };
  } catch (cause) {
    throw atRestError("ERR_AT_REST_JOURNAL_INVALID", `migration journal ${journalPath} has an invalid schema`, {
      cause,
    });
  }
}

/**
 * Read and strictly parse a complete plaintext source identity from an explicit
 * path. Never initializes, never migrates a legacy 2-key identity, never writes.
 *
 * @param {string} identityPath
 * @returns {CompleteIdentity}
 */
function readPlaintextSource(identityPath) {
  const text = readOptionalBounded(identityPath, AT_REST_LIMITS.archiveBytes, "source identity");
  if (text === null) {
    throw atRestError("ERR_AT_REST_IDENTITY_MISSING", `source identity ${identityPath} is missing; refusing to create one`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw atRestError("ERR_AT_REST_SOURCE_INVALID", `source identity ${identityPath} is not valid JSON`, {
      cause,
    });
  }
  if (isPlainObject(parsed) && parsed.format === AT_REST_FORMAT) {
    throw atRestError(
      "ERR_AT_REST_ALREADY_ENCRYPTED",
      `${identityPath} is already an at-rest envelope; refusing to treat ciphertext as a plaintext source`,
    );
  }
  try {
    const fields = exactObject(parsed, IDENTITY_FIELDS, "source identity", "ERR_AT_REST_SOURCE_INVALID");
    return validateCompleteIdentity(fields);
  } catch (cause) {
    throw atRestError(
      "ERR_AT_REST_SOURCE_INVALID",
      `source identity ${identityPath} must be a complete 4-field Ed25519 + X25519 identity (migrate legacy keys with loadIdentity first)`,
      { cause },
    );
  }
}

/**
 * Seal source identity to staging and prove the written file reads back
 * verbatim. Does NOT mark the journal verified — callers do that only after
 * `assertCiphertextDecryptsToSource` succeeds.
 *
 * @param {string} identityPath
 * @param {CompleteIdentity} sourceIdentity
 * @param {AtRestKeyProvider} provider
 * @returns {Promise<{ body: string, stagingSha256: string }>}
 */
async function sealAndWriteStaging(identityPath, sourceIdentity, provider) {
  const stagingPath = atRestStagingPath(identityPath);
  const envelope = await sealIdentityAtRest({ identity: sourceIdentity, provider });
  const body = `${JSON.stringify(envelope, null, 2)}\n`;
  writeFileAtomicDurable(stagingPath, body, { overwrite: true });
  const readBack = readOptionalBounded(stagingPath, AT_REST_LIMITS.archiveBytes, "staging envelope");
  if (readBack !== body) {
    throw atRestError("ERR_AT_REST_VERIFY_FAILED", `staging envelope ${stagingPath} did not read back verbatim`);
  }
  return { body, stagingSha256: sha256HexOfText(body) };
}

/**
 * Decrypt a serialized envelope through the provider and prove the identity
 * digest matches. Provider errors propagate with their specific codes (locked,
 * missing key, unavailable, auth) so operators see the real failure; envelope
 * or digest mismatches report `ERR_AT_REST_VERIFY_FAILED`.
 *
 * @param {string} text
 * @param {AtRestKeyProvider} provider
 * @param {string} expectedDigest
 */
async function assertCiphertextDecryptsToSource(text, provider, expectedDigest) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw atRestError("ERR_AT_REST_VERIFY_FAILED", "staging envelope is not valid JSON", { cause });
  }
  const opened = await openIdentityAtRest({ envelope: parsed, provider });
  if (identityDigestOf(opened) !== expectedDigest) {
    throw atRestError("ERR_AT_REST_VERIFY_FAILED", "staging envelope decrypted to a different identity");
  }
  return parsed;
}

/**
 * Extract keyRef from a serialized envelope if parseable, else undefined.
 * @param {string | null} text
 */
function keyRefFromText(text) {
  if (text === null) return undefined;
  try {
    const parsed = JSON.parse(text);
    if (isPlainObject(parsed) && isPlainObject(parsed.keyRef)) return parsed.keyRef;
  } catch {
    /* not a parseable envelope */
  }
  return undefined;
}

/**
 * Read-only status snapshot for operators and tests. Never writes, never
 * decrypts, never removes files.
 *
 * @param {{ identityPath: string }} options
 */
export function inspectIdentityAtRestMigration({ identityPath }) {
  requireExplicitPath(identityPath, "identityPath");
  const journal = readJournal(atRestJournalPath(identityPath));
  const liveText = readOptionalBounded(identityPath, AT_REST_LIMITS.archiveBytes, "identity file");
  let liveKind;
  if (liveText === null) {
    liveKind = "missing";
  } else if (journal !== null && textMatchesSha256(liveText, journal.stagingSha256)) {
    liveKind = "verified-staging";
  } else if (journal !== null && textMatchesIdentityDigest(liveText, journal.identityDigest)) {
    liveKind = "plaintext-source";
  } else if (journal === null) {
    liveKind = "unmanaged";
  } else {
    liveKind = "other";
  }
  let stagingPresent = false;
  try {
    lstatSync(atRestStagingPath(identityPath));
    stagingPresent = true;
  } catch {
    stagingPresent = false;
  }
  return { identityPath, journal, liveKind, stagingPresent };
}

/**
 * Explicit offline migration of a plaintext `identity.json` to a machine-local
 * at-rest envelope at the same path. Atomic cutover is `rename(staging,
 * identityPath)`, so `identityPath` is never unlinked and never passes through
 * ENOENT. Never steals locks, never touches directory state or sidecars, and
 * never runs on daemon startup by itself.
 *
 * Checkpoints (each fired after the named durable step):
 * - `after-source-validated` (before any journal exists)
 * - `after-prepared` (journal `prepared`, identityPath still plaintext)
 * - `after-staging-written` (staging ciphertext written, journal still `prepared`)
 * - `after-verified` (staging verified + journal `verified`, identityPath plaintext)
 * - `after-rename` (identityPath is ciphertext, journal still `verified`)
 *
 * @param {{ identityPath: string, provider: AtRestKeyProvider, onCheckpoint?: ((name: string) => void | Promise<void>) | undefined }} options
 * @returns {Promise<{ identityPath: string, fingerprint: string, providerId: string }>}
 */
export async function migrateIdentityToAtRest({ identityPath, provider, onCheckpoint }) {
  requireExplicitPath(identityPath, "identityPath");
  requireExistingParent(identityPath);
  const p = validateProvider(provider);
  if (onCheckpoint !== undefined && typeof onCheckpoint !== "function") {
    throw atRestError("ERR_AT_REST_INVALID_ARGUMENT", "onCheckpoint must be a function when supplied");
  }
  const journalPath = atRestJournalPath(identityPath);
  const stagingPath = atRestStagingPath(identityPath);
  const checkpoint = async (/** @type {string} */ name) => {
    if (onCheckpoint !== undefined) await onCheckpoint(name);
  };

  if (readJournal(journalPath) !== null) {
    throw atRestError(
      "ERR_AT_REST_RECOVERY_REQUIRED",
      `migration journal ${journalPath} already exists; recover or inspect it before starting a new migration`,
    );
  }

  const sourceIdentity = readPlaintextSource(identityPath);
  const sourceDigest = identityDigestOf(sourceIdentity);
  const publicFingerprint = fingerprint(sourceIdentity.publicKey);
  await checkpoint("after-source-validated");

  /** @type {MigrationJournal} */
  const prepared = {
    format: MIGRATION_FORMAT,
    version: MIGRATION_VERSION,
    state: "prepared",
    providerId: p.id,
    identityDigest: sourceDigest,
    publicFingerprint,
    stagingSha256: null,
  };
  writeFileAtomicDurable(journalPath, `${JSON.stringify(prepared, null, 2)}\n`, {
    overwrite: false,
    conflictCode: "ERR_AT_REST_RECOVERY_REQUIRED",
  });
  await checkpoint("after-prepared");

  const staged = await sealAndWriteStaging(identityPath, sourceIdentity, p);
  await checkpoint("after-staging-written");

  await assertCiphertextDecryptsToSource(staged.body, p, sourceDigest);
  /** @type {MigrationJournal} */
  const verified = {
    format: MIGRATION_FORMAT,
    version: MIGRATION_VERSION,
    state: "verified",
    providerId: p.id,
    identityDigest: sourceDigest,
    publicFingerprint,
    stagingSha256: staged.stagingSha256,
  };
  writeFileAtomicDurable(journalPath, `${JSON.stringify(verified, null, 2)}\n`, { overwrite: true });
  await checkpoint("after-verified");

  renameSync(stagingPath, identityPath);
  bestEffortDirFsync(dirname(identityPath));
  await checkpoint("after-rename");

  rmSync(journalPath, { force: true });
  bestEffortDirFsync(dirname(identityPath));
  return { identityPath, fingerprint: publicFingerprint, providerId: p.id };
}

/**
 * Explicit operator recovery for an interrupted migration. Required action:
 * - `"abort"`: permitted ONLY when `identityPath` still holds the exact original
 *   source plaintext (`journal.identityDigest`). Removes staging ciphertext and
 *   journal, best-effort removing staging's uncommitted external key entry.
 *   NEVER overwrites ciphertext, unexpected bytes, or a missing identityPath.
 * - `"resume"`: finishes cutover. If `identityPath` already matches the verified
 *   staging hash (crash after rename), verifies it decrypts to the source digest
 *   and removes the journal. If `identityPath` is still source plaintext, reuses
 *   a verified matching staging or re-seals fresh, verifies, atomically renames,
 *   and removes the journal. If `identityPath` is missing or matches neither the
 *   source digest nor the verified staging hash, refuses with
 *   `ERR_AT_REST_STATE_CONFLICT` and leaves every byte untouched.
 *
 * With no journal present, recovery is a pure read-only no-op (it never guesses
 * ownership of orphan files without a journal).
 *
 * Checkpoints during resume: `after-staging-written` (only when fresh staging was
 * written, journal still `prepared` or prior state), `after-verified` (journal
 * `verified`), `after-rename` (cutover done, journal still present). A crash
 * during recovery itself is recovered by the same explicit protocol.
 *
 * @param {{ identityPath: string, provider: AtRestKeyProvider, action: "abort" | "resume", onCheckpoint?: ((name: string) => void | Promise<void>) | undefined }} options
 * @returns {Promise<{ action: string, changed: boolean, state: string, identityPath: string, fingerprint: string | null }>}
 */
export async function recoverIdentityAtRestMigration({ identityPath, provider, action, onCheckpoint }) {
  requireExplicitPath(identityPath, "identityPath");
  requireExistingParent(identityPath);
  const p = validateProvider(provider);
  if (action !== "abort" && action !== "resume") {
    throw atRestError("ERR_AT_REST_INVALID_ARGUMENT", 'recovery action must be "abort" or "resume"');
  }
  if (onCheckpoint !== undefined && typeof onCheckpoint !== "function") {
    throw atRestError("ERR_AT_REST_INVALID_ARGUMENT", "onCheckpoint must be a function when supplied");
  }
  const checkpoint = async (/** @type {string} */ name) => {
    if (onCheckpoint !== undefined) await onCheckpoint(name);
  };

  const journalPath = atRestJournalPath(identityPath);
  const stagingPath = atRestStagingPath(identityPath);
  const journal = readJournal(journalPath);
  if (journal === null) {
    return { action, changed: false, state: "none", identityPath, fingerprint: null };
  }
  if (p.id !== journal.providerId) {
    throw atRestError(
      "ERR_AT_REST_PROVIDER_MISMATCH",
      `journal requires provider "${journal.providerId}" but "${p.id}" was supplied`,
    );
  }

  const liveText = readOptionalBounded(identityPath, AT_REST_LIMITS.archiveBytes, "identity file");
  const liveMatchesSource = textMatchesIdentityDigest(liveText, journal.identityDigest);
  const liveMatchesStaging =
    journal.state === "verified" && textMatchesSha256(liveText, journal.stagingSha256);

  if (action === "abort") {
    if (!liveMatchesSource) {
      throw atRestError(
        "ERR_AT_REST_RECOVERY_REQUIRED",
        `refusing to abort over ${liveText === null ? "missing" : "non-source"} ${identityPath}; identityPath is left untouched (use resume or manual backup recovery)`,
      );
    }
    // identityPath is provably the original plaintext. Everything in staging is
    // uncommitted: its external keyRef (if any) is not referenced by live bytes.
    const stagingText = readOptionalBounded(stagingPath, AT_REST_LIMITS.archiveBytes, "staging envelope");
    const stagingKeyRef = keyRefFromText(stagingText);
    if (stagingKeyRef !== undefined) await bestEffortRemoveKey(p, stagingKeyRef);
    rmSync(stagingPath, { force: true });
    bestEffortDirFsync(dirname(identityPath));
    rmSync(journalPath, { force: true });
    bestEffortDirFsync(dirname(identityPath));
    return {
      action,
      changed: true,
      state: "plaintext",
      identityPath,
      fingerprint: journal.publicFingerprint,
    };
  }

  // action === "resume"
  if (liveMatchesStaging) {
    // Cutover already happened. Never overwrite ciphertext with plaintext and
    // never remove the key entry that the live ciphertext now depends on.
    if (liveText === null) {
      throw atRestError("ERR_AT_REST_STATE_CONFLICT", "live text vanished during resume");
    }
    await assertCiphertextDecryptsToSource(liveText, p, journal.identityDigest);
    rmSync(journalPath, { force: true });
    bestEffortDirFsync(dirname(identityPath));
    return {
      action,
      changed: true,
      state: "encrypted",
      identityPath,
      fingerprint: journal.publicFingerprint,
    };
  }

  if (!liveMatchesSource) {
    throw atRestError(
      "ERR_AT_REST_STATE_CONFLICT",
      `${identityPath} matches neither original source nor verified staging (missing or unexpected content); nothing written or removed. Restore offline from a verified passphrase backup and compare fingerprint ${journal.publicFingerprint}`,
    );
  }

  // identityPath is still the exact source plaintext. Decide whether existing
  // verified staging can be trusted; otherwise seal fresh with a new DEK + IV.
  const oldStagingText = readOptionalBounded(stagingPath, AT_REST_LIMITS.archiveBytes, "staging envelope");
  const oldStagingKeyRef = keyRefFromText(oldStagingText);
  let reuseStaging = false;
  if (journal.state === "verified" && textMatchesSha256(oldStagingText, journal.stagingSha256) && oldStagingText !== null) {
    try {
      await assertCiphertextDecryptsToSource(oldStagingText, p, journal.identityDigest);
      reuseStaging = true;
    } catch {
      reuseStaging = false;
    }
  }

  if (!reuseStaging) {
    // identityPath is proven source plaintext, so existing staging is disposable
    // cache. Remove its uncommitted keyRef BEFORE creating a new DEK entry: doing
    // it afterwards leaves unreferenced key-store entries if SIGKILL lands after
    // overwriting staging. Deleting old staging's DEK first can at worst make old
    // staging ciphertext undecryptable, which the sha/decrypt checks above and on
    // retry already treat as untrusted cache to re-seal or delete.
    if (oldStagingKeyRef !== undefined) {
      await bestEffortRemoveKey(p, oldStagingKeyRef);
    }
    const sourceIdentity = readPlaintextSource(identityPath);
    const staged = await sealAndWriteStaging(identityPath, sourceIdentity, p);
    await checkpoint("after-staging-written");

    await assertCiphertextDecryptsToSource(staged.body, p, journal.identityDigest);
    /** @type {MigrationJournal} */
    const verified = {
      format: MIGRATION_FORMAT,
      version: MIGRATION_VERSION,
      state: "verified",
      providerId: p.id,
      identityDigest: journal.identityDigest,
      publicFingerprint: journal.publicFingerprint,
      stagingSha256: staged.stagingSha256,
    };
    writeFileAtomicDurable(journalPath, `${JSON.stringify(verified, null, 2)}\n`, { overwrite: true });
  }

  await checkpoint("after-verified");

  renameSync(stagingPath, identityPath);
  bestEffortDirFsync(dirname(identityPath));
  await checkpoint("after-rename");

  rmSync(journalPath, { force: true });
  bestEffortDirFsync(dirname(identityPath));
  return {
    action,
    changed: true,
    state: "encrypted",
    identityPath,
    fingerprint: journal.publicFingerprint,
  };
}
