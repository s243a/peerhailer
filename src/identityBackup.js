/**
 * Offline, passphrase-encrypted identity backups.
 *
 * Version 1 is deliberately small: a JSON envelope, scrypt for the password KDF,
 * and AES-256-GCM for authenticated encryption. The whole identity (including its
 * original public PEM text) is encrypted. KDF and cipher parameters are bound to
 * the ciphertext as additional authenticated data, and every untrusted size and
 * work parameter is bounded before scrypt or JSON payload processing.
 *
 * Creation reads a complete identity without loadIdentity's initialization or
 * migration paths. Verification only reads. Restoration is a separate, explicit
 * new-path staging operation that writes plaintext keys, refuses live state
 * directories and the identity.json filename (including aliases), and never
 * selects or replaces a live identity.
 * Node's standard library is the entire implementation dependency.
 *
 * @module identityBackup
 */
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  randomUUID,
  scryptSync,
} from "node:crypto";
import {
  closeSync,
  fchmodSync,
  fsyncSync,
  linkSync,
  openSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import {
  defaultIdentityPath,
  fingerprint,
  readBoundedRegularFile,
  readCompleteIdentity,
  validateCompleteIdentity,
} from "./identity.js";
import { defaultStatePath, sidecarPath } from "./state.js";

export const BACKUP_FORMAT = "peerhailer-identity-backup";
export const BACKUP_VERSION = 1;

export const BACKUP_LIMITS = Object.freeze({
  archiveBytes: 64 * 1024,
  plaintextBytes: 16 * 1024,
  passphraseBytes: 1024,
  saltBytes: 16,
  ivBytes: 12,
  tagBytes: 16,
  keyBytes: 32,
  scryptMinN: 2 ** 14,
  scryptMaxN: 2 ** 17,
  scryptMaxR: 16,
  scryptMaxP: 4,
  scryptMaxWork: 2 ** 20,
  scryptMaxMemory: 192 * 1024 * 1024,
});

const DEFAULT_KDF = Object.freeze({ N: 2 ** 15, r: 8, p: 1 });
const SCRYPT = "scrypt";
const AES_256_GCM = "aes-256-gcm";
const STRICT_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** @param {unknown} passphrase */
function validatePassphrase(passphrase) {
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("backup passphrase must not be empty");
  }
  if (Buffer.byteLength(passphrase, "utf8") > BACKUP_LIMITS.passphraseBytes) {
    throw new Error(`backup passphrase exceeds ${BACKUP_LIMITS.passphraseBytes} UTF-8 bytes`);
  }
}

/**
 * @param {unknown} value
 * @param {string[]} fields
 * @param {string} label
 * @returns {Record<string, any>}
 */
function exactObject(value, fields, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  const actual = Object.keys(value).sort();
  const expected = [...fields].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new Error(`${label} must contain exactly: ${fields.join(", ")}`);
  }
  return /** @type {Record<string, any>} */ (value);
}

/**
 * Strict base64 is a format boundary, not a suggestion. Node's decoder ignores
 * non-canonical trailing bits and some junk, so syntax and a round-trip both matter.
 *
 * @param {unknown} value
 * @param {string} label
 * @param {number} minBytes
 * @param {number} maxBytes
 */
function decodeBase64(value, label, minBytes, maxBytes) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > BACKUP_LIMITS.archiveBytes ||
    !STRICT_BASE64.test(value)
  ) {
    throw new Error(`${label} is not strict canonical base64`);
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) {
    throw new Error(`${label} is not strict canonical base64`);
  }
  if (decoded.length < minBytes || decoded.length > maxBytes) {
    throw new Error(`${label} has an invalid decoded length`);
  }
  return decoded;
}

/**
 * Authenticate the semantic header, independent of insignificant JSON whitespace.
 * The array fixes field order and includes every parameter that affects decryption.
 *
 * @param {{salt: string, N: number, r: number, p: number}} kdf
 * @param {string} iv
 */
function authenticatedHeader(kdf, iv) {
  return Buffer.from(
    JSON.stringify([
      BACKUP_FORMAT,
      BACKUP_VERSION,
      SCRYPT,
      kdf.salt,
      kdf.N,
      kdf.r,
      kdf.p,
      AES_256_GCM,
      iv,
    ]),
    "utf8",
  );
}

/**
 * @param {unknown} value
 * @returns {{N: number, r: number, p: number}}
 */
function validateKdfParameters(value) {
  const kdf = exactObject(value, ["name", "salt", "N", "r", "p"], "backup KDF");
  if (kdf.name !== SCRYPT) throw new Error("backup KDF is not supported");
  const { N, r, p } = kdf;
  if (!Number.isSafeInteger(N) || !Number.isSafeInteger(r) || !Number.isSafeInteger(p)) {
    throw new Error("backup KDF parameters must be safe integers");
  }
  if (
    N < BACKUP_LIMITS.scryptMinN ||
    N > BACKUP_LIMITS.scryptMaxN ||
    r < 1 ||
    r > BACKUP_LIMITS.scryptMaxR ||
    p < 1 ||
    p > BACKUP_LIMITS.scryptMaxP ||
    (N & (N - 1)) !== 0 ||
    N * r * p > BACKUP_LIMITS.scryptMaxWork
  ) {
    throw new Error("backup KDF parameters exceed version-1 resource bounds");
  }
  return { N, r, p };
}

/**
 * @param {{salt: string, N: number, r: number, p: number}} parameters
 * @param {string} passphrase
 */
function deriveKey(parameters, passphrase) {
  return scryptSync(passphrase, Buffer.from(parameters.salt, "base64"), BACKUP_LIMITS.keyBytes, {
    N: parameters.N,
    r: parameters.r,
    p: parameters.p,
    maxmem: BACKUP_LIMITS.scryptMaxMemory,
  });
}

/**
 * @param {{publicKey: string, privateKey: string, sealPublicKey: string, sealPrivateKey: string}} identity
 * @param {string} passphrase
 */
function encryptIdentity(identity, passphrase) {
  const salt = randomBytes(BACKUP_LIMITS.saltBytes);
  const iv = randomBytes(BACKUP_LIMITS.ivBytes);
  const parameters = { salt: salt.toString("base64"), ...DEFAULT_KDF };
  const key = deriveKey(parameters, passphrase);
  let plaintext;
  try {
    plaintext = Buffer.from(JSON.stringify(identity), "utf8");
    if (plaintext.length > BACKUP_LIMITS.plaintextBytes) {
      throw new Error("identity exceeds the version-1 backup plaintext bound");
    }
    const cipher = createCipheriv(AES_256_GCM, key, iv);
    cipher.setAAD(authenticatedHeader(parameters, iv.toString("base64")));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return {
      format: BACKUP_FORMAT,
      version: BACKUP_VERSION,
      kdf: { name: SCRYPT, ...parameters },
      cipher: {
        name: AES_256_GCM,
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
      },
      ciphertext: ciphertext.toString("base64"),
    };
  } finally {
    key.fill(0);
    plaintext?.fill(0);
  }
}

/**
 * Read no more than the archive bound, even if the file grows after fstat. The
 * shared reader opens nonblocking where supported and rejects special files first.
 * @param {string} path
 */
function readArchive(path) {
  return readBoundedRegularFile(path, BACKUP_LIMITS.archiveBytes, "identity backup");
}

/**
 * Publish a complete temporary file without replacing an existing directory entry.
 * A hard link is atomic and fails with EEXIST for regular files, symlinks, and special
 * entries alike; rename alone would be last-writer-wins. The temporary file is in the
 * output directory, so no cross-filesystem move is needed. Callers must have validated
 * all identity material before reaching this function.
 *
 * @param {string} outputPath
 * @param {string} body
 * @param {string} label
 */
function publishNewFile(outputPath, body, label) {
  const temporary = `${outputPath}.tmp-${process.pid}-${randomUUID()}`;
  let created = false;
  try {
    const fd = openSync(temporary, "wx", 0o600);
    created = true;
    try {
      // Use the descriptor, not a pathname that an untrusted directory could
      // replace between open and chmod. The output directory must be trusted;
      // link and cleanup still necessarily name entries within it.
      fchmodSync(fd, 0o600);
      writeFileSync(fd, body, "utf8");
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      linkSync(temporary, outputPath);
    } catch (cause) {
      if (/** @type {NodeJS.ErrnoException} */ (cause)?.code === "EEXIST") {
        throw new Error(`${label} ${outputPath} already exists; refusing to overwrite`, { cause });
      }
      throw cause;
    }

    // The file contents are durable before publication. Directory fsync is a
    // best-effort power-loss refinement because some platforms cannot open directories.
    try {
      const directoryFd = openSync(dirname(outputPath), "r");
      try {
        fsyncSync(directoryFd);
      } finally {
        closeSync(directoryFd);
      }
    } catch {
      /* unsupported directory fsync does not undo the safely published backup */
    }
  } finally {
    // An open failure (including an unlikely temporary-name collision) must not
    // remove a file that this invocation never created.
    if (created) rmSync(temporary, { force: true });
  }
}

/**
 * Create a new encrypted archive. No existing output is replaced, no parent
 * directory is invented, and the source identity is never initialized or migrated.
 *
 * @param {{identityPath: string, outputPath: string, passphrase: string}} options
 * @returns {{outputPath: string, fingerprint: string}}
 */
export function createIdentityBackup({ identityPath, outputPath, passphrase }) {
  validatePassphrase(passphrase);
  const identity = readCompleteIdentity(identityPath);
  const archive = encryptIdentity(identity, passphrase);
  publishNewFile(outputPath, `${JSON.stringify(archive, null, 2)}\n`, "backup output");
  return { outputPath, fingerprint: fingerprint(identity.publicKey) };
}

/**
 * Verify an encrypted archive offline and return its validated identity in memory.
 * Callers must not print the returned private fields. Authentication failures are
 * deliberately indistinguishable: a wrong passphrase and tampering are the same result.
 *
 * @param {{archivePath: string, passphrase: string}} options
 * @returns {{publicKey: string, privateKey: string, sealPublicKey: string, sealPrivateKey: string}}
 */
export function verifyIdentityBackup({ archivePath, passphrase }) {
  validatePassphrase(passphrase);
  const text = readArchive(archivePath);
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (cause) {
    throw new Error("identity backup is not valid JSON", { cause });
  }
  const archive = exactObject(parsed, ["format", "version", "kdf", "cipher", "ciphertext"], "identity backup");
  if (archive.format !== BACKUP_FORMAT || archive.version !== BACKUP_VERSION) {
    throw new Error("identity backup format or version is not supported");
  }
  const parameters = validateKdfParameters(archive.kdf);
  const kdf = exactObject(archive.kdf, ["name", "salt", "N", "r", "p"], "backup KDF");
  const cipher = exactObject(archive.cipher, ["name", "iv", "tag"], "backup cipher");
  if (cipher.name !== AES_256_GCM) throw new Error("backup cipher is not supported");

  const salt = decodeBase64(kdf.salt, "backup KDF salt", BACKUP_LIMITS.saltBytes, BACKUP_LIMITS.saltBytes);
  const ivText = cipher.iv;
  const iv = decodeBase64(ivText, "backup IV", BACKUP_LIMITS.ivBytes, BACKUP_LIMITS.ivBytes);
  const tag = decodeBase64(cipher.tag, "backup authentication tag", BACKUP_LIMITS.tagBytes, BACKUP_LIMITS.tagBytes);
  const ciphertext = decodeBase64(archive.ciphertext, "backup ciphertext", 1, BACKUP_LIMITS.plaintextBytes);
  const checkedParameters = { salt: salt.toString("base64"), ...parameters };
  const key = deriveKey(checkedParameters, passphrase);
  let plaintext;
  try {
    try {
      const decipher = createDecipheriv(AES_256_GCM, key, iv);
      decipher.setAAD(authenticatedHeader(checkedParameters, ivText));
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    } catch (cause) {
      throw new Error("identity backup authentication failed: wrong passphrase or corrupt backup", { cause });
    }
    if (plaintext.length > BACKUP_LIMITS.plaintextBytes) {
      throw new Error("identity backup plaintext exceeds the version-1 bound");
    }

    let identity;
    try {
      identity = JSON.parse(plaintext.toString("utf8"));
    } catch (cause) {
      throw new Error("identity backup payload is not valid JSON", { cause });
    }
    exactObject(identity, ["publicKey", "privateKey", "sealPublicKey", "sealPrivateKey"], "identity backup payload");
    try {
      return validateCompleteIdentity(identity);
    } catch (cause) {
      const detail = cause instanceof Error ? cause.message : String(cause);
      throw new Error(`identity backup payload is not a complete valid identity: ${detail}`, { cause });
    }
  } finally {
    key.fill(0);
    plaintext?.fill(0);
  }
}

const RESERVED_IDENTITY_BASENAME = "identity.json";
const WINDOWS_DEVICE_STEMS = new Set([
  "con", "prn", "aux", "nul",
  "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
  "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
]);

/**
 * Refuse the runtime identity filename and Windows spellings that alias it or name
 * something other than an ordinary staging file: case variants, trailing dots or
 * spaces, 8.3 short-name patterns, alternate data streams (`:`), backslash
 * separators, control characters, and DOS device names.
 *
 * @param {string} base
 */
function assertStagingBasename(base) {
  if (base.length === 0 || base === "." || base === "..") {
    throw new Error("restore output must name a staging file, not a directory");
  }
  if (base.includes(":")) {
    throw new Error("restore output filename must not contain ':' (alternate data streams or drive syntax)");
  }
  if (base.includes("\\")) {
    throw new Error("restore output filename must not contain '\\' (ambiguous separator spelling)");
  }
  if (/[\x00-\x1f\x7f]/.test(base)) {
    throw new Error("restore output filename must not contain control characters");
  }
  if (/[ .]$/.test(base)) {
    throw new Error("restore output filename must not end with a dot or space (ambiguous Windows spelling)");
  }
  const lower = base.toLowerCase();
  if (lower === RESERVED_IDENTITY_BASENAME || /^identi~[0-9a-f]+\.jso(?:n)?$/.test(lower)) {
    throw new Error(
      `restore output uses reserved runtime identity filename ${RESERVED_IDENTITY_BASENAME} (or an alias); choose a staging filename such as recovered-identity.json`,
    );
  }
  const stem = lower.split(".")[0] ?? "";
  if (WINDOWS_DEVICE_STEMS.has(stem)) {
    throw new Error("restore output filename must not be a reserved Windows device name");
  }
}

/**
 * Canonicalize a directory path even if it does not exist yet. The native
 * realpathSync.native binding is called on the raw path so libuv / realpath(3)
 * resolves symlinks and `..` segments in filesystem order; non-native
 * realpathSync runs a JS shim that lexically collapses `symlink/..`, unlike the
 * kernel link/open syscalls used for publication. Only when the path is not an
 * existing directory do we fall back to lexical resolve(): a real output parent
 * can only be inside `target` if `target`'s kernel ancestor chain exists.
 *
 * @param {string} target
 * @returns {string}
 */
function canonicalPathAllowMissing(target) {
  try {
    return realpathSync.native(target);
  } catch (cause) {
    const code = /** @type {NodeJS.ErrnoException} */ (cause)?.code;
    if (code !== "ENOENT" && code !== "ENOTDIR") throw cause;
    return resolve(target);
  }
}

/**
 * @param {string} candidate
 * @param {string} root
 * @returns {boolean}
 */
function isSameOrInsideDirectory(candidate, root) {
  const child = process.platform === "win32" ? candidate.toLowerCase() : candidate;
  const base = process.platform === "win32" ? root.toLowerCase() : root;
  const rel = relative(base, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

/**
 * Staging-only destination policy shared by `restoreIdentity` and the CLI.
 *
 * - The output must name a file, never end with a path separator (`/` or `\`), and
 *   have a basename that is an ordinary new staging filename: never `identity.json`
 *   or a case/short-name/Windows alias, and never an alternate-stream spelling.
 * - The parent directory must already exist as a directory (restore never creates
 *   one). Its canonical path comes from `realpathSync.native` on the raw parent
 *   path (matching kernel symlink and `..` traversal order used by link/open), so
 *   symlinked parents and aliases are compared by filesystem identity, not spelling.
 * - Neither the canonical parent nor any ancestor below it may be inside the
 *   protected live state directories. For each of the configured state path
 *   (`statePath`, or its default) and platform-default state path
 *   (`defaultStatePath(process.env)`), those directories are:
 *   (a) the raw parent `dirname(statePath)`, which is where kernel-resolved raw
 *       state file I/O, `${statePath}.lock` and `${statePath}.tmp-*` land; and
 *   (b) the canonical directories of the runtime's lexical path helpers
 *       `defaultIdentityPath(statePath)` and `sidecarPath(name, statePath)` for the
 *       daemon's routing sidecars, which use `join(dirname(statePath), name)` and
 *       therefore normalize `symlink/..` differently from raw state-path I/O.
 *   Refusing these directory subtrees covers missing and existing state files,
 *   `identity.json`, writer/migration locks, routing sidecars, and anything else
 *   under either derivation. Daemon/runtime path semantics are untouched.
 *
 * As with publication itself, the trusted-directory/stable-alias boundary applies:
 * this protects against mis-selected paths and stable symlink aliases, not against
 * unrelated mount (bind-mount) aliases or concurrent mutation of path entries.
 *
 * @param {string} outputPath
 * @param {{statePath?: string | undefined}} [options]
 * @returns {string} validated publication path: join(canonicalParent, validatedBasename)
 */
export function assertOfflineRestoreDestination(outputPath, { statePath } = {}) {
  if (typeof outputPath !== "string" || outputPath.length === 0 || outputPath.includes("\0")) {
    throw new Error("restore output must be a non-empty path without NUL bytes");
  }
  if (outputPath.endsWith("/") || outputPath.endsWith("\\")) {
    throw new Error("restore output must be a file path, not a path ending with a separator");
  }
  if (statePath !== undefined && (typeof statePath !== "string" || statePath.length === 0)) {
    throw new Error("restore statePath must be a non-empty path string when provided");
  }
  const base = basename(outputPath);
  assertStagingBasename(base);

  // Keep the raw dirname and use native realpath so symlink/.. resolves in kernel
  // order. Publication below uses ONLY the validated canonicalParent + base pair,
  // never the raw caller string, so check and publication paths cannot diverge.
  const parent = dirname(outputPath);
  let canonicalParent;
  try {
    canonicalParent = realpathSync.native(parent);
    if (!statSync(canonicalParent).isDirectory()) {
      throw new Error("not a directory");
    }
  } catch (cause) {
    throw new Error(`restore output parent directory must already exist and be a directory: ${parent}`, { cause });
  }

  const configuredStatePath = statePath ?? defaultStatePath(process.env);
  const platformDefaultStatePath = defaultStatePath(process.env);
  /** @type {{label: string, path: string}[]} */
  const liveDirectories = [];
  const seenLiveDirectories = new Set();
  /** @param {string} label @param {string} directoryPath */
  const addLiveDirectory = (label, directoryPath) => {
    const canonical = canonicalPathAllowMissing(directoryPath);
    const key = process.platform === "win32" ? canonical.toLowerCase() : canonical;
    if (!seenLiveDirectories.has(key)) {
      seenLiveDirectories.add(key);
      liveDirectories.push({ label, path: canonical });
    }
  };
  const stateScopes = /** @type {[label: string, selectedStatePath: string][]} */ ([
    ["configured live state directory", configuredStatePath],
    ["platform-default live state directory", platformDefaultStatePath],
  ]);
  for (const [scopeLabel, selectedStatePath] of stateScopes) {
    addLiveDirectory(scopeLabel, dirname(selectedStatePath));
    addLiveDirectory(`${scopeLabel} identity derivation`, dirname(defaultIdentityPath(selectedStatePath)));
    for (const sidecarName of ["route-replay.json", "route-keys.json", "route-observations.json"]) {
      addLiveDirectory(`${scopeLabel} sidecar derivation`, dirname(sidecarPath(sidecarName, selectedStatePath)));
    }
  }

  for (const { label, path: liveDirectory } of liveDirectories) {
    if (isSameOrInsideDirectory(canonicalParent, liveDirectory)) {
      throw new Error(
        `refusing to restore into the ${label} (${liveDirectory}); choose an offline staging directory outside live state`,
      );
    }
  }

  return join(canonicalParent, base);
}

/**
 * Restore an authenticated, strictly validated identity to a new plaintext staging
 * file. The staging-only destination policy runs before verification or any file
 * open and yields the exact canonical publication path (canonical existing parent
 * plus validated basename) used for temporary creation, hard link, and cleanup.
 * Verification completes before any temporary output is opened. JSON encoding
 * preserves the exact key strings; only JSON framing whitespace is newly formatted.
 * Existing destinations, including symlinks and special files, are never replaced.
 * Optional `statePath` is the CLI's selected `--state` path; its raw state parent and
 * runtime identity/sidecar derivation directories, and the platform-default ones,
 * are excluded from staging. Daemon path semantics are unchanged.
 *
 * @param {{archivePath: string, outputPath: string, passphrase: string, statePath?: string | undefined}} options
 * @returns {{outputPath: string, fingerprint: string}}
 */
export function restoreIdentity({ archivePath, outputPath, passphrase, statePath }) {
  const destination = assertOfflineRestoreDestination(outputPath, { statePath });
  const identity = verifyIdentityBackup({ archivePath, passphrase });
  publishNewFile(destination, `${JSON.stringify(identity, null, 2)}\n`, "restore output");
  return { outputPath: destination, fingerprint: fingerprint(identity.publicKey) };
}
