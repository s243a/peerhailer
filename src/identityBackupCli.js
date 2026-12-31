/**
 * CLI-only passphrase handling for offline identity backups. Keeping this apart
 * from the archive implementation makes it harder for a library caller to mistake
 * a passphrase for printable output. Passphrases arrive on stdin, never in argv.
 *
 * @module identityBackupCli
 */
import { defaultIdentityPath, fingerprint } from "./identity.js";
import {
  BACKUP_FORMAT,
  BACKUP_LIMITS,
  BACKUP_VERSION,
  createIdentityBackup,
  verifyIdentityBackup,
} from "./identityBackup.js";

const USAGE = "usage: hail identity backup <output> | hail identity verify <archive>";
const MAX_PIPED_INPUT = BACKUP_LIMITS.passphraseBytes * 2 + 16;

/**
 * Piped creation takes exactly two lines (passphrase and confirmation); verification
 * takes one. Bounding the stream before buffering avoids an unbounded secret input.
 *
 * @param {boolean} confirm
 */
async function readPipedPassphrase(confirm) {
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += buffer.length;
    if (size > MAX_PIPED_INPUT) throw new Error("piped passphrase input is too large");
    chunks.push(buffer);
  }
  const lines = Buffer.concat(chunks).toString("utf8").split(/\r\n|\n|\r/);
  if (lines.at(-1) === "") lines.pop();
  const expected = confirm ? 2 : 1;
  if (lines.length !== expected) {
    throw new Error(
      confirm
        ? "piped backup creation expects a passphrase and confirmation on two lines"
        : "piped backup verification expects one passphrase line",
    );
  }
  const passphrase = lines[0] ?? "";
  if (confirm && passphrase !== lines[1]) throw new Error("backup passphrases do not match");
  return passphrase;
}

/**
 * Read one terminal line without echoing it. Raw mode is always restored, including
 * cancellation and over-limit errors. Prompts and newlines go to stderr, not stdout.
 *
 * @param {string} prompt
 */
async function readHiddenPassphrase(prompt) {
  process.stderr.write(prompt);
  process.stdin.setRawMode(true);
  process.stdin.resume();
  let passphrase = "";
  try {
    for await (const chunk of process.stdin) {
      for (const character of chunk.toString()) {
        const code = character.charCodeAt(0);
        if (code === 10 || code === 13 || code === 4) return passphrase;
        if (code === 3) throw new Error("passphrase input cancelled");
        if (code === 127 || code === 8) {
          passphrase = Array.from(passphrase).slice(0, -1).join("");
          continue;
        }
        passphrase += character;
        if (Buffer.byteLength(passphrase, "utf8") > BACKUP_LIMITS.passphraseBytes) {
          throw new Error(`backup passphrase exceeds ${BACKUP_LIMITS.passphraseBytes} UTF-8 bytes`);
        }
      }
    }
    throw new Error("passphrase input ended before Enter");
  } finally {
    process.stdin.setRawMode(false);
    process.stdin.pause();
    process.stderr.write("\n");
  }
}

/** @param {boolean} confirm */
async function readPassphrase(confirm) {
  if (!process.stdin.isTTY) return readPipedPassphrase(confirm);
  const passphrase = await readHiddenPassphrase(confirm ? "New backup passphrase: " : "Backup passphrase: ");
  if (confirm) {
    const repeated = await readHiddenPassphrase("Repeat backup passphrase: ");
    if (passphrase !== repeated) throw new Error("backup passphrases do not match");
  }
  return passphrase;
}

/**
 * Execute before the normal CLI loads directory state or calls loadIdentity.
 * Success output contains only the archive path, format, and public fingerprint.
 *
 * @param {{action: string | undefined, archivePath: string | undefined, statePath: string}} options
 */
export async function runIdentityBackupCommand({ action, archivePath, statePath }) {
  if (action === "backup" && archivePath) {
    const passphrase = await readPassphrase(true);
    const result = createIdentityBackup({
      identityPath: defaultIdentityPath(statePath),
      outputPath: archivePath,
      passphrase,
    });
    process.stdout.write(`created encrypted identity backup: ${result.outputPath}\nidentity: ${result.fingerprint}\n`);
    return;
  }
  if (action === "verify" && archivePath) {
    const passphrase = await readPassphrase(false);
    const identity = verifyIdentityBackup({ archivePath, passphrase });
    process.stdout.write(
      `verified ${BACKUP_FORMAT} version ${BACKUP_VERSION}\nidentity: ${fingerprint(identity.publicKey)}\n`,
    );
    return;
  }
  throw new Error(USAGE);
}
