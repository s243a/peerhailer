/**
 * CLI-only passphrase handling for offline identity backups. Keeping this apart
 * from the archive implementation makes it harder for a library caller to mistake
 * a passphrase for printable output. Passphrases arrive on stdin, never in argv.
 *
 * @module identityBackupCli
 */
import { StringDecoder } from "node:string_decoder";

import { defaultIdentityPath, fingerprint } from "./identity.js";
import {
  assertOfflineRestoreDestination,
  BACKUP_FORMAT,
  BACKUP_LIMITS,
  BACKUP_VERSION,
  createIdentityBackup,
  restoreIdentity,
  verifyIdentityBackup,
} from "./identityBackup.js";

const USAGE =
  "usage: hail identity backup <output> | hail identity verify <archive> | hail identity restore <archive> <output>";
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
 * Keep one async iterator and one raw-mode scope for the whole terminal exchange.
 * Returning from a `for await` loop would call the iterator's return method and
 * destroy stdin; the confirmation would then read an aborted stream. Shared pending
 * text also preserves a confirmation already buffered behind the first Enter.
 *
 * StringDecoder retains a UTF-8 code point split between chunks. CRLF is consumed as
 * one terminator even when its LF arrives in a later prompt's first pending chunk.
 * Raw mode is restored and stdin paused on success, mismatch, cancellation, EOF, and
 * over-limit errors. Prompts and newlines go to stderr, never stdout.
 *
 * @param {boolean} confirm
 */
async function readTerminalPassphrase(confirm) {
  const input = process.stdin;
  const iterator = input[Symbol.asyncIterator]();
  const decoder = new StringDecoder("utf8");
  const initiallyRaw = input.isRaw === true;
  let pending = "";
  let ended = false;
  let swallowLf = false;

  /** @returns {Promise<string | null>} */
  async function nextCharacter() {
    for (;;) {
      if (pending.length > 0) {
        const codePoint = pending.codePointAt(0);
        if (codePoint === undefined) return null;
        const character = String.fromCodePoint(codePoint);
        pending = pending.slice(character.length);
        if (swallowLf) {
          swallowLf = false;
          if (character === "\n") continue;
        }
        return character;
      }
      if (ended) return null;
      const { value, done } = await iterator.next();
      if (done) {
        ended = true;
        pending = decoder.end();
      } else {
        pending = decoder.write(Buffer.isBuffer(value) ? value : Buffer.from(value));
      }
    }
  }

  /** @param {string} prompt */
  async function readHiddenPassphrase(prompt) {
    process.stderr.write(prompt);
    let passphrase = "";
    try {
      for (;;) {
        const character = await nextCharacter();
        if (character === null) throw new Error("passphrase input ended before Enter");
        if (character === "\r") {
          swallowLf = true;
          return passphrase;
        }
        if (character === "\n" || character === "\x04") return passphrase;
        if (character === "\x03") throw new Error("passphrase input cancelled");
        if (character === "\x7f" || character === "\b") {
          passphrase = Array.from(passphrase).slice(0, -1).join("");
          continue;
        }
        passphrase += character;
        if (Buffer.byteLength(passphrase, "utf8") > BACKUP_LIMITS.passphraseBytes) {
          throw new Error(`backup passphrase exceeds ${BACKUP_LIMITS.passphraseBytes} UTF-8 bytes`);
        }
      }
    } finally {
      process.stderr.write("\n");
    }
  }

  try {
    // Enable raw mode before the first prompt so a fast PTY client cannot race
    // the prompt and have its first entry echoed by the terminal driver.
    input.setRawMode(true);
    input.resume();
    const passphrase = await readHiddenPassphrase(confirm ? "New backup passphrase: " : "Backup passphrase: ");
    if (!confirm) return passphrase;
    const repeated = await readHiddenPassphrase("Repeat backup passphrase: ");
    if (passphrase !== repeated) throw new Error("backup passphrases do not match");
    return passphrase;
  } finally {
    try {
      input.setRawMode(initiallyRaw);
    } finally {
      input.pause();
    }
  }
}

/** @param {boolean} confirm */
async function readPassphrase(confirm) {
  if (!process.stdin.isTTY) return readPipedPassphrase(confirm);
  return readTerminalPassphrase(confirm);
}

/**
 * Execute before the normal CLI loads directory state or calls loadIdentity.
 * Success output contains only a path, format or action label, and public fingerprint.
 *
 * @param {{action: string | undefined, archivePath: string | undefined, outputPath?: string | undefined, statePath: string}} options
 */
export async function runIdentityBackupCommand({ action, archivePath, outputPath, statePath }) {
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
  if (action === "restore" && archivePath && outputPath) {
    // Fail closed before prompting for a passphrase on a non-staging destination;
    // restoreIdentity applies the same policy again at the library boundary.
    assertOfflineRestoreDestination(outputPath, { statePath });
    const passphrase = await readPassphrase(false);
    const result = restoreIdentity({ archivePath, outputPath, passphrase, statePath });
    process.stdout.write(`restored offline identity to new plaintext file: ${result.outputPath}\nidentity: ${result.fingerprint}\n`);
    return;
  }
  throw new Error(USAGE);
}
