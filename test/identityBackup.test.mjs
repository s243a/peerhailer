/**
 * Offline identity backup regressions. Every key, archive, state directory and CLI
 * process is disposable; no live identity, user state, network or daemon is used.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createCipheriv, scryptSync } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  BACKUP_FORMAT,
  BACKUP_LIMITS,
  BACKUP_VERSION,
  createIdentityBackup,
  restoreIdentity,
  verifyIdentityBackup,
} from "../src/identityBackup.js";
import { defaultIdentityPath, fingerprint, generateIdentity, readCompleteIdentity } from "../src/identity.js";
import { defaultStatePath, sidecarPath } from "../src/state.js";

const CLI = fileURLToPath(new URL("../bin/hail.js", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));
const PASS = "correct horse battery staple";
const WRONG_PASS = "this is not the backup passphrase";

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), "peerhailer-identity-backup-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function command(args, { input = "", env = {}, timeoutMs = 15_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      cwd: REPO,
      env: { ...process.env, ...env, EXPECT_ID: "" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`offline command timed out:\n${stdout}${stderr}`));
    }, timeoutMs);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.once("error", (cause) => {
      clearTimeout(timer);
      reject(cause);
    });
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr, out: stdout + stderr });
    });
    child.stdin.on("error", () => {}); // an early refusal may close stdin before our write ends
    child.stdin.end(input);
  });
}

function writeIdentity(path, identity) {
  mkdirSync(dirname(path), { recursive: true });
  const body = typeof identity === "string" ? identity : `${JSON.stringify(identity, null, 2)}\n`;
  writeFileSync(path, body, { mode: 0o600 });
  return body;
}

function fixture(t, identity = generateIdentity()) {
  const dir = scratch(t);
  const statePath = join(dir, "config", "directory.json");
  const identityPath = join(dirname(statePath), "identity.json");
  const outputPath = join(dir, "identity.backup.json");
  const identityBytes = writeIdentity(identityPath, identity);
  const stateBytes = '{"self":{"name":"do-not-rename"},"trust":{"model":"direct"},"marker":"preserve-me"}\n';
  writeFileSync(statePath, stateBytes);
  return { dir, statePath, identityPath, outputPath, identity, identityBytes, stateBytes };
}

function assertFixtureUntouched(value) {
  assert.equal(readFileSync(value.identityPath, "utf8"), value.identityBytes, "identity bytes changed");
  assert.equal(readFileSync(value.statePath, "utf8"), value.stateBytes, "directory/trust bytes changed");
  assert.deepEqual(
    readdirSync(dirname(value.statePath)).sort(),
    ["directory.json", "identity.json"],
    "an offline command created state sidecars",
  );
}

function assertNoSecrets(result, identity, passphrases = [PASS, WRONG_PASS]) {
  for (const output of [result.stdout, result.stderr]) {
    for (const passphrase of passphrases) assert.equal(output.includes(passphrase), false, "a passphrase was printed");
    assert.equal(output.includes(identity.privateKey), false, "the signing private key was printed");
    assert.equal(output.includes(identity.sealPrivateKey), false, "the sealing private key was printed");
  }
}

function createArchive(value, path = value.outputPath, passphrase = PASS) {
  return createIdentityBackup({ identityPath: value.identityPath, outputPath: path, passphrase });
}

function rewrapPublicPem(pem, width, newline) {
  const lines = pem.trim().split(/\r?\n/);
  const body = lines.slice(1, -1).join("");
  return `\n${lines[0]}${newline}${(body.match(new RegExp(`.{1,${width}}`, "g")) ?? []).join(newline)}${newline}${lines.at(-1)}${newline}`;
}

function flipBase64(value) {
  const decoded = Buffer.from(value, "base64");
  decoded[decoded.length - 1] ^= 1;
  return decoded.toString("base64");
}

const PTY_AVAILABLE = process.platform !== "win32" && spawnSync("python3", ["-c", ""], { stdio: "ignore" }).status === 0;

// A Python-standard-library PTY harness keeps this regression dependency-free on
// POSIX CI. The disposable passphrase and paths arrive on the helper's stdin, not
// in its argv. The helper returns status only, never the terminal transcript.
const PTY_HELPER = String.raw`
import errno
import json
import os
import pty
import select
import subprocess
import sys
import termios
import time

config = json.load(sys.stdin)
node, cli = sys.argv[1:3]
master, slave = pty.openpty()
initial_flags = termios.tcgetattr(slave)[3]
transcript = bytearray()
child = None
timed_out = False
result = {}

def pump(wait):
    deadline = time.monotonic() + wait
    while True:
        remaining = max(0, deadline - time.monotonic())
        ready = select.select([master], [], [], remaining)[0]
        if not ready:
            return
        try:
            chunk = os.read(master, 65536)
        except OSError as exc:
            if exc.errno == errno.EIO:
                return
            raise
        if not chunk:
            return
        transcript.extend(chunk)
        if time.monotonic() >= deadline:
            return

def wait_for(needle, seconds):
    deadline = time.monotonic() + seconds
    while needle not in transcript and child.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        pump(min(0.1, remaining))
    return needle in transcript

try:
    env = dict(os.environ)
    env["EXPECT_ID"] = ""
    kind = config.get("kind", "backup")
    args = (
        [node, cli, "--state", config["statePath"], "identity", "restore", config["archivePath"], config["outputPath"]]
        if kind == "restore"
        else [node, cli, "--state", config["statePath"], "identity", "backup", config["outputPath"]]
    )
    child = subprocess.Popen(
        args,
        cwd=config["cwd"],
        env=env,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        start_new_session=True,
    )
    first_prompt = b"Backup passphrase: " if kind == "restore" else b"New backup passphrase: "
    result["sawFirst"] = wait_for(first_prompt, 10)
    if not result["sawFirst"]:
        raise RuntimeError("first hidden prompt did not appear")

    # Entries are deliberately supplied together. Split the first non-ASCII code
    # point between writes to exercise incremental UTF-8 decoding too.
    entries = [config["passphrase"]]
    if kind != "restore":
        entries.append(config["passphrase"])
    payload = ("\r\n".join(entries) + "\r\n").encode("utf-8")
    split = next((index + 1 for index, byte in enumerate(payload) if byte >= 128), len(payload))
    os.write(master, payload[:split])
    pump(0.05)
    os.write(master, payload[split:])
    result["sawRepeat"] = True if kind == "restore" else wait_for(b"Repeat backup passphrase: ", 10)

    deadline = time.monotonic() + 15
    while child.poll() is None and time.monotonic() < deadline:
        pump(0.1)
    if child.poll() is None:
        timed_out = True
        child.kill()
    child.wait()
    pump(0.2)

    secret = config["passphrase"].encode("utf-8")
    marker = b"PTY-NO-ECHO-"
    result.update({
        "childCode": child.returncode,
        "echoed": secret in transcript or marker in transcript,
        "terminalRestored": termios.tcgetattr(slave)[3] == initial_flags,
    })
except Exception as exc:
    result["helperError"] = type(exc).__name__ + ": " + str(exc)
finally:
    if child is not None and child.poll() is None:
        child.kill()
        child.wait()
    result["timedOut"] = timed_out
    os.close(master)
    os.close(slave)

print(json.dumps(result))
`;

function ptyBackup(value, passphrase, kind = "backup") {
  return new Promise((resolve, reject) => {
    const child = spawn("python3", ["-c", PTY_HELPER, process.execPath, CLI], {
      cwd: REPO,
      env: { ...process.env, EXPECT_ID: "" },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("PTY control timed out"));
    }, 30_000);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => (stdout += chunk));
    child.stderr.on("data", (chunk) => (stderr += chunk));
    child.once("error", (cause) => {
      clearTimeout(timer);
      reject(cause);
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      if (code !== 0) return reject(new Error(`PTY helper exited ${code}: ${stderr}`));
      try {
        resolve(JSON.parse(stdout));
      } catch (cause) {
        reject(cause);
      }
    });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify({
      cwd: REPO,
      kind,
      statePath: value.statePath,
      archivePath: value.archivePath ?? value.outputPath,
      outputPath: value.outputPath,
      passphrase,
    }));
  });
}

test("backup and verify round-trip exact alternate PEM text without state or secret side effects", async (t) => {
  const generated = generateIdentity();
  const identity = {
    ...generated,
    publicKey: rewrapPublicPem(generated.publicKey, 16, "\r\n"),
    sealPublicKey: rewrapPublicPem(generated.sealPublicKey, 24, "\n"),
  };
  const value = fixture(t, identity);
  const expectedFingerprint = fingerprint(identity.publicKey);

  const backup = await command(
    ["--state", value.statePath, "identity", "backup", value.outputPath],
    { input: `${PASS}\n${PASS}\n` },
  );
  assert.equal(backup.code, 0, backup.out);
  assert.match(backup.stdout, /created encrypted identity backup/);
  assert.ok(backup.stdout.includes(expectedFingerprint));
  assertNoSecrets(backup, identity);
  assertFixtureUntouched(value);

  const archiveBytes = readFileSync(value.outputPath, "utf8");
  const archive = JSON.parse(archiveBytes);
  assert.equal(archive.format, BACKUP_FORMAT);
  assert.equal(archive.version, BACKUP_VERSION);
  assert.equal(archive.kdf.name, "scrypt");
  assert.equal(archive.cipher.name, "aes-256-gcm");
  for (const secret of [PASS, identity.publicKey, identity.privateKey, identity.sealPublicKey, identity.sealPrivateKey]) {
    assert.equal(archiveBytes.includes(secret), false, "the archive exposed plaintext identity material");
  }
  if (process.platform !== "win32") assert.equal(statSync(value.outputPath).mode & 0o777, 0o600);

  const verified = verifyIdentityBackup({ archivePath: value.outputPath, passphrase: PASS });
  assert.deepEqual(verified, identity, "verification did not preserve all four identity fields exactly");
  assert.equal(fingerprint(verified.publicKey), expectedFingerprint);

  const check = await command(
    ["identity", "verify", value.outputPath, "--state", value.statePath],
    { input: `${PASS}\n` },
  );
  assert.equal(check.code, 0, check.out);
  assert.match(check.stdout, /verified peerhailer-identity-backup version 1/);
  assert.ok(check.stdout.includes(expectedFingerprint));
  assertNoSecrets(check, identity);
  assertFixtureUntouched(value);
});

test("a real PTY hides both UTF-8 entries, preserves buffered confirmation, restores the terminal, and verifies", {
  skip: PTY_AVAILABLE ? false : "requires python3 and a POSIX pseudo-terminal",
}, async (t) => {
  const value = fixture(t);
  const passphrase = "PTY-NO-ECHO-päss🐎秘密";
  const control = await ptyBackup(value, passphrase);
  assert.equal(control.helperError, undefined, control.helperError);
  assert.equal(control.sawFirst, true, "the first hidden prompt did not appear");
  assert.equal(control.sawRepeat, true, "the confirmation prompt did not appear");
  assert.equal(control.echoed, false, "the terminal echoed a passphrase entry or its unique marker");
  assert.equal(control.timedOut, false, "interactive backup did not exit");
  assert.equal(control.childCode, 0, "interactive backup failed in the PTY");
  assert.equal(control.terminalRestored, true, "the terminal's local flags were not restored");
  assert.equal(existsSync(value.outputPath), true, "interactive backup created no archive");
  assert.deepEqual(verifyIdentityBackup({ archivePath: value.outputPath, passphrase }), value.identity);

  const checked = await command(["identity", "verify", value.outputPath, "--state", value.statePath], {
    input: `${passphrase}\n`,
  });
  assert.equal(checked.code, 0, checked.out);
  assertNoSecrets(checked, value.identity, [passphrase]);
  assertFixtureUntouched(value);
});

test("verification rejects a writerless FIFO archive without blocking", { skip: process.platform === "win32" }, async (t) => {
  const value = fixture(t);
  const fifo = join(value.dir, "archive.fifo");
  const made = spawnSync("mkfifo", [fifo]);
  assert.equal(made.status, 0, "could not create disposable FIFO");
  const result = await command(["identity", "verify", fifo, "--state", value.statePath], {
    input: `${PASS}\n`,
    timeoutMs: 2_000,
  });
  assert.notEqual(result.code, 0, result.out);
  assert.match(result.stderr, /identity backup must be a regular file/);
  assertNoSecrets(result, value.identity);
  assertFixtureUntouched(value);
});

test("creation rejects a writerless FIFO source identity without blocking or publishing", { skip: process.platform === "win32" }, async (t) => {
  const value = fixture(t);
  rmSync(value.identityPath);
  const made = spawnSync("mkfifo", [value.identityPath]);
  assert.equal(made.status, 0, "could not create disposable FIFO");
  const result = await command(["identity", "backup", value.outputPath, "--state", value.statePath], {
    input: `${PASS}\n${PASS}\n`,
    timeoutMs: 2_000,
  });
  assert.notEqual(result.code, 0, result.out);
  assert.match(result.stderr, /offline identity must be a regular file/);
  assertNoSecrets(result, value.identity);
  assert.equal(existsSync(value.outputPath), false);
  assert.equal(readFileSync(value.statePath, "utf8"), value.stateBytes);
  assert.equal(readdirSync(value.dir).some((entry) => entry.includes(".tmp-")), false);
});

test("the offline source identity read is bounded before JSON parsing", async (t) => {
  const value = fixture(t);
  const oversized = " ".repeat(BACKUP_LIMITS.archiveBytes + 1);
  writeFileSync(value.identityPath, oversized);
  const result = await command(["identity", "backup", value.outputPath, "--state", value.statePath], {
    input: `${PASS}\n${PASS}\n`,
  });
  assert.notEqual(result.code, 0, result.out);
  assert.match(result.stderr, /offline identity exceeds 65536 bytes/);
  assertNoSecrets(result, value.identity);
  assert.equal(readFileSync(value.identityPath, "utf8"), oversized);
  assert.equal(existsSync(value.outputPath), false);
  assert.equal(readFileSync(value.statePath, "utf8"), value.stateBytes);
});

test("wrong passphrase fails closed without output, archive changes, or state changes", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const archiveBytes = readFileSync(value.outputPath, "utf8");
  const result = await command(["identity", "verify", value.outputPath, "--state", value.statePath], {
    input: `${WRONG_PASS}\n`,
  });
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /wrong passphrase or corrupt backup/);
  assertNoSecrets(result, value.identity);
  assert.equal(readFileSync(value.outputPath, "utf8"), archiveBytes);
  assertFixtureUntouched(value);
});

test("ciphertext, tag, IV, and authenticated KDF tampering are all rejected", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const original = JSON.parse(readFileSync(value.outputPath, "utf8"));
  const cases = [
    ["ciphertext", (archive) => (archive.ciphertext = flipBase64(archive.ciphertext))],
    ["authentication tag", (archive) => (archive.cipher.tag = flipBase64(archive.cipher.tag))],
    ["IV", (archive) => (archive.cipher.iv = flipBase64(archive.cipher.iv))],
    ["KDF work factor", (archive) => (archive.kdf.N = 2 ** 16)],
  ];
  for (const [name, mutate] of cases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const path = join(dir, "tampered.json");
      const archive = structuredClone(original);
      mutate(archive);
      writeFileSync(path, JSON.stringify(archive));
      assert.throws(
        () => verifyIdentityBackup({ archivePath: path, passphrase: PASS }),
        /wrong passphrase or corrupt backup/,
      );
    });
  }
  assertFixtureUntouched(value);
});

test("malformed archives and unsupported envelope shapes fail before decryption", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const original = JSON.parse(readFileSync(value.outputPath, "utf8"));
  const cases = [
    ["invalid JSON", "{"],
    ["null", "null"],
    ["array", "[]"],
    ["wrong format", { ...structuredClone(original), format: "something-else" }],
    ["wrong version", { ...structuredClone(original), version: 2 }],
    ["extra top-level field", { ...structuredClone(original), unexpected: true }],
    ["missing KDF", (({ kdf, ...archive }) => archive)(structuredClone(original))],
    ["invalid salt base64", ((archive) => ((archive.kdf.salt = "not*base64"), archive))(structuredClone(original))],
    ["short salt", ((archive) => ((archive.kdf.salt = Buffer.alloc(15).toString("base64")), archive))(structuredClone(original))],
    ["extra KDF field", ((archive) => ((archive.kdf.extra = 1), archive))(structuredClone(original))],
    ["unsupported KDF", ((archive) => ((archive.kdf.name = "pbkdf2"), archive))(structuredClone(original))],
    ["unsupported cipher", ((archive) => ((archive.cipher.name = "aes-256-cbc"), archive))(structuredClone(original))],
    ["extra cipher field", ((archive) => ((archive.cipher.extra = 1), archive))(structuredClone(original))],
    ["empty ciphertext", ((archive) => ((archive.ciphertext = ""), archive))(structuredClone(original))],
    ["short authentication tag", ((archive) => ((archive.cipher.tag = Buffer.alloc(15).toString("base64")), archive))(structuredClone(original))],
  ];
  for (const [name, body] of cases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const path = join(dir, "malformed.json");
      writeFileSync(path, typeof body === "string" ? body : JSON.stringify(body));
      assert.throws(() => verifyIdentityBackup({ archivePath: path, passphrase: PASS }), /backup|KDF|cipher|ciphertext/);
    });
  }
  assertFixtureUntouched(value);
});

test("untrusted KDF, ciphertext, archive, and passphrase resource bounds are enforced", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const original = JSON.parse(readFileSync(value.outputPath, "utf8"));
  const kdfCases = [
    ["excessive N", (archive) => (archive.kdf.N = 2 ** 31)],
    ["N below minimum", (archive) => (archive.kdf.N = 1000)],
    ["non-power-of-two N", (archive) => (archive.kdf.N = 16385)],
    ["zero r", (archive) => (archive.kdf.r = 0)],
    ["excessive r", (archive) => (archive.kdf.r = 17)],
    ["excessive p", (archive) => (archive.kdf.p = 5)],
    ["excessive combined work", (archive) => ((archive.kdf.N = 2 ** 17), (archive.kdf.r = 16))],
    ["non-integer N", (archive) => (archive.kdf.N = 32768.5)],
  ];
  for (const [name, mutate] of kdfCases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const path = join(dir, "bounded-kdf.json");
      const archive = structuredClone(original);
      mutate(archive);
      writeFileSync(path, JSON.stringify(archive));
      assert.throws(
        () => verifyIdentityBackup({ archivePath: path, passphrase: PASS }),
        /resource bounds|safe integers/,
      );
    });
  }

  const oversizedCiphertext = join(value.dir, "oversized-ciphertext.json");
  const oversized = structuredClone(original);
  oversized.ciphertext = Buffer.alloc(BACKUP_LIMITS.plaintextBytes + 1, 1).toString("base64");
  writeFileSync(oversizedCiphertext, JSON.stringify(oversized));
  assert.throws(() => verifyIdentityBackup({ archivePath: oversizedCiphertext, passphrase: PASS }), /decoded length/);

  const oversizedArchive = join(value.dir, "oversized-archive.json");
  writeFileSync(oversizedArchive, Buffer.alloc(BACKUP_LIMITS.archiveBytes + 1, 0x20));
  assert.throws(() => verifyIdentityBackup({ archivePath: oversizedArchive, passphrase: PASS }), /exceeds 65536 bytes/);
  assert.throws(
    () => verifyIdentityBackup({ archivePath: value.outputPath, passphrase: "x".repeat(BACKUP_LIMITS.passphraseBytes + 1) }),
    /passphrase exceeds/,
  );
  assertFixtureUntouched(value);
});

test("missing, legacy, malformed, incomplete, and mismatched source identities never initialize or migrate", async (t) => {
  const generated = generateIdentity();
  const other = generateIdentity();
  const cases = [
    ["missing", null],
    ["legacy", { publicKey: generated.publicKey, privateKey: generated.privateKey }],
    ["malformed JSON", '{"publicKey":'],
    ["half a sealing pair", { publicKey: generated.publicKey, privateKey: generated.privateKey, sealPublicKey: generated.sealPublicKey }],
    ["mismatched signing pair", { ...generated, publicKey: other.publicKey }],
    ["mismatched sealing pair", { ...generated, sealPublicKey: other.sealPublicKey }],
  ];
  for (const [name, identity] of cases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const statePath = join(dir, "config", "directory.json");
      const identityPath = join(dirname(statePath), "identity.json");
      const outputPath = join(dir, "must-not-exist.backup");
      mkdirSync(dirname(statePath), { recursive: true });
      const stateBytes = '{"trust":{"model":"direct"},"marker":"unchanged"}\n';
      writeFileSync(statePath, stateBytes);
      const original = identity === null ? null : writeIdentity(identityPath, identity);

      const result = await command(["identity", "backup", outputPath, "--state", statePath], {
        input: `${PASS}\n${PASS}\n`,
      });
      assert.notEqual(result.code, 0, result.out);
      assert.equal(result.stdout, "");
      assertNoSecrets(result, generated);
      assert.equal(existsSync(outputPath), false);
      assert.equal(readFileSync(statePath, "utf8"), stateBytes);
      if (original === null) assert.equal(existsSync(identityPath), false, "a missing identity was initialized");
      else assert.equal(readFileSync(identityPath, "utf8"), original, "identity was migrated or replaced");
      assert.deepEqual(
        readdirSync(dirname(statePath)).filter((entry) => entry.includes("lock") || entry.includes("tmp")),
        [],
      );
    });
  }
});

test("an existing output is never overwritten and temporary files are cleaned up", async (t) => {
  const value = fixture(t);
  const sentinel = "existing backup or unrelated file\n";
  writeFileSync(value.outputPath, sentinel);
  const result = await command(["identity", "backup", value.outputPath, "--state", value.statePath], {
    input: `${PASS}\n${PASS}\n`,
  });
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /already exists; refusing to overwrite/);
  assertNoSecrets(result, value.identity);
  assert.equal(readFileSync(value.outputPath, "utf8"), sentinel);
  assert.equal(
    readdirSync(value.dir).some((entry) => entry.includes(".tmp-")),
    false,
    "the losing temporary archive was left behind",
  );
  assertFixtureUntouched(value);
});

test("a passphrase confirmation mismatch creates no archive and has no identity side effects", async (t) => {
  const value = fixture(t);
  const result = await command(["identity", "backup", value.outputPath, "--state", value.statePath], {
    input: `${PASS}\n${WRONG_PASS}\n`,
  });
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /passphrases do not match/);
  assertNoSecrets(result, value.identity);
  assert.equal(existsSync(value.outputPath), false);
  assertFixtureUntouched(value);
});

test("concurrent creators atomically elect one new output and never overwrite the winner", async (t) => {
  const value = fixture(t);
  const results = await Promise.all(
    [0, 1].map(() =>
      command(["identity", "backup", value.outputPath, "--state", value.statePath], {
        input: `${PASS}\n${PASS}\n`,
      }),
    ),
  );
  assert.deepEqual(results.map((result) => result.code).sort(), [0, 1]);
  const loser = results.find((result) => result.code !== 0);
  assert.match(loser.stderr, /already exists; refusing to overwrite/);
  assert.equal(loser.stdout, "");
  for (const result of results) assertNoSecrets(result, value.identity);
  assert.deepEqual(verifyIdentityBackup({ archivePath: value.outputPath, passphrase: PASS }), value.identity);
  assert.equal(readdirSync(value.dir).some((entry) => entry.includes(".tmp-")), false);
  assertFixtureUntouched(value);
});

test("verification does not create even a missing --state directory", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const missingState = join(value.dir, "never-created", "nested", "directory.json");
  const result = await command(["identity", "verify", value.outputPath, "--state", missingState], {
    input: `${PASS}\n`,
  });
  assert.equal(result.code, 0, result.out);
  assert.equal(existsSync(dirname(missingState)), false, "verification created an offline state directory");
  assertNoSecrets(result, value.identity);
  assertFixtureUntouched(value);
});

/** Re-encrypt a test payload using the documented version-1 envelope and AAD. */
function resealPayload(archive, payload) {
  const salt = Buffer.from(archive.kdf.salt, "base64");
  const iv = Buffer.from(archive.cipher.iv, "base64");
  const { N, r, p } = archive.kdf;
  const key = scryptSync(PASS, salt, BACKUP_LIMITS.keyBytes, {
    N,
    r,
    p,
    maxmem: BACKUP_LIMITS.scryptMaxMemory,
  });
  const plaintext = Buffer.from(JSON.stringify(payload), "utf8");
  try {
    const aad = Buffer.from(
      JSON.stringify([
        BACKUP_FORMAT,
        BACKUP_VERSION,
        "scrypt",
        archive.kdf.salt,
        N,
        r,
        p,
        "aes-256-gcm",
        archive.cipher.iv,
      ]),
      "utf8",
    );
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return {
      ...archive,
      cipher: { ...archive.cipher, tag: cipher.getAuthTag().toString("base64") },
      ciphertext: ciphertext.toString("base64"),
    };
  } finally {
    key.fill(0);
    plaintext.fill(0);
  }
}

test("authenticated archives containing invalid identity payloads still fail strict validation", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const original = JSON.parse(readFileSync(value.outputPath, "utf8"));
  const other = generateIdentity();
  const cases = [
    ["legacy identity", { publicKey: value.identity.publicKey, privateKey: value.identity.privateKey }],
    ["mismatched signing pair", { ...value.identity, publicKey: other.publicKey }],
    ["mismatched sealing pair", { ...value.identity, sealPublicKey: other.sealPublicKey }],
    ["public PEM with appended private material", { ...value.identity, publicKey: `${value.identity.publicKey}\n${value.identity.privateKey}` }],
    ["extra payload field", { ...value.identity, unexpected: "not part of version 1" }],
    ["non-object payload", null],
  ];
  for (const [name, payload] of cases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const path = join(dir, "authenticated-invalid.json");
      writeFileSync(path, JSON.stringify(resealPayload(original, payload)));
      assert.throws(
        () => verifyIdentityBackup({ archivePath: path, passphrase: PASS }),
        /complete valid identity|payload must contain exactly|payload must be an object/,
      );
    });
  }
  assertFixtureUntouched(value);
});


function runRestore(archivePath, outputPath, statePath, passphrase = PASS, timeoutMs = 15_000, env = {}) {
  return command(["identity", "restore", archivePath, outputPath, "--state", statePath], {
    input: `${passphrase}\n`,
    timeoutMs,
    env,
  });
}

function assertNoTemporaryOutput(directory) {
  assert.equal(
    readdirSync(directory).some((entry) => entry.includes(".tmp-")),
    false,
    `temporary output left in ${directory}`,
  );
}

test("restore writes a new 0600 plaintext identity with exact PEM text and no state effects", async (t) => {
  const generated = generateIdentity();
  const identity = {
    ...generated,
    publicKey: rewrapPublicPem(generated.publicKey, 19, "\r\n"),
    sealPublicKey: rewrapPublicPem(generated.sealPublicKey, 31, "\n"),
  };
  const value = fixture(t, identity);
  createArchive(value);
  const archiveBytes = readFileSync(value.outputPath, "utf8");
  const destination = join(value.dir, "restored-identity.json");

  const result = await runRestore(value.outputPath, destination, value.statePath);
  assert.equal(result.code, 0, result.out);
  assert.match(result.stdout, /restored offline identity to new plaintext file/);
  assert.ok(result.stdout.includes(fingerprint(identity.publicKey)));
  assertNoSecrets(result, value.identity);
  assert.equal(readFileSync(value.outputPath, "utf8"), archiveBytes, "source archive changed");

  const body = readFileSync(destination, "utf8");
  const restored = JSON.parse(body);
  assert.deepEqual(restored, identity);
  assert.equal(restored.publicKey, identity.publicKey, "public PEM text was reformatted");
  assert.equal(restored.sealPublicKey, identity.sealPublicKey, "sealing PEM text was reformatted");
  assert.equal(restored.privateKey, identity.privateKey);
  assert.equal(restored.sealPrivateKey, identity.sealPrivateKey);
  assert.equal(fingerprint(restored.publicKey), fingerprint(identity.publicKey));
  assert.deepEqual(readCompleteIdentity(destination), identity, "strict offline reader refused restored identity");
  if (process.platform !== "win32") assert.equal(statSync(destination).mode & 0o777, 0o600);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("a real PTY hides restore input, restores the terminal, and writes a verifiable identity", {
  skip: PTY_AVAILABLE ? false : "requires python3 and a POSIX pseudo-terminal",
}, async (t) => {
  const value = fixture(t);
  const passphrase = "RESTORE-PTY-NO-ECHO-päss🐎秘密";
  createArchive(value, value.outputPath, passphrase);
  const archiveBytes = readFileSync(value.outputPath, "utf8");
  const destination = join(value.dir, "restored-by-pty.json");
  const control = await ptyBackup(
    { ...value, archivePath: value.outputPath, outputPath: destination },
    passphrase,
    "restore",
  );
  assert.equal(control.helperError, undefined, control.helperError);
  assert.equal(control.sawFirst, true, "the restore hidden prompt did not appear");
  assert.equal(control.echoed, false, "the restore passphrase was echoed");
  assert.equal(control.timedOut, false, "interactive restore did not exit");
  assert.equal(control.childCode, 0, "interactive restore failed in the PTY");
  assert.equal(control.terminalRestored, true, "the terminal's local flags were not restored");
  assert.equal(readFileSync(value.outputPath, "utf8"), archiveBytes);
  assert.deepEqual(readCompleteIdentity(destination), value.identity);
  assert.equal(fingerprint(readCompleteIdentity(destination).publicKey), fingerprint(value.identity.publicKey));
  if (process.platform !== "win32") assert.equal(statSync(destination).mode & 0o777, 0o600);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("restore rejects a wrong passphrase without creating output or leaking secrets", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const archiveBytes = readFileSync(value.outputPath, "utf8");
  const destination = join(value.dir, "must-not-exist.json");

  const result = await runRestore(value.outputPath, destination, value.statePath, WRONG_PASS);
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /wrong passphrase or corrupt backup/);
  assertNoSecrets(result, value.identity);
  assert.equal(existsSync(destination), false);
  assert.equal(readFileSync(value.outputPath, "utf8"), archiveBytes);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("restore reuses bounded piped input rules and never accepts a second confirmation line", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const destination = join(value.dir, "piped-must-not-exist.json");
  const result = await command(
    ["identity", "restore", value.outputPath, destination, "--state", value.statePath],
    { input: `${PASS}\n${PASS}\n` },
  );
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assertNoSecrets(result, value.identity);
  assert.equal(existsSync(destination), false);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("restore rejects authenticated-field tampering before opening a destination", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const original = JSON.parse(readFileSync(value.outputPath, "utf8"));
  const cases = [
    ["ciphertext", (archive) => (archive.ciphertext = flipBase64(archive.ciphertext))],
    ["authentication tag", (archive) => (archive.cipher.tag = flipBase64(archive.cipher.tag))],
    ["IV", (archive) => (archive.cipher.iv = flipBase64(archive.cipher.iv))],
    ["KDF work factor", (archive) => (archive.kdf.N = 2 ** 16)],
  ];
  for (const [name, mutate] of cases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const archive = structuredClone(original);
      mutate(archive);
      const archivePath = join(dir, "tampered.json");
      const destination = join(dir, "restored.json");
      writeFileSync(archivePath, JSON.stringify(archive));
      assert.throws(
        () => restoreIdentity({ archivePath, outputPath: destination, passphrase: PASS }),
        /wrong passphrase or corrupt backup/,
      );
      assert.equal(existsSync(destination), false);
      assertNoTemporaryOutput(dir);
      assertFixtureUntouched(value);
    });
  }
});

test("restore refuses authenticated payloads that are not complete matching Ed25519/X25519 identities", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const original = JSON.parse(readFileSync(value.outputPath, "utf8"));
  const other = generateIdentity();
  const cases = [
    ["legacy identity", { publicKey: value.identity.publicKey, privateKey: value.identity.privateKey }],
    [
      "half a sealing pair",
      {
        publicKey: value.identity.publicKey,
        privateKey: value.identity.privateKey,
        sealPublicKey: value.identity.sealPublicKey,
      },
    ],
    ["mismatched signing pair", { ...value.identity, publicKey: other.publicKey }],
    ["mismatched sealing pair", { ...value.identity, sealPublicKey: other.sealPublicKey }],
    ["public PEM with appended private material", {
      ...value.identity,
      publicKey: `${value.identity.publicKey}\n${value.identity.privateKey}`,
    }],
    ["extra payload field", { ...value.identity, unexpected: "not part of version 1" }],
    ["non-object payload", null],
  ];
  for (const [name, payload] of cases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const archivePath = join(dir, "invalid-payload.json");
      const destination = join(dir, "must-not-exist.json");
      writeFileSync(archivePath, JSON.stringify(resealPayload(original, payload)));
      assert.throws(
        () => restoreIdentity({ archivePath, outputPath: destination, passphrase: PASS }),
        /complete valid identity|payload must contain exactly|payload must be an object/,
      );
      assert.equal(existsSync(destination), false, `${name} wrote a destination`);
      assertNoTemporaryOutput(dir);
      assertFixtureUntouched(value);
    });
  }
});

test("restore refuses existing regular files, symlinks, directories, and FIFO destinations", async (t) => {
  await t.test("regular file", async (t) => {
    const value = fixture(t);
    createArchive(value);
    const destination = join(value.dir, "existing-restored.json");
    const sentinel = "existing plaintext or unrelated file\n";
    writeFileSync(destination, sentinel, { mode: 0o600 });
    const result = await runRestore(value.outputPath, destination, value.statePath);
    assert.notEqual(result.code, 0, result.out);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /restore output .* already exists; refusing to overwrite/);
    assertNoSecrets(result, value.identity);
    assert.equal(readFileSync(destination, "utf8"), sentinel);
    assertNoTemporaryOutput(value.dir);
    assertFixtureUntouched(value);
  });

  if (process.platform !== "win32") {
    await t.test("symlink to an existing file", async (t) => {
      const value = fixture(t);
      createArchive(value);
      const target = join(value.dir, "symlink-target");
      const destination = join(value.dir, "restore-symlink");
      writeFileSync(target, "symlink target sentinel\n");
      symlinkSync(target, destination);
      const result = await runRestore(value.outputPath, destination, value.statePath);
      assert.notEqual(result.code, 0, result.out);
      assert.equal(result.stdout, "");
      assert.match(result.stderr, /restore output .* already exists; refusing to overwrite/);
      assertNoSecrets(result, value.identity);
      assert.equal(lstatSync(destination).isSymbolicLink(), true);
      assert.equal(readlinkSync(destination), target);
      assert.equal(readFileSync(target, "utf8"), "symlink target sentinel\n");
      assertNoTemporaryOutput(value.dir);
      assertFixtureUntouched(value);
    });

    await t.test("dangling symlink", async (t) => {
      const value = fixture(t);
      createArchive(value);
      const target = join(value.dir, "missing-symlink-target");
      const destination = join(value.dir, "restore-dangling-symlink");
      symlinkSync(target, destination);
      const result = await runRestore(value.outputPath, destination, value.statePath);
      assert.notEqual(result.code, 0, result.out);
      assert.equal(result.stdout, "");
      assert.match(result.stderr, /restore output .* already exists; refusing to overwrite/);
      assertNoSecrets(result, value.identity);
      assert.equal(lstatSync(destination).isSymbolicLink(), true);
      assert.equal(existsSync(target), false, "dangling symlink target was created");
      assertNoTemporaryOutput(value.dir);
      assertFixtureUntouched(value);
    });

    await t.test("directory destination", async (t) => {
      const value = fixture(t);
      createArchive(value);
      const destination = join(value.dir, "existing-directory");
      mkdirSync(destination);
      const result = await runRestore(value.outputPath, destination, value.statePath);
      assert.notEqual(result.code, 0, result.out);
      assert.match(result.stderr, /restore output .* already exists; refusing to overwrite/);
      assertNoSecrets(result, value.identity);
      assert.equal(lstatSync(destination).isDirectory(), true);
      assert.deepEqual(readdirSync(destination), []);
      assertNoTemporaryOutput(value.dir);
      assertFixtureUntouched(value);
    });

    await t.test("FIFO destination", async (t) => {
      const value = fixture(t);
      createArchive(value);
      const destination = join(value.dir, "existing-fifo");
      assert.equal(spawnSync("mkfifo", [destination]).status, 0);
      const result = await runRestore(value.outputPath, destination, value.statePath, PASS, 2_000);
      assert.notEqual(result.code, 0, result.out);
      assert.match(result.stderr, /restore output .* already exists; refusing to overwrite/);
      assertNoSecrets(result, value.identity);
      assert.equal(lstatSync(destination).isFIFO(), true);
      assertNoTemporaryOutput(value.dir);
      assertFixtureUntouched(value);
    });
  }
});

test("restore refuses live identity names and never creates a missing state directory", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const currentLive = await runRestore(value.outputPath, value.identityPath, value.statePath);
  assert.notEqual(currentLive.code, 0, currentLive.out);
  assert.match(currentLive.stderr, /reserved runtime identity filename/);
  assert.equal(currentLive.stdout, "");
  assertNoSecrets(currentLive, value.identity);
  assertFixtureUntouched(value);

  const liveNonReserved = join(dirname(value.statePath), "non-identity-live-file.json");
  const liveDirRefusal = await runRestore(value.outputPath, liveNonReserved, value.statePath);
  assert.notEqual(liveDirRefusal.code, 0, liveDirRefusal.out);
  assert.match(liveDirRefusal.stderr, /configured live state directory/);
  assert.equal(existsSync(liveNonReserved), false);
  assertFixtureUntouched(value);

  const missingState = join(value.dir, "never-created", "nested", "directory.json");
  const liveDefault = defaultIdentityPath(missingState);
  const refused = await runRestore(value.outputPath, liveDefault, missingState);
  assert.notEqual(refused.code, 0, refused.out);
  assert.match(refused.stderr, /reserved runtime identity filename/);
  assert.equal(existsSync(liveDefault), false);
  assert.equal(existsSync(dirname(missingState)), false, "restore created the live state directory");

  const missingParentStaging = join(dirname(missingState), "staging-name.json");
  const missingParentRefusal = await runRestore(value.outputPath, missingParentStaging, missingState);
  assert.notEqual(missingParentRefusal.code, 0, missingParentRefusal.out);
  assert.match(missingParentRefusal.stderr, /parent directory must already exist and be a directory/);
  assert.equal(existsSync(dirname(missingState)), false, "missing-parent refusal created the parent");

  const offlineDestination = join(value.dir, "offline-despite-missing-state.json");
  const succeeded = await runRestore(value.outputPath, offlineDestination, missingState);
  assert.equal(succeeded.code, 0, succeeded.out);
  assertNoSecrets(succeeded, value.identity);
  assert.deepEqual(readCompleteIdentity(offlineDestination), value.identity);
  assert.equal(existsSync(dirname(missingState)), false, "successful restore created the state directory");
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("concurrent restorations atomically elect one winner and clean up the loser", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const destination = join(value.dir, "concurrently-restored.json");
  const results = await Promise.all([
    runRestore(value.outputPath, destination, value.statePath),
    runRestore(value.outputPath, destination, value.statePath),
  ]);
  assert.deepEqual(results.map((result) => result.code).sort(), [0, 1]);
  const loser = results.find((result) => result.code !== 0);
  assert.match(loser.stderr, /restore output .* already exists; refusing to overwrite/);
  assert.equal(loser.stdout, "");
  for (const result of results) assertNoSecrets(result, value.identity);
  assert.deepEqual(readCompleteIdentity(destination), value.identity);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("publication open and link failures leave no partial output or owned temporary files", async (t) => {
  const value = fixture(t);
  createArchive(value);

  const missingParent = join(value.dir, "missing-output-parent");
  const unavailable = join(missingParent, "staging-open-failure.json");
  const openFailure = await runRestore(value.outputPath, unavailable, value.statePath);
  assert.notEqual(openFailure.code, 0, openFailure.out);
  assert.match(openFailure.stderr, /parent directory must already exist and be a directory/);
  assert.equal(openFailure.stdout, "");
  assertNoSecrets(openFailure, value.identity);
  assert.equal(existsSync(missingParent), false, "restore created a missing output parent");
  assertNoTemporaryOutput(value.dir);

  // Existing destinations fail at linkSync, after this invocation has opened,
  // chmodded, written, fsynced, and closed its temporary file. The loser cleanup
  // path is therefore exercised, not merely preflight destination refusal.
  const linkFailureDestination = join(value.dir, "link-failure-sentinel.json");
  const sentinel = "must survive link failure\n";
  writeFileSync(linkFailureDestination, sentinel);
  const linkFailure = await runRestore(value.outputPath, linkFailureDestination, value.statePath);
  assert.notEqual(linkFailure.code, 0, linkFailure.out);
  assert.match(linkFailure.stderr, /already exists; refusing to overwrite/);
  assert.equal(readFileSync(linkFailureDestination, "utf8"), sentinel);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("restore rejects a writerless FIFO archive without blocking or publishing", {
  skip: process.platform === "win32",
}, async (t) => {
  const value = fixture(t);
  const fifo = join(value.dir, "restore-archive.fifo");
  assert.equal(spawnSync("mkfifo", [fifo]).status, 0);
  const destination = join(value.dir, "must-not-exist-from-fifo.json");
  const result = await runRestore(fifo, destination, value.statePath, PASS, 2_000);
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /identity backup must be a regular file/);
  assertNoSecrets(result, value.identity);
  assert.equal(existsSync(destination), false);
  assert.equal(lstatSync(fifo).isFIFO(), true);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("restore keeps the shared archive resource bound before decryption", async (t) => {
  const value = fixture(t);
  const archivePath = join(value.dir, "oversized-restore-archive.json");
  writeFileSync(archivePath, " ".repeat(BACKUP_LIMITS.archiveBytes + 1));
  const destination = join(value.dir, "oversized-must-not-exist.json");
  const result = await runRestore(archivePath, destination, value.statePath);
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /identity backup exceeds 65536 bytes/);
  assertNoSecrets(result, value.identity);
  assert.equal(existsSync(destination), false);
  assertNoTemporaryOutput(value.dir);
  assertFixtureUntouched(value);
});

test("restore reserves the identity.json basename and Windows aliases at CLI and library boundaries", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const stagingDir = join(value.dir, "ordinary-staging");
  mkdirSync(stagingDir);

  const cases = [
    ["identity.json", /reserved runtime identity filename/],
    ["IDENTITY.JSON", /reserved runtime identity filename/],
    ["Identity.Json", /reserved runtime identity filename/],
    ["identity.json.", /dot or space/],
    ["identity.json ", /dot or space/],
    ["identity.json::$DATA", /alternate data streams/],
    ["identity.json:private", /alternate data streams/],
    ["IDENTI~1.JSO", /reserved runtime identity filename/],
    ["IDENTI~1.JSON", /reserved runtime identity filename/],
    ["identi~a.jso", /reserved runtime identity filename/],
    ["CON.json", /device name/],
    ["nul", /device name/],
    ["lpt1.txt", /device name/],
    ["trailing-space-copy.json ", /dot or space/],
    ["back\\slash.json", /ambiguous separator/],
  ];

  for (const [name, pattern] of cases) {
    const destination = join(stagingDir, name);
    const cliResult = await runRestore(value.outputPath, destination, value.statePath);
    assert.notEqual(cliResult.code, 0, `${name}: ${cliResult.out}`);
    assert.equal(cliResult.stdout, "");
    assert.match(cliResult.stderr, pattern, name);
    assertNoSecrets(cliResult, value.identity);

    // Library boundary: enforced directly by restoreIdentity without CLI checks.
    assert.throws(
      () => restoreIdentity({ archivePath: value.outputPath, outputPath: destination, passphrase: PASS }),
      pattern,
      `library: ${name}`,
    );
    assert.throws(
      () => restoreIdentity({
        archivePath: value.outputPath,
        outputPath: destination,
        passphrase: PASS,
        statePath: value.statePath,
      }),
      pattern,
      `library with statePath: ${name}`,
    );
    assert.deepEqual(readdirSync(stagingDir), [], `refusal for ${name} left a file or temporary output`);
    assertFixtureUntouched(value);
  }

  // The same ordinary staging directory still accepts an explicit staging filename
  // at the library boundary with statePath omitted (default state elsewhere).
  const libraryStaging = join(stagingDir, "library-recovered.json");
  const result = restoreIdentity({ archivePath: value.outputPath, outputPath: libraryStaging, passphrase: PASS });
  assert.equal(result.fingerprint, fingerprint(value.identity.publicKey));
  assert.deepEqual(readCompleteIdentity(libraryStaging), value.identity);
  if (process.platform !== "win32") assert.equal(statSync(libraryStaging).mode & 0o777, 0o600);
  assertNoTemporaryOutput(stagingDir);
  assertFixtureUntouched(value);
});

test("restore refuses symlinked parent aliases into configured live state (review probe 1)", async (t) => {
  await t.test("symlink alias with missing live identity.json, configured state present", async (t) => {
    const value = fixture(t);
    createArchive(value);
    const liveDir = join(value.dir, "live");
    mkdirSync(liveDir);
    const configuredState = join(liveDir, "directory.json");
    writeFileSync(configuredState, '{"admitted":{}}\n', { mode: 0o600 });
    const alias = join(value.dir, "alias");
    symlinkSync(liveDir, alias);

    // Exact probe shape: output basename identity.json through alias -> live.
    const probe = await runRestore(value.outputPath, join(alias, "identity.json"), configuredState);
    assert.notEqual(probe.code, 0, probe.out);
    assert.equal(probe.stdout, "");
    assert.match(probe.stderr, /reserved runtime identity filename/);
    assertNoSecrets(probe, value.identity);

    // Non-reserved basename through the same symlink must still fail on the
    // canonical live state directory check, proving both layers independently.
    const viaNonReserved = await runRestore(value.outputPath, join(alias, "fresh-copy.json"), configuredState);
    assert.notEqual(viaNonReserved.code, 0, viaNonReserved.out);
    assert.match(viaNonReserved.stderr, /configured live state directory/);
    assertNoSecrets(viaNonReserved, value.identity);

    // Policy refusal runs before prompting: empty piped stdin still gets the policy error.
    const noStdin = await command(
      ["identity", "restore", value.outputPath, join(alias, "another-copy.json"), "--state", configuredState],
      { input: "" },
    );
    assert.notEqual(noStdin.code, 0, noStdin.out);
    assert.match(noStdin.stderr, /configured live state directory/);
    assertNoSecrets(noStdin, value.identity);

    assert.equal(existsSync(join(liveDir, "identity.json")), false, "probe created the missing live identity");
    assert.deepEqual(readdirSync(liveDir), ["directory.json"], "live directory gained entries");
    assertFixtureUntouched(value);
  });

  await t.test("both live state file and identity missing inside real and aliased live directory", async (t) => {
    const value = fixture(t);
    createArchive(value);
    const liveDir = join(value.dir, "empty-live");
    mkdirSync(liveDir);
    const configuredState = join(liveDir, "directory.json");
    const alias = join(value.dir, "alias-to-empty-live");
    symlinkSync(liveDir, alias);

    const targets = [
      join(alias, "identity.json"),
      join(alias, "staging-sounding.json"),
      join(liveDir, "direct-copy.json"),
      join(liveDir, "nested", "child.json"),
    ];
    mkdirSync(join(liveDir, "nested"));
    for (const target of targets) {
      const result = await runRestore(value.outputPath, target, configuredState);
      assert.notEqual(result.code, 0, `${target}: ${result.out}`);
      assertNoSecrets(result, value.identity);
      assert.match(result.stderr, /live state directory|reserved runtime identity filename|parent directory must already exist/);
    }

    // Symlinked --state spelling also resolves to the real live directory.
    const viaAliasedState = await runRestore(value.outputPath, join(liveDir, "via-aliased-state.json"), join(alias, "directory.json"));
    assert.notEqual(viaAliasedState.code, 0, viaAliasedState.out);
    assert.match(viaAliasedState.stderr, /configured live state directory/);
    assertNoSecrets(viaAliasedState, value.identity);

    // symlink/.. kernel order: lexical resolve() would collapse sneaky/.. to the
    // scratch parent, but the kernel lands inside empty-live/.
    const subDir = join(liveDir, "nested");
    const sneaky = join(value.dir, "sneaky-to-live-subdir");
    symlinkSync(subDir, sneaky);
    const kernelTraversal = await runRestore(value.outputPath, `${sneaky}${sep}..${sep}kernel-landed.json`, configuredState);
    assert.notEqual(kernelTraversal.code, 0, kernelTraversal.out);
    assert.match(kernelTraversal.stderr, /configured live state directory/);
    assertNoSecrets(kernelTraversal, value.identity);

    // Same trap in --state itself: kernel state directory is liveDir, not value.dir.
    const sneakyState = `${sneaky}${sep}..${sep}directory.json`;
    const directIntoKernelLive = await runRestore(value.outputPath, join(liveDir, "via-sneaky-state.json"), sneakyState);
    assert.notEqual(directIntoKernelLive.code, 0, directIntoKernelLive.out);
    assert.match(directIntoKernelLive.stderr, /configured live state directory/);
    assertNoSecrets(directIntoKernelLive, value.identity);

    assert.deepEqual(readdirSync(liveDir).sort(), ["nested"]);
    assert.deepEqual(readdirSync(join(liveDir, "nested")), []);
    assertFixtureUntouched(value);
  });

  await t.test("symlink alias to an ordinary non-live staging directory succeeds", async (t) => {
    const value = fixture(t);
    createArchive(value);
    const realStaging = join(value.dir, "real-staging");
    mkdirSync(realStaging);
    const stagingAlias = join(value.dir, "staging-alias");
    symlinkSync(realStaging, stagingAlias);
    const destination = join(stagingAlias, "restored-via-staging-alias.json");

    const result = await runRestore(value.outputPath, destination, value.statePath);
    assert.equal(result.code, 0, result.out);
    assertNoSecrets(result, value.identity);
    assert.deepEqual(readCompleteIdentity(join(realStaging, "restored-via-staging-alias.json")), value.identity);
    assert.deepEqual(readdirSync(realStaging), ["restored-via-staging-alias.json"]);
    assertFixtureUntouched(value);
  });
});

test("restore protects the platform-default live state directory under an alternate --state (review probe 2)", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const platformHome = join(value.dir, "disposable-platform-home");
  const platformDir = join(platformHome, "peerhailer");
  const platformState = join(platformDir, "directory.json");
  const platformIdentity = defaultIdentityPath(platformState);
  const env = { PEERHAILER_HOME: platformHome };

  const alternateDir = join(value.dir, "alternate-state");
  mkdirSync(alternateDir);
  const alternateState = join(alternateDir, "directory.json");

  await t.test("missing platform-default identity with existing platform-default directory", async (t) => {
    mkdirSync(platformDir, { recursive: true });
    const identityRefusal = await runRestore(value.outputPath, platformIdentity, alternateState, PASS, 15_000, env);
    assert.notEqual(identityRefusal.code, 0, identityRefusal.out);
    assert.equal(identityRefusal.stdout, "");
    assert.match(identityRefusal.stderr, /reserved runtime identity filename/);
    assertNoSecrets(identityRefusal, value.identity);

    // Non-reserved filename isolates the platform-default directory check.
    const otherRefusal = await runRestore(
      value.outputPath,
      join(platformDir, "non-identity-name.json"),
      alternateState,
      PASS,
      15_000,
      env,
    );
    assert.notEqual(otherRefusal.code, 0, otherRefusal.out);
    assert.match(otherRefusal.stderr, /platform-default live state directory/);
    assertNoSecrets(otherRefusal, value.identity);

    const platformAlias = join(value.dir, "platform-alias");
    symlinkSync(platformDir, platformAlias);
    const aliasRefusal = await runRestore(
      value.outputPath,
      join(platformAlias, "via-alias.json"),
      alternateState,
      PASS,
      15_000,
      env,
    );
    assert.notEqual(aliasRefusal.code, 0, aliasRefusal.out);
    assert.match(aliasRefusal.stderr, /platform-default live state directory/);
    assertNoSecrets(aliasRefusal, value.identity);

    assert.deepEqual(readdirSync(platformDir), [], "platform-default state directory was populated");
    assert.deepEqual(readdirSync(alternateDir), [], "alternate --state directory was populated");
  });

  await t.test("platform-default state file and sidecars are refused as missing destinations", async (t) => {
    for (const name of [
      "directory.json",
      "directory.json.lock",
      "route-replay.json",
      "route-keys.json",
      "route-observations.json",
      "identity.json.migration.lock",
    ]) {
      const target = join(platformDir, name);
      const result = await runRestore(value.outputPath, target, alternateState, PASS, 15_000, env);
      assert.notEqual(result.code, 0, `${name}: ${result.out}`);
      assert.match(result.stderr, /platform-default live state directory/);
      assertNoSecrets(result, value.identity);
      assert.equal(existsSync(target), false);
    }
    assert.deepEqual(readdirSync(platformDir), []);
    assert.deepEqual(readdirSync(alternateDir), []);
  });

  await t.test("library restoreIdentity also refuses platform-default state under alternate statePath", () => {
    const previousHome = process.env.PEERHAILER_HOME;
    process.env.PEERHAILER_HOME = platformHome;
    try {
      assert.throws(
        () => restoreIdentity({
          archivePath: value.outputPath,
          outputPath: join(platformDir, "library-non-reserved.json"),
          passphrase: PASS,
          statePath: alternateState,
        }),
        /platform-default live state directory/,
      );
      assert.throws(
        () => restoreIdentity({
          archivePath: value.outputPath,
          outputPath: platformIdentity,
          passphrase: PASS,
          statePath: alternateState,
        }),
        /reserved runtime identity filename/,
      );
      assert.throws(
        () => restoreIdentity({
          archivePath: value.outputPath,
          outputPath: join(platformDir, "default-state-call.json"),
          passphrase: PASS,
        }),
        /live state directory/,
      );
    } finally {
      if (previousHome === undefined) delete process.env.PEERHAILER_HOME;
      else process.env.PEERHAILER_HOME = previousHome;
    }
    assert.deepEqual(readdirSync(platformDir), []);
  });

  await t.test("missing platform-default state directory is never created", async () => {
    const absentHome = join(value.dir, "absent-platform-home");
    const absentEnv = { PEERHAILER_HOME: absentHome };
    const absentPlatformDir = dirname(defaultStatePath(absentEnv));
    const absentIdentity = defaultIdentityPath(defaultStatePath(absentEnv));
    for (const [target, pattern] of [
      [absentIdentity, /reserved runtime identity filename/],
      [join(absentPlatformDir, "staging-name.json"), /parent directory must already exist/],
    ]) {
      const result = await runRestore(value.outputPath, target, alternateState, PASS, 15_000, absentEnv);
      assert.notEqual(result.code, 0, result.out);
      assert.match(result.stderr, pattern);
      assertNoSecrets(result, value.identity);
    }
    assert.equal(existsSync(absentHome), false, "restore created the platform-default home directory");
  });

  await t.test("explicit offline staging path succeeds with alternate --state and isolated home", async (t) => {
    const staging = join(value.dir, "clean-staging");
    mkdirSync(staging);
    const destination = join(staging, "recovered-offline.json");
    const result = await runRestore(value.outputPath, destination, alternateState, PASS, 15_000, env);
    assert.equal(result.code, 0, result.out);
    assertNoSecrets(result, value.identity);
    assert.deepEqual(readCompleteIdentity(destination), value.identity);
    assert.deepEqual(readdirSync(alternateDir), []);
    assertNoTemporaryOutput(staging);
    assertFixtureUntouched(value);
  });
});

test("restore refuses the configured state file, sidecars, and locks even when missing (review probe 3)", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const liveDir = join(value.dir, "probe-three-live");
  mkdirSync(liveDir);
  const statePath = join(liveDir, "directory.json");

  const targets = [
    ["state file itself", statePath, /configured live state directory/],
    ["state writer lock", `${statePath}.lock`, /configured live state directory/],
    ["route replay sidecar", join(liveDir, "route-replay.json"), /configured live state directory/],
    ["route keys sidecar", join(liveDir, "route-keys.json"), /configured live state directory/],
    ["route observations sidecar", join(liveDir, "route-observations.json"), /configured live state directory/],
    ["identity migration lock", join(liveDir, "identity.json.migration.lock"), /configured live state directory/],
    ["live identity file", defaultIdentityPath(statePath), /reserved runtime identity filename/],
    ["lexical dot-dot traversal into live dir", `${liveDir}${sep}nested${sep}..${sep}traversal.json`, /configured live state directory/],
  ];
  mkdirSync(join(liveDir, "nested"));

  for (const [label, target, pattern] of targets) {
    const result = await runRestore(value.outputPath, target, statePath);
    assert.notEqual(result.code, 0, `${label}: ${result.out}`);
    assert.equal(result.stdout, "", label);
    assert.match(result.stderr, pattern, label);
    assertNoSecrets(result, value.identity);

    assert.throws(
      () => restoreIdentity({ archivePath: value.outputPath, outputPath: target, passphrase: PASS, statePath }),
      pattern,
      `library ${label}`,
    );
    assert.deepEqual(readdirSync(liveDir).sort(), ["nested"], `${label} created an entry in live state`);
    assert.deepEqual(readdirSync(join(liveDir, "nested")), []);
    assertFixtureUntouched(value);
  }

  // An existing state sentinel is likewise untouched, refused by policy before open.
  const sentinel = '{"gate":{"locked":true}}\n';
  writeFileSync(statePath, sentinel, { mode: 0o600 });
  const existingRefusal = await runRestore(value.outputPath, statePath, statePath);
  assert.notEqual(existingRefusal.code, 0, existingRefusal.out);
  assert.match(existingRefusal.stderr, /configured live state directory/);
  assertNoSecrets(existingRefusal, value.identity);
  assert.equal(readFileSync(statePath, "utf8"), sentinel);
  assert.deepEqual(readdirSync(liveDir).sort(), ["directory.json", "nested"]);
  assertFixtureUntouched(value);
});

// Filesystem open/link instrumentation (round-2 review controls, Node 22-aware classifier).
// Library calls run synchronously inside try/finally with syncBuiltinESMExports so
// named ESM `openSync`/`linkSync` bindings in identityBackup.js are genuinely wrapped.
// CLI children are preloaded with an equivalent CJS spy via NODE_OPTIONS --require.
// Both record EVERY openSync/linkSync attempt rather than relying on post-cleanup listings.
//
// Node 20 reads ESM source in C++ internals without calling JS `fs.openSync`, whereas
// Node 22's `getSourceSync` (`node:internal/modules/esm/load`) calls `readFileSync` ->
// `openSync(url, "r")` with a `file:` URL object. Read-only `'r'` opens are NOT broadly
// ignored: `publishNewFile` itself opens the destination directory with `'r'` for fsync,
// and archive reads are opens of the archive path. A call is counted as a module read
// ONLY when every independent provenance signal holds together (URL object + file:
// protocol + exact string flag `'r'` + ESM loader source-reader stack frame + resolved
// JS-module path (`.js`/`.mjs`/`.cjs`) inside allowed module roots (default `bin/`/`src/`)), and it never targets `archivePath`.

const requireCjs = createRequire(import.meta.url);
const MODULE_LOAD_ROOTS = [join(REPO, "bin"), join(REPO, "src")];

function openCallRecord(path, flags) {
  const isUrl = path instanceof URL;
  return {
    op: "open",
    path: String(path),
    isUrl,
    urlProtocol: isUrl ? path.protocol : null,
    flags: typeof flags === "number" ? flags : String(flags),
    stack: String(new Error().stack || "").split("\n").slice(0, 12).join("\n"),
  };
}

function isPathInsideRoot(targetPath, root) {
  const rel = relative(root, targetPath);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function callTargetFsPath(call) {
  if (!call || typeof call.path !== "string") return "";
  if (call.isUrl === true && call.urlProtocol === "file:") {
    try {
      return fileURLToPath(call.path);
    } catch {
      return "";
    }
  }
  return call.path;
}

function isModuleLoaderReadOpen(call, moduleRoots = MODULE_LOAD_ROOTS) {
  if (!Array.isArray(moduleRoots)) moduleRoots = MODULE_LOAD_ROOTS;
  if (
    !call ||
    typeof call !== "object" ||
    call.op !== "open" ||
    call.flags !== "r" ||
    call.isUrl !== true ||
    call.urlProtocol !== "file:" ||
    typeof call.path !== "string" ||
    !call.path.startsWith("file://") ||
    typeof call.stack !== "string" ||
    !call.stack.includes("node:internal/modules/esm/load")
  ) {
    return false;
  }
  const target = callTargetFsPath(call);
  return /\.[cm]?js$/.test(target) && moduleRoots.some((root) => isPathInsideRoot(target, root));
}

/**
 * Exhaustive, disjoint 5-way partition of recorded spy calls:
 *   { moduleReads, archiveReads, tempOpens, linkCalls, unexpected }
 * Only `moduleReads` are non-forbidden for policy refusals; the other four buckets
 * (plus anything else in `unexpected`) must all be empty on a policy refusal.
 */
function classifyFsSpyCalls(calls, { archivePath, moduleRoots = MODULE_LOAD_ROOTS } = {}) {
  const buckets = { moduleReads: [], archiveReads: [], tempOpens: [], linkCalls: [], unexpected: [] };
  const archiveFsPath = archivePath === undefined ? null : resolve(archivePath);
  for (const call of calls) {
    const target = callTargetFsPath(call);
    if (
      call &&
      call.op === "open" &&
      archiveFsPath !== null &&
      target !== "" &&
      !target.startsWith("file:") &&
      resolve(target) === archiveFsPath
    ) {
      buckets.archiveReads.push(call);
      continue;
    }
    if (call && call.op === "link") {
      buckets.linkCalls.push(call);
      continue;
    }
    if (isModuleLoaderReadOpen(call, moduleRoots)) {
      buckets.moduleReads.push(call);
      continue;
    }
    if (
      call &&
      call.op === "open" &&
      (call.flags === "wx" ||
        call.flags === "w" ||
        call.flags === "w+" ||
        (typeof call.path === "string" && basename(call.path).includes(".tmp-")))
    ) {
      buckets.tempOpens.push(call);
      continue;
    }
    buckets.unexpected.push(call);
  }
  return buckets;
}

function forbiddenSpyCalls(buckets) {
  return [
    ...buckets.archiveReads.map((call) => ({ bucket: "archiveReads", call })),
    ...buckets.tempOpens.map((call) => ({ bucket: "tempOpens", call })),
    ...buckets.linkCalls.map((call) => ({ bucket: "linkCalls", call })),
    ...buckets.unexpected.map((call) => ({ bucket: "unexpected", call })),
  ];
}

function assertNoForbiddenFsCalls(calls, { archivePath, moduleRoots } = {}, message) {
  const buckets = classifyFsSpyCalls(calls, { archivePath, moduleRoots });
  assert.deepEqual(
    forbiddenSpyCalls(buckets),
    [],
    message ?? "no archive reads, temporary/write opens, links or unexpected filesystem opens are permitted",
  );
  return buckets;
}

function instrumentLibraryFs() {
  const fsCjs = requireCjs("node:fs");
  const originalOpenSync = fsCjs.openSync;
  const originalLinkSync = fsCjs.linkSync;
  const calls = [];
  fsCjs.openSync = function instrumentedOpen(path, flags, ...rest) {
    calls.push(openCallRecord(path, flags));
    return originalOpenSync.call(this, path, flags, ...rest);
  };
  fsCjs.linkSync = function instrumentedLink(from, to) {
    calls.push({ op: "link", from: String(from), to: String(to) });
    return originalLinkSync.call(this, from, to);
  };
  syncBuiltinESMExports();
  return {
    calls,
    restore() {
      fsCjs.openSync = originalOpenSync;
      fsCjs.linkSync = originalLinkSync;
      syncBuiltinESMExports();
    },
  };
}

const FS_SPY_PRELOAD = `
const fs = require("node:fs");
const { syncBuiltinESMExports } = require("node:module");
const originalOpenSync = fs.openSync;
const originalLinkSync = fs.linkSync;
const originalWriteFileSync = fs.writeFileSync;
const calls = [];
fs.openSync = function instrumentedOpen(path, flags, ...rest) {
  const isUrl = path instanceof URL;
  calls.push({
    op: "open",
    path: String(path),
    isUrl,
    urlProtocol: isUrl ? path.protocol : null,
    flags: typeof flags === "number" ? flags : String(flags),
    stack: String(new Error().stack || "").split("\\n").slice(0, 12).join("\\n"),
  });
  return originalOpenSync.call(this, path, flags, ...rest);
};
fs.linkSync = function instrumentedLink(from, to) {
  calls.push({ op: "link", from: String(from), to: String(to) });
  return originalLinkSync.call(this, from, to);
};
process.on("exit", () => {
  originalWriteFileSync(process.env.PEERHAILER_TEST_FS_SPY_LOG, JSON.stringify(calls), "utf8");
});
syncBuiltinESMExports();
`;

function makeInstrumentedCliRunner(t) {
  const spyDir = scratch(t); // isolated from fixture/live/staging dirs so logs never pollute assertions
  const preloadPath = join(spyDir, "fs-spy.cjs");
  writeFileSync(preloadPath, FS_SPY_PRELOAD);
  let sequence = 0;
  return async function runInstrumentedCli(archivePath, outputPath, statePath, { passphrase = PASS, env = {} } = {}) {
    const logPath = join(spyDir, `calls-${++sequence}.json`);
    const prefix = process.env.NODE_OPTIONS ? `${process.env.NODE_OPTIONS} ` : "";
    const result = await command(["identity", "restore", archivePath, outputPath, "--state", statePath], {
      input: `${passphrase}\n`,
      env: {
        ...env,
        NODE_OPTIONS: `${prefix}--require "${preloadPath}"`,
        PEERHAILER_TEST_FS_SPY_LOG: logPath,
      },
    });
    assert.equal(existsSync(logPath), true, "CLI fs-spy preload did not flush its call log");
    return { result, calls: JSON.parse(readFileSync(logPath, "utf8")) };
  };
}

function expectLibraryRefusalNoOpen({ archivePath, outputPath, statePath, passphrase = PASS }, identity, pattern) {
  const spy = instrumentLibraryFs();
  let error;
  try {
    restoreIdentity({ archivePath, outputPath, passphrase, statePath });
  } catch (cause) {
    error = cause;
  } finally {
    spy.restore();
  }
  assert.ok(error instanceof Error, `expected library refusal matching ${pattern}`);
  assert.match(error.message, pattern);
  assert.equal(error.message.includes(passphrase), false, "passphrase leaked in refusal message");
  assert.equal(error.message.includes(identity.privateKey), false, "private key leaked in refusal message");
  assert.equal(error.message.includes(identity.sealPrivateKey), false, "seal private key leaked in refusal message");
  assertNoForbiddenFsCalls(
    spy.calls,
    { archivePath },
    "library policy refusal must make zero archive reads, zero temp/write opens and zero links (only verified ESM-loader module reads are separated)",
  );
}

async function expectCliRefusalNoOpen(runCli, archivePath, outputPath, statePath, identity, pattern, options = {}) {
  const { result, calls } = await runCli(archivePath, outputPath, statePath, options);
  assert.notEqual(result.code, 0, result.out);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, pattern);
  assertNoSecrets(result, identity);
  assertNoForbiddenFsCalls(
    calls,
    { archivePath },
    "CLI policy refusal must make zero archive reads, zero temp/write opens and zero links (only verified ESM-loader module reads are separated)",
  );
}

function assertNoWriteInDir(directory, expectedEntries) {
  assert.deepEqual(readdirSync(directory).sort(), [...expectedEntries].sort(), `entries changed in ${directory}`);
}

test("restore refuses trailing separators before any open and publishes via validated canonical parent + basename", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const runCli = makeInstrumentedCliRunner(t);

  const liveDir = join(value.dir, "round3-live");
  mkdirSync(liveDir);
  const liveSentinel = join(liveDir, "directory.json");
  writeFileSync(liveSentinel, '{"live":true}\n', { mode: 0o600 });
  const ordinaryStaging = join(value.dir, "round3-nonlive-staging");
  mkdirSync(ordinaryStaging);

  // Trailing-separator destinations in BOTH a live directory and a non-live staging
  // directory. The non-live case isolates the separator rule from live-dir containment.
  const targets = [
    [`${liveDir}/`, liveSentinel],
    [`${liveDir}${sep}`, liveSentinel],
    [`${liveDir}\\`, liveSentinel],
    [`${ordinaryStaging}/`, ordinaryStaging],
    [`${ordinaryStaging}\\`, ordinaryStaging],
  ];
  const separatorPattern = /path ending with a separator/;

  for (const [destination] of targets) {
    expectLibraryRefusalNoOpen(
      { archivePath: value.outputPath, outputPath: destination, statePath: liveSentinel },
      value.identity,
      separatorPattern,
    );
    await expectCliRefusalNoOpen(
      runCli, value.outputPath, destination, liveSentinel, value.identity, separatorPattern,
    );
  }

  // Wrong passphrase proves refusal is before archive verification/decryption too:
  // if verification ran, authentication would fail or archive would be opened first.
  expectLibraryRefusalNoOpen(
    { archivePath: value.outputPath, outputPath: `${liveDir}/`, statePath: liveSentinel, passphrase: WRONG_PASS },
    value.identity,
    separatorPattern,
  );
  await expectCliRefusalNoOpen(
    runCli, value.outputPath, `${liveDir}/`, liveSentinel, value.identity, separatorPattern,
    { passphrase: WRONG_PASS },
  );

  assertNoWriteInDir(liveDir, ["directory.json"]);
  assert.equal(readFileSync(liveSentinel, "utf8"), '{"live":true}\n');
  assertNoWriteInDir(ordinaryStaging, []);
  assertFixtureUntouched(value);

  // Positive calibration with BOTH spies active: proves (a) spies actually detect
  // opens/links (so the [] assertions above are non-vacuous), and (b) publication
  // uses exactly join(canonicalParent, basename) for temp, link and return value,
  // not the raw symlinked caller spelling.
  const realStaging = join(value.dir, "round3-real-staging");
  mkdirSync(realStaging);
  const stagingLink = join(value.dir, "round3-staging-link");
  symlinkSync(realStaging, stagingLink);
  const canonicalParent = realpathSync.native(realStaging);

  const libSpy = instrumentLibraryFs();
  let libraryResult;
  try {
    libraryResult = restoreIdentity({
      archivePath: value.outputPath,
      outputPath: join(stagingLink, "library-canonical.json"),
      passphrase: PASS,
      statePath: liveSentinel,
    });
  } finally {
    libSpy.restore();
  }
  const libCanonicalDest = join(canonicalParent, "library-canonical.json");
  assert.equal(libraryResult.outputPath, libCanonicalDest);
  assertLibraryPublicationCalls(libSpy.calls, value.outputPath, libCanonicalDest);

  const cliDest = join(stagingLink, "cli-canonical.json");
  const cliDestCanonical = join(canonicalParent, "cli-canonical.json");
  const { result: cliOk, calls: cliCalls } = await runCli(value.outputPath, cliDest, liveSentinel);
  assert.equal(cliOk.code, 0, cliOk.out);
  assert.equal(cliOk.stdout.includes(cliDestCanonical), true, "CLI did not report canonical published path");
  assertLibraryPublicationCalls(cliCalls, value.outputPath, cliDestCanonical);

  assert.deepEqual(readCompleteIdentity(libCanonicalDest), value.identity);
  assert.deepEqual(readCompleteIdentity(cliDestCanonical), value.identity);
  assertNoWriteInDir(realStaging, ["cli-canonical.json", "library-canonical.json"]);
  assertFixtureUntouched(value);
});

function assertLibraryPublicationCalls(calls, archivePath, canonicalDest) {
  const canonicalParent = dirname(canonicalDest);
  const buckets = classifyFsSpyCalls(calls, { archivePath });
  const archiveFlag = fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0);
  // 1. Exactly one bounded read-only open on the original archive string path.
  assert.deepEqual(
    buckets.archiveReads.map((call) => ({ op: call.op, path: call.path, isUrl: call.isUrl, flags: call.flags })),
    [{ op: "open", path: archivePath, isUrl: false, flags: archiveFlag }],
    "expected exactly one bounded read-only open of the archive path",
  );
  // 2. Exactly one 'wx' temp open derived from the validated canonical destination.
  assert.equal(buckets.tempOpens.length, 1, "expected exactly one 'wx' temporary open when publication succeeds");
  const tempOpen = buckets.tempOpens[0];
  assert.equal(tempOpen.op, "open");
  assert.equal(tempOpen.flags, "wx");
  assert.equal(tempOpen.isUrl, false);
  assert.equal(tempOpen.path.startsWith(`${canonicalDest}.tmp-`), true, "temporary file was not created from validated canonical destination");
  assert.equal(dirname(tempOpen.path), canonicalParent);
  // 3. Exactly one hard link from that temp file to the canonical destination.
  assert.deepEqual(buckets.linkCalls, [{ op: "link", from: tempOpen.path, to: canonicalDest }]);
  // 4. The ONLY other permitted non-module open is the publisher's single directory fsync open on canonicalParent.
  const dirFsyncOpens = buckets.unexpected.filter(
    (call) => call.op === "open" && call.flags === "r" && call.isUrl === false && call.path === canonicalParent,
  );
  assert.equal(dirFsyncOpens.length, 1, "expected exactly one 'r' directory fsync open on canonical parent");
  assert.deepEqual(
    buckets.unexpected.filter((call) => !dirFsyncOpens.includes(call)),
    [],
    "unexpected non-module open or operation during publication",
  );
  // Exact accounting: every recorded call is either a verified module read or one of the four calls above.
  assert.equal(
    buckets.moduleReads.length +
      buckets.archiveReads.length +
      buckets.tempOpens.length +
      buckets.linkCalls.length +
      buckets.unexpected.length,
    calls.length,
  );
}

test("restore reserves runtime identity and sidecar derivation directories for symlink/.. --state", async (t) => {
  const value = fixture(t);
  createArchive(value);
  const runCli = makeInstrumentedCliRunner(t);
  const policyPattern = /configured live state directory/;

  await t.test("Dot's orientation: raw kernel parent is live, lexical derivation parent is work", async (t) => {
    const workDir = join(value.dir, "work");
    const liveDir = join(value.dir, "live");
    mkdirSync(workDir);
    mkdirSync(join(liveDir, "sub"), { recursive: true });
    symlinkSync(join(liveDir, "sub"), join(workDir, "sneaky"));

    const selectedState = `${workDir}${sep}sneaky${sep}..${sep}directory.json`;

    // Prove the fixture genuinely separates kernel raw parent from lexical helper parent.
    const sidecarKeys = sidecarPath("route-keys.json", selectedState);
    const sidecarReplay = sidecarPath("route-replay.json", selectedState);
    const sidecarObs = sidecarPath("route-observations.json", selectedState);
    const derivedIdentity = defaultIdentityPath(selectedState);
    assert.equal(dirname(sidecarKeys), workDir, "sidecarPath did not normalize into work/");
    assert.equal(derivedIdentity, join(workDir, "identity.json"));
    assert.equal(realpathSync.native(dirname(selectedState)), realpathSync.native(liveDir), "raw native parent is not live/");

    const targets = [
      sidecarKeys, // Dot's exact missing route-keys sidecar: work/route-keys.json
      sidecarReplay,
      sidecarObs,
      derivedIdentity,
      join(workDir, "other-derived-dir-file.json"), // proves work/ subtree itself is reserved
      selectedState, // raw kernel state file (lands in live/directory.json)
      `${selectedState}.lock`, // raw state lock path (lands in live/)
      join(liveDir, "raw-parent-other-file.json"), // proves raw live/ subtree remains reserved
    ];

    for (const target of targets) {
      assert.equal(existsSync(target), false, `precondition failed: ${target} already exists`);
      const pattern = target === derivedIdentity ? /reserved runtime identity filename/ : policyPattern;
      expectLibraryRefusalNoOpen(
        { archivePath: value.outputPath, outputPath: target, statePath: selectedState },
        value.identity,
        pattern,
      );
      await expectCliRefusalNoOpen(
        runCli, value.outputPath, target, selectedState, value.identity, pattern,
      );
      assert.equal(existsSync(target), false, `refusal still created ${target}`);
    }

    // No state/sidecar/temp files created anywhere in either work/ or live/ trees.
    assertNoWriteInDir(workDir, ["sneaky"]);
    assertNoWriteInDir(liveDir, ["sub"]);
    assertNoWriteInDir(join(liveDir, "sub"), []);
    assertFixtureUntouched(value);
  });

  await t.test("mirror orientation: raw parent is non-live outside, derived parent is protected live dir", async (t) => {
    const liveOnlyDerived = join(value.dir, "derived-only-live");
    const outside = join(value.dir, "outside-raw-parent");
    mkdirSync(liveOnlyDerived, { recursive: true });
    mkdirSync(join(outside, "sub"), { recursive: true });
    // live/sneaky -> outside/sub, with state = live/sneaky/../directory.json:
    //   raw kernel parent = outside (NOT protected on its own),
    //   lexical defaultIdentityPath/sidecarPath parent = liveOnlyDerived (NOT raw parent).
    symlinkSync(join(outside, "sub"), join(liveOnlyDerived, "sneaky"));
    const selectedState = `${liveOnlyDerived}${sep}sneaky${sep}..${sep}directory.json`;
    assert.equal(realpathSync.native(dirname(selectedState)), realpathSync.native(outside));
    assert.notEqual(realpathSync.native(dirname(selectedState)), realpathSync.native(liveOnlyDerived));
    assert.equal(dirname(sidecarPath("route-keys.json", selectedState)), liveOnlyDerived);

    const targets = [
      sidecarPath("route-keys.json", selectedState),
      sidecarPath("route-replay.json", selectedState),
      defaultIdentityPath(selectedState),
      join(liveOnlyDerived, "derived-only-copy.json"),
      join(outside, "raw-outside-copy.json"), // raw parent outside is ALSO protected here as selected state parent
    ];
    for (const target of targets) {
      assert.equal(existsSync(target), false);
      const pattern = target === defaultIdentityPath(selectedState) ? /reserved runtime identity filename/ : policyPattern;
      expectLibraryRefusalNoOpen(
        { archivePath: value.outputPath, outputPath: target, statePath: selectedState },
        value.identity,
        pattern,
      );
      await expectCliRefusalNoOpen(
        runCli, value.outputPath, target, selectedState, value.identity, pattern,
      );
      assert.equal(existsSync(target), false);
    }
    assertNoWriteInDir(liveOnlyDerived, ["sneaky"]);
    assertNoWriteInDir(outside, ["sub"]);
    assertNoWriteInDir(join(outside, "sub"), []);
    assertFixtureUntouched(value);
  });

  await t.test("platform-default state path derivation directories are also reserved", async () => {
    const platBase = join(value.dir, "platform-derivation-base");
    const platDir = join(platBase, "peerhailer");
    mkdirSync(platDir, { recursive: true });
    const platformState = defaultStatePath({ PEERHAILER_HOME: platBase });
    assert.equal(platformState, join(platDir, "directory.json"));
    const env = { PEERHAILER_HOME: platBase };
    const alternateState = join(value.dir, "alt-state", "directory.json");
    mkdirSync(dirname(alternateState), { recursive: true });

    const targets = [
      sidecarPath("route-keys.json", platformState),
      sidecarPath("route-replay.json", platformState),
      defaultIdentityPath(platformState),
    ];
    for (const target of targets) {
      assert.equal(existsSync(target), false);
      const libraryPattern = target === defaultIdentityPath(platformState)
        ? /reserved runtime identity filename/
        : /live state directory/;
      const cliPattern = target === defaultIdentityPath(platformState)
        ? /reserved runtime identity filename/
        : /platform-default live state directory/;

      // Library with statePath omitted uses process.env: isolate PEERHAILER_HOME synchronously
      // (restoreIdentity is fully synchronous, so no other test can interleave).
      const previousHome = process.env.PEERHAILER_HOME;
      process.env.PEERHAILER_HOME = platBase;
      try {
        expectLibraryRefusalNoOpen(
          { archivePath: value.outputPath, outputPath: target, passphrase: PASS },
          value.identity,
          libraryPattern,
        );
      } finally {
        if (previousHome === undefined) delete process.env.PEERHAILER_HOME;
        else process.env.PEERHAILER_HOME = previousHome;
      }

      // CLI with an alternate selected --state so ONLY the platform-default guard can fire.
      await expectCliRefusalNoOpen(
        runCli, value.outputPath, target, alternateState, value.identity, cliPattern, { env },
      );
      assert.equal(existsSync(target), false);
    }
    assertNoWriteInDir(platDir, []);
    assertNoWriteInDir(dirname(alternateState), []);
  });
});

test("fs-spy classifier separates only genuine ESM-loader reads and catches archive reads, writes and links", async (t) => {
  await t.test("synthetic boundary table rejects lookalike opens and non-module operations", () => {
    const probeDir = scratch(t);
    const archivePath = join(probeDir, "archive.json");
    writeFileSync(archivePath, "{}\n", { mode: 0o600 });
    const moduleUrl = pathToFileURL(join(REPO, "src", "cliArgs.js"));
    const esmStack = [
      "Error",
      "    at fs.openSync (/tmp/disposable-spy/fs-spy.cjs:12:17)",
      "    at Object.readFileSync (node:fs:444:35)",
      "    at getSourceSync (node:internal/modules/esm/load:45:17)",
      "    at defaultLoadSync (node:internal/modules/esm/load:161:34)",
      "    at ModuleLoader.load (node:internal/modules/esm/loader:831:12)",
    ].join("\n");
    const appStack = [
      "Error",
      "    at fs.openSync (/tmp/disposable-spy/fs-spy.cjs:12:17)",
      "    at readBoundedRegularFile (/tmp/peerhailer/src/identity.js:82:14)",
      "    at verifyIdentityBackup (/tmp/peerhailer/src/identityBackup.js:315:20)",
      "    at restoreIdentity (/tmp/peerhailer/src/identityBackup.js:561:20)",
    ].join("\n");
    const goodModuleCall = {
      op: "open",
      path: moduleUrl.href,
      isUrl: true,
      urlProtocol: "file:",
      flags: "r",
      stack: esmStack,
    };

    const clean = classifyFsSpyCalls([goodModuleCall], { archivePath });
    assert.equal(clean.moduleReads.length, 1);
    assert.deepEqual(forbiddenSpyCalls(clean), []);
    assert.doesNotThrow(() => assertNoForbiddenFsCalls([goodModuleCall], { archivePath }));

    const otherJsInState = join(probeDir, "state-like.js");
    const negativeCases = [
      {
        label: "plain 'r' string-path open of archive (not broadly ignored)",
        call: { ...goodModuleCall, path: archivePath, isUrl: false, urlProtocol: null, stack: appStack },
        bucket: "archiveReads",
      },
      {
        label: "'r' URL-object open of archive with forged ESM stack still lands in archiveReads",
        call: { ...goodModuleCall, path: pathToFileURL(archivePath).href },
        bucket: "archiveReads",
      },
      {
        label: "numeric O_RDONLY|O_NONBLOCK open of archive",
        call: { op: "open", path: archivePath, isUrl: false, urlProtocol: null, flags: fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0), stack: appStack },
        bucket: "archiveReads",
      },
      {
        label: "'r' string-path open of non-archive live file",
        call: { ...goodModuleCall, path: join(probeDir, "identity.json"), isUrl: false, urlProtocol: null, stack: appStack },
        bucket: "unexpected",
      },
      {
        label: "file:// string (not URL object) lacks URL-object provenance",
        call: { ...goodModuleCall, isUrl: false, urlProtocol: null },
        bucket: "unexpected",
      },
      {
        label: "'r' URL object with application stack (publisher dir-fsync style, non-canonical dir)",
        call: { ...goodModuleCall, stack: appStack },
        bucket: "unexpected",
      },
      {
        label: "'r' URL object with ESM resolve frame instead of ESM load source reader",
        call: { ...goodModuleCall, stack: appStack + "\n    at x (node:internal/modules/esm/resolve:10:1)" },
        bucket: "unexpected",
      },
      {
        label: "ESM-like record pointing at .js outside repo bin/src module roots",
        call: { ...goodModuleCall, path: pathToFileURL(otherJsInState).href },
        bucket: "unexpected",
      },
      {
        label: "non-.js target via ESM-like record",
        call: { ...goodModuleCall, path: pathToFileURL(join(REPO, "src", "package.json")).href },
        bucket: "unexpected",
      },
      {
        label: "numeric O_RDONLY flag instead of exact string 'r'",
        call: { ...goodModuleCall, flags: fsConstants.O_RDONLY },
        bucket: "unexpected",
      },
      {
        label: "'rs' flag instead of exact string 'r'",
        call: { ...goodModuleCall, flags: "rs" },
        bucket: "unexpected",
      },
      {
        label: "'r+' read-write flag",
        call: { ...goodModuleCall, flags: "r+" },
        bucket: "unexpected",
      },
      {
        label: "'wx' temp open inside live directory",
        call: { op: "open", path: join(probeDir, "live", "out.json.tmp-1-2"), isUrl: false, urlProtocol: null, flags: "wx", stack: appStack },
        bucket: "tempOpens",
      },
      {
        label: "'w' write open inside live directory",
        call: { op: "open", path: join(probeDir, "live", "clobber.json"), isUrl: false, urlProtocol: null, flags: "w", stack: appStack },
        bucket: "tempOpens",
      },
      {
        label: "'w' write open to non-.tmp filename",
        call: { op: "open", path: join(probeDir, "live", "other.json"), isUrl: false, urlProtocol: null, flags: "w", stack: appStack },
        bucket: "tempOpens",
      },
      {
        label: "hard link publication attempt",
        call: { op: "link", from: join(probeDir, "a.tmp-1"), to: join(probeDir, "live", "out.json") },
        bucket: "linkCalls",
      },
      {
        label: "non-open/non-link filesystem operation record",
        call: { op: "rename", path: join(probeDir, "a"), to: join(probeDir, "b") },
        bucket: "unexpected",
      },
    ];

    for (const { label, call, bucket } of negativeCases) {
      const single = [call];
      const buckets = classifyFsSpyCalls(single, { archivePath });
      assert.equal(buckets.moduleReads.length, 0, `${label}: misclassified as module load`);
      assert.equal(buckets[bucket].length, 1, `${label}: expected in ${bucket}`);
      assert.equal(forbiddenSpyCalls(buckets).length, 1, `${label}: missing from forbidden set`);
      assert.throws(() => assertNoForbiddenFsCalls(single, { archivePath }), assert.AssertionError, label);
    }

    // Mixed batch: genuine module reads pass while every injected forbidden op is still caught.
    const mixed = [goodModuleCall, ...negativeCases.map((entry) => entry.call)];
    const mixedBuckets = classifyFsSpyCalls(mixed, { archivePath });
    assert.equal(mixedBuckets.moduleReads.length, 1);
    assert.equal(forbiddenSpyCalls(mixedBuckets).length, negativeCases.length);
    assert.throws(() => assertNoForbiddenFsCalls(mixed, { archivePath }), assert.AssertionError);
  });

  await t.test("real library spy catches actual 'r' archive reads, write/temp opens and links", () => {
    const value = fixture(t);
    createArchive(value);
    const box = scratch(t);
    const fsCjs = requireCjs("node:fs");
    const plainWrite = join(box, "plain-write.txt");
    const tempPath = join(box, "pub-target.json.tmp-999");
    const linkPath = join(box, "linked.json");

    const spy = instrumentLibraryFs();
    try {
      // Plain read-only 'r' open of archive (deliberately NOT O_NONBLOCK and NOT a URL).
      const afd = fsCjs.openSync(value.outputPath, "r");
      closeSync(afd);
      const wfd = fsCjs.openSync(plainWrite, "w");
      closeSync(wfd);
      const xfd = fsCjs.openSync(tempPath, "wx");
      closeSync(xfd);
      fsCjs.linkSync(tempPath, linkPath);
    } finally {
      spy.restore();
    }

    const buckets = classifyFsSpyCalls(spy.calls, { archivePath: value.outputPath });
    assert.equal(buckets.moduleReads.length, 0);
    assert.equal(buckets.archiveReads.length, 1);
    assert.equal(buckets.archiveReads[0].path, value.outputPath);
    assert.equal(buckets.archiveReads[0].flags, "r");
    assert.equal(buckets.tempOpens.length, 2);
    assert.deepEqual(buckets.linkCalls, [{ op: "link", from: tempPath, to: linkPath }]);
    assert.deepEqual(buckets.unexpected, []);
    assert.throws(() => assertNoForbiddenFsCalls(spy.calls, { archivePath: value.outputPath }), assert.AssertionError);

    // Real library restore syscalls are also all caught by the refusal predicate.
    const okOut = join(box, "legit-restore.json");
    const spy2 = instrumentLibraryFs();
    try {
      restoreIdentity({
        archivePath: value.outputPath,
        outputPath: okOut,
        passphrase: PASS,
        statePath: join(box, "state", "directory.json"),
      });
    } finally {
      spy2.restore();
    }
    const b2 = classifyFsSpyCalls(spy2.calls, { archivePath: value.outputPath });
    assert.equal(b2.archiveReads.length, 1);
    assert.equal(b2.tempOpens.length, 1);
    assert.equal(b2.linkCalls.length, 1);
    assert.throws(() => assertNoForbiddenFsCalls(spy2.calls, { archivePath: value.outputPath }), assert.AssertionError);
    assert.deepEqual(readCompleteIdentity(okOut), value.identity);
  });

  await t.test("real CLI child spy separates real ESM module loads yet catches injected forbidden ops", () => {
    const value = fixture(t);
    createArchive(value);
    const spyDir = scratch(t);
    const outDir = scratch(t);
    const preloadPath = join(spyDir, "fs-spy-neg.cjs");
    writeFileSync(preloadPath, FS_SPY_PRELOAD);
    const scriptPath = join(spyDir, "forbidden-ops.mjs");
    const modulePath = join(REPO, "src", "cliArgs.js");
    writeFileSync(
      scriptPath,
      [
        'import { closeSync, openSync, writeFileSync, linkSync } from "node:fs";',
        'import { pathToFileURL } from "node:url";',
        "const archive = process.env.NEG_ARCHIVE;",
        "const outDir = process.env.NEG_OUT_DIR;",
        "// Forbidden plain read-only 'r' open of archive (must not be ignored).",
        "closeSync(openSync(archive, 'r'));",
        "// Forbidden write open and temp open.",
        "const wfd = openSync(outDir + '/forbidden-write.txt', 'w');",
        "writeFileSync(wfd, 'x');",
        "closeSync(wfd);",
        "closeSync(openSync(outDir + '/forbidden-temp.tmp-neg', 'wx'));",
        "// Forbidden hard link.",
        "linkSync(outDir + '/forbidden-temp.tmp-neg', outDir + '/forbidden-link.txt');",
        "// Real ESM dynamic import AFTER spy installation -> genuine ESM-loader openSync on Node 22.",
        "await import(pathToFileURL(process.env.NEG_MODULE_PATH).href);",
        "",
      ].join("\n"),
      "utf8",
    );

    const logPath = join(spyDir, "negative-calls.json");
    const prefix = process.env.NODE_OPTIONS ? `${process.env.NODE_OPTIONS} ` : "";
    const run = spawnSync(process.execPath, [scriptPath], {
      cwd: REPO,
      encoding: "utf8",
      timeout: 15_000,
      env: {
        ...process.env,
        NODE_OPTIONS: `${prefix}--require "${preloadPath}"`,
        PEERHAILER_TEST_FS_SPY_LOG: logPath,
        NEG_ARCHIVE: value.outputPath,
        NEG_OUT_DIR: outDir,
        NEG_MODULE_PATH: modulePath,
      },
    });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(existsSync(logPath), true, "preload did not flush negative-control spy log");
    const rawCalls = JSON.parse(readFileSync(logPath, "utf8"));
    const archivePath = value.outputPath;
    // The child's own entry script lives in spyDir; allow it as an additional module root here
    // alongside the repo's bin/ and src/ so ONLY the four injected forbidden ops remain forbidden.
    const moduleRoots = [...MODULE_LOAD_ROOTS, spyDir];
    const buckets = classifyFsSpyCalls(rawCalls, { archivePath, moduleRoots });

    // Module-load separation: only independently identified ESM loader reads land in moduleReads.
    assert.ok(buckets.moduleReads.every((call) => isModuleLoaderReadOpen(call, moduleRoots)));
    if (Number(process.versions.node.split(".")[0]) >= 22) {
      assert.ok(
        buckets.moduleReads.some((call) => callTargetFsPath(call) === modulePath),
        "expected dynamically imported cliArgs.js ESM-loader read to be separated",
      );
      assert.ok(
        buckets.moduleReads.some((call) => callTargetFsPath(call) === scriptPath),
        "expected ESM entry script module read on Node 22",
      );
      assert.equal(buckets.moduleReads.length, 2, "Node 22 ESM loader module openSync count mismatch");
    } else {
      assert.equal(buckets.moduleReads.length, 0, "Node 20 ESM loader should not call JS openSync");
    }

    // Forbidden archive read, temp/write opens and link are all caught despite module reads present:
    // exactly the four injected forbidden operations and nothing else land outside moduleReads.
    assert.equal(buckets.archiveReads.length, 1);
    assert.equal(buckets.archiveReads[0].path, archivePath);
    assert.equal(buckets.archiveReads[0].flags, "r");
    assert.equal(buckets.tempOpens.length, 2);
    assert.ok(
      buckets.tempOpens.some((call) => call.path === join(outDir, "forbidden-write.txt") && call.flags === "w"),
      "classifier failed to catch 'w' write open in CLI child",
    );
    assert.ok(
      buckets.tempOpens.some((call) => call.path === join(outDir, "forbidden-temp.tmp-neg") && call.flags === "wx"),
      "classifier failed to catch 'wx' temp open in CLI child",
    );
    assert.deepEqual(buckets.linkCalls, [
      { op: "link", from: join(outDir, "forbidden-temp.tmp-neg"), to: join(outDir, "forbidden-link.txt") },
    ]);
    assert.deepEqual(buckets.unexpected, []);
    assert.equal(forbiddenSpyCalls(buckets).length, 4);
    assert.throws(() => assertNoForbiddenFsCalls(rawCalls, { archivePath, moduleRoots }), assert.AssertionError);

    // Prove the forbidden operations really executed (non-vacuous negative control).
    assert.equal(readFileSync(join(outDir, "forbidden-write.txt"), "utf8"), "x");
    assert.equal(existsSync(join(outDir, "forbidden-link.txt")), true);
  });
});
