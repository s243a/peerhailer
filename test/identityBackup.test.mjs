/**
 * Offline identity backup regressions. Every key, archive, state directory and CLI
 * process is disposable; no live identity, user state, network or daemon is used.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createCipheriv, scryptSync } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  BACKUP_FORMAT,
  BACKUP_LIMITS,
  BACKUP_VERSION,
  createIdentityBackup,
  verifyIdentityBackup,
} from "../src/identityBackup.js";
import { fingerprint, generateIdentity } from "../src/identity.js";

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
    child = subprocess.Popen(
        [node, cli, "--state", config["statePath"], "identity", "backup", config["outputPath"]],
        cwd=config["cwd"],
        env=env,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        start_new_session=True,
    )
    result["sawFirst"] = wait_for(b"New backup passphrase: ", 10)
    if not result["sawFirst"]:
        raise RuntimeError("first hidden prompt did not appear")

    # Both lines are deliberately supplied together. Split the first non-ASCII
    # code point between writes to exercise incremental UTF-8 decoding too.
    payload = (config["passphrase"] + "\r\n" + config["passphrase"] + "\r\n").encode("utf-8")
    split = next((index + 1 for index, byte in enumerate(payload) if byte >= 128), len(payload))
    os.write(master, payload[:split])
    pump(0.05)
    os.write(master, payload[split:])
    result["sawRepeat"] = wait_for(b"Repeat backup passphrase: ", 10)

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

function ptyBackup(value, passphrase) {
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
      statePath: value.statePath,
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
