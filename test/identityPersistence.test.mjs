/**
 * Identity persistence fail-closed regressions. Every identity and daemon command
 * below lives in a disposable temporary directory; no user state or live daemon is used.
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  chmodSync,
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
import { promisify } from "node:util";

import { fingerprint, generateIdentity, loadIdentity } from "../src/identity.js";

const run = promisify(execFile);
const CLI = fileURLToPath(new URL("../bin/hail.js", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));
const IDENTITY_MODULE = new URL("../src/identity.js", import.meta.url).href;

function scratch(t, prefix = "peerhailer-id-persistence-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function command(file, args, options = {}) {
  try {
    const { stdout, stderr } = await run(file, args, options);
    return { code: 0, out: stdout + stderr, stdout, stderr };
  } catch (error) {
    const stdout = error.stdout ?? "";
    const stderr = error.stderr ?? "";
    return { code: error.code ?? 1, out: `${stdout}${stderr}`, stdout, stderr };
  }
}

test("first launch still creates one identity, while strict mode refuses a missing file", async (t) => {
  const dir = scratch(t);
  const path = join(dir, "identity.json");

  assert.throws(() => loadIdentity(path, { refuseNewIdentity: true }), /--refuse-new-identity/);
  assert.equal(existsSync(path), false, "strict refusal must not leave a newly minted key");

  const first = loadIdentity(path);
  assert.equal(first.created, true, "non-strict first-time setup remains convenient");
  const established = loadIdentity(path, { refuseNewIdentity: true });
  assert.equal(established.created, false);
  assert.equal(established.publicKey, first.publicKey);

  const state = join(dir, "nested", "directory.json");
  const cliPath = join(dirname(state), "identity.json");
  const refused = await command(process.execPath, [
    CLI,
    "--state",
    state,
    "--refuse-new-identity",
    "daemon",
    "--port",
    "0",
  ]);
  assert.notEqual(refused.code, 0, refused.out);
  assert.match(refused.out, /refusing to create a new identity/);
  assert.equal(existsSync(cliPath), false, "the CLI threads the global boolean through to startup");
});

test("malformed, structurally invalid, and wrong-algorithm files are preserved", (t) => {
  const dir = scratch(t);
  const valid = generateIdentity();
  const cases = [
    ["malformed JSON", '{"publicKey":'],
    ["not an identity object", "[]"],
    ["missing key material", "{}"],
    ["malformed PEM", JSON.stringify({ ...valid, privateKey: "not a private key" })],
    [
      "wrong signing-key algorithm",
      JSON.stringify({ ...valid, publicKey: valid.sealPublicKey, privateKey: valid.sealPrivateKey }),
    ],
    [
      "only half a sealing pair",
      JSON.stringify({ publicKey: valid.publicKey, privateKey: valid.privateKey, sealPublicKey: valid.sealPublicKey }),
    ],
  ];

  for (const [name, original] of cases) {
    const path = join(dir, `${name.replaceAll(" ", "-")}.json`);
    writeFileSync(path, original);
    assert.throws(() => loadIdentity(path), /refusing to replace it/, name);
    assert.equal(readFileSync(path, "utf8"), original, `${name}: the invalid file was not overwritten`);
  }
});

function appendDecodedPublicBytes(pem) {
  const der = Buffer.from(pem.replace(/-----[A-Z ]+-----|\s/g, ""), "base64");
  const payload = Buffer.concat([der, Buffer.from([0xde, 0xad, 0xbe, 0xef])]).toString("base64");
  return `-----BEGIN PUBLIC KEY-----\n${payload}\n-----END PUBLIC KEY-----\n`;
}

test("public fields enforce one canonical SPKI payload before id output or directory persistence", async (t) => {
  const valid = generateIdentity();
  const cases = [
    ["private-only signing public key", { publicKey: valid.privateKey }],
    ["private-only sealing public key", { sealPublicKey: valid.sealPrivateKey }],
    ["signing public key with appended private material", { publicKey: `${valid.publicKey}\n${valid.privateKey}` }],
    [
      "sealing public key with appended private material",
      { sealPublicKey: `${valid.sealPublicKey}\n${valid.sealPrivateKey}` },
    ],
    ["two signing public-key blocks", { publicKey: `${valid.publicKey}\n${valid.publicKey}` }],
    ["Ed25519 public PEM with extra decoded bytes", { publicKey: appendDecodedPublicBytes(valid.publicKey) }],
    ["X25519 public PEM with extra decoded bytes", { sealPublicKey: appendDecodedPublicBytes(valid.sealPublicKey) }],
    [
      "signing public PEM with invalid base64 padding",
      { publicKey: valid.publicKey.replace(/=+\n-----END PUBLIC KEY-----/, "===\n-----END PUBLIC KEY-----") },
    ],
  ];

  for (const [name, replacement] of cases) {
    await t.test(name, async (t) => {
      const dir = scratch(t);
      const statePath = join(dir, "directory.json");
      const identityPath = join(dir, "identity.json");
      const original = `${JSON.stringify({ ...valid, ...replacement }, null, 2)}\n`;
      writeFileSync(identityPath, original);

      const result = await command(process.execPath, [CLI, "--state", statePath, "id"]);
      assert.notEqual(result.code, 0, result.out);
      assert.match(result.stderr, /exactly one PEM public-key block|strict canonical base64|canonical SPKI DER/);
      assert.equal(result.stdout, "", "hail id emits no key from an invalid representation");
      assert.equal(existsSync(statePath), false, "startup refuses before directory persistence");
      assert.equal(readFileSync(identityPath, "utf8"), original, "the invalid identity bytes remain unchanged");
    });
  }
});

function rewrapPublicPem(pem, width, newline) {
  const lines = pem.trim().split(/\r?\n/);
  const body = lines.slice(1, -1).join("");
  return `\n${lines[0]}${newline}${(body.match(new RegExp(`.{1,${width}}`, "g")) ?? []).join(newline)}${newline}${lines.at(-1)}${newline}`;
}

test("legitimate public PEM formatting and its fingerprints survive loading and legacy migration", (t) => {
  const dir = scratch(t);
  const generated = generateIdentity();
  const publicKey = rewrapPublicPem(generated.publicKey, 16, "\r\n");
  const sealPublicKey = rewrapPublicPem(generated.sealPublicKey, 24, "\r\n");
  const current = { ...generated, publicKey, sealPublicKey };
  const currentPath = join(dir, "current.json");
  const currentBytes = `${JSON.stringify(current, null, 2)}\n`;
  writeFileSync(currentPath, currentBytes);
  const identityFingerprint = fingerprint(publicKey);
  const sealingFingerprint = fingerprint(sealPublicKey);

  const loaded = loadIdentity(currentPath);
  assert.equal(loaded.publicKey, publicKey, "loading does not canonicalize the stored signing PEM");
  assert.equal(loaded.sealPublicKey, sealPublicKey, "loading does not canonicalize the stored sealing PEM");
  assert.equal(fingerprint(loaded.publicKey), identityFingerprint);
  assert.equal(fingerprint(loaded.sealPublicKey), sealingFingerprint);
  assert.equal(readFileSync(currentPath, "utf8"), currentBytes, "a valid current identity is not rewritten");

  const legacyPath = join(dir, "legacy.json");
  writeFileSync(legacyPath, JSON.stringify({ publicKey, privateKey: generated.privateKey }));
  const migrated = loadIdentity(legacyPath);
  const persisted = JSON.parse(readFileSync(legacyPath, "utf8"));
  assert.equal(migrated.publicKey, publicKey);
  assert.equal(persisted.publicKey, publicKey, "migration preserves the existing public representation byte-for-byte");
  assert.equal(fingerprint(migrated.publicKey), identityFingerprint, "migration preserves the existing fingerprint");
});

test("an unreadable identity path fails closed without replacement", (t) => {
  const dir = scratch(t);
  const path = join(dir, "identity.json");
  mkdirSync(path); // readFileSync fails with EISDIR even when tests run as root.

  assert.throws(() => loadIdentity(path), /could not read .*refusing to replace it/);
  assert.equal(statSync(path).isDirectory(), true, "the unreadable path is still there, untouched");
});

test("mismatched Ed25519 and X25519 pairs are invalid, not migration candidates", (t) => {
  const dir = scratch(t);
  const one = generateIdentity();
  const two = generateIdentity();
  const cases = [
    ["identity", { ...one, publicKey: two.publicKey }],
    ["sealing", { ...one, sealPublicKey: two.sealPublicKey }],
    ["legacy identity", { publicKey: two.publicKey, privateKey: one.privateKey }],
  ];

  for (const [name, identity] of cases) {
    const path = join(dir, `${name}.json`);
    const original = `${JSON.stringify(identity, null, 2)}\n`;
    writeFileSync(path, original);
    assert.throws(() => loadIdentity(path), /do not match/, name);
    assert.equal(readFileSync(path, "utf8"), original, `${name}: no sealing migration or regeneration occurred`);
  }
});

test("a valid legacy identity migrates in strict mode without changing its Ed25519 key", (t) => {
  const dir = scratch(t);
  const path = join(dir, "identity.json");
  const generated = generateIdentity();
  const legacy = { publicKey: generated.publicKey, privateKey: generated.privateKey };
  writeFileSync(path, JSON.stringify(legacy));

  const migrated = loadIdentity(path, { refuseNewIdentity: true });
  assert.equal(migrated.created, false);
  assert.equal(migrated.publicKey, legacy.publicKey);
  assert.equal(migrated.privateKey, legacy.privateKey);
  assert.match(migrated.sealPublicKey, /BEGIN PUBLIC KEY/);
  assert.match(migrated.sealPrivateKey, /BEGIN PRIVATE KEY/);

  const reloaded = loadIdentity(path, { refuseNewIdentity: true });
  assert.equal(reloaded.sealPublicKey, migrated.sealPublicKey);
  assert.equal(reloaded.sealPrivateKey, migrated.sealPrivateKey);
});

test("concurrent first initialization returns one durable identity to every process", async (t) => {
  const dir = scratch(t);
  const path = join(dir, "identity.json");
  const source = `
    import { loadIdentity } from ${JSON.stringify(IDENTITY_MODULE)};
    const identity = loadIdentity(process.argv[1]);
    process.stdout.write(JSON.stringify({ publicKey: identity.publicKey, created: identity.created }));
  `;

  const results = await Promise.all(
    Array.from({ length: 8 }, () => command(process.execPath, ["--input-type=module", "--eval", source, path])),
  );
  for (const result of results) assert.equal(result.code, 0, result.out);
  const identities = results.map((result) => JSON.parse(result.out));
  assert.equal(identities.filter((identity) => identity.created).length, 1, "exactly one process initializes");
  assert.equal(new Set(identities.map((identity) => identity.publicKey)).size, 1, "no process returns a losing key");

  const persisted = JSON.parse(readFileSync(path, "utf8"));
  assert.equal(persisted.publicKey, identities[0].publicKey, "the returned key is the one a restart will load");
  assert.deepEqual(
    readdirSync(dir).filter((name) => name.includes(".tmp-")),
    [],
    "winning and losing temporary files are both cleaned up",
  );
});

test("concurrent legacy migration returns the one persisted signing and sealing pair to every process", async (t) => {
  const dir = scratch(t);
  const path = join(dir, "identity.json");
  const start = join(dir, "start");
  const generated = generateIdentity();
  const legacy = { publicKey: generated.publicKey, privateKey: generated.privateKey };
  writeFileSync(path, JSON.stringify(legacy));
  const source = `
    import { existsSync } from "node:fs";
    import { loadIdentity } from ${JSON.stringify(IDENTITY_MODULE)};
    const [path, start] = process.argv.slice(1);
    while (!existsSync(start)) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
    const identity = loadIdentity(path);
    process.stdout.write(JSON.stringify({
      publicKey: identity.publicKey,
      privateKey: identity.privateKey,
      sealPublicKey: identity.sealPublicKey,
      sealPrivateKey: identity.sealPrivateKey,
      created: identity.created,
    }));
  `;

  const pending = Array.from({ length: 16 }, () =>
    command(process.execPath, ["--input-type=module", "--eval", source, path, start]),
  );
  writeFileSync(start, "go");
  const results = await Promise.all(pending);
  for (const result of results) assert.equal(result.code, 0, result.out);

  const persisted = JSON.parse(readFileSync(path, "utf8"));
  const identities = results.map((result) => JSON.parse(result.out));
  assert.equal(identities.length, 16);
  for (const identity of identities) {
    assert.equal(identity.created, false);
    assert.deepEqual(
      {
        publicKey: identity.publicKey,
        privateKey: identity.privateKey,
        sealPublicKey: identity.sealPublicKey,
        sealPrivateKey: identity.sealPrivateKey,
      },
      {
        publicKey: persisted.publicKey,
        privateKey: persisted.privateKey,
        sealPublicKey: persisted.sealPublicKey,
        sealPrivateKey: persisted.sealPrivateKey,
      },
      "every waiter re-reads and returns the persisted winner, including private keys",
    );
  }
  assert.equal(new Set(identities.map((identity) => identity.sealPublicKey)).size, 1);
  assert.deepEqual(persisted.publicKey, legacy.publicKey);
  assert.deepEqual(persisted.privateKey, legacy.privateKey);
  assert.deepEqual(
    readdirSync(dir).filter((name) => name.includes(".tmp-") || name.includes(".lock")),
    [],
    "migration leaves neither temporary identities nor its lock",
  );
});

function writeIdentityFixture(path, legacy = false) {
  const generated = generateIdentity();
  const stored = legacy ? { publicKey: generated.publicKey, privateKey: generated.privateKey } : generated;
  const original = `${JSON.stringify(stored, null, 2)}\n`;
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, original);
  return { generated, original };
}

function puppyFixture(t) {
  const dir = scratch(t, "peerhailer-puppy-strict-");
  const identityPath = join(dir, "peerhailer", "identity.json");
  const statePath = join(dir, "peerhailer", "directory.json");
  const bin = join(dir, "bin");
  const calls = join(dir, "daemon-checks.txt");
  mkdirSync(bin);

  const stub = (name, body) => {
    const path = join(bin, name);
    writeFileSync(path, `#!/bin/sh\n${body}\n`);
    chmodSync(path, 0o755);
  };
  stub("tailscale", 'case "$1" in status|up) exit 0 ;; ip) echo 100.64.0.1; exit 0 ;; esac\nexit 0');
  stub("ip", 'echo "1: tailscale0: inet 100.64.0.1"');
  stub("pgrep", 'echo "pgrep $*" >> "$PH_TEST_CALLS"\nexit 1');
  stub("setsid", 'echo "setsid $* EXPECT_ID=$EXPECT_ID" >> "$PH_TEST_CALLS"\nexit 0');
  stub("sleep", "exit 0");
  stub("tail", "exit 0");

  const runScript = (expectId) =>
    command("/bin/sh", [join(REPO, "scripts", "peerhailer-up.sh")], {
      env: {
        ...process.env,
        EXPECT_ID: expectId,
        HOME: dir,
        PEERHAILER_HOME: dir,
        XDG_CONFIG_HOME: dir,
        PATH: `${bin}:${process.env.PATH ?? ""}`,
        PH_TEST_CALLS: calls,
        REPO,
      },
    });
  return { dir, identityPath, statePath, calls, runScript };
}

test(
  "Puppy EXPECT_ID rejects wrong current and legacy identities before identity or directory writes",
  { skip: process.platform === "win32" },
  async (t) => {
    for (const legacy of [false, true]) {
      await t.test(legacy ? "legacy" : "current", async (t) => {
        const fixture = puppyFixture(t);
        const { original } = writeIdentityFixture(fixture.identityPath, legacy);
        const result = await fixture.runScript("not-this-node");

        assert.notEqual(result.code, 0, result.out);
        assert.match(result.out, /does not match expected not-this-node; refusing to start/);
        assert.match(result.out, /identity could not be loaded; daemon not started/);
        assert.equal(readFileSync(fixture.identityPath, "utf8"), original, "identity bytes are untouched");
        assert.equal(existsSync(fixture.statePath), false, "no directory state is persisted");
        assert.equal(existsSync(fixture.calls), false, "neither daemon detection nor launch was attempted");
        assert.equal(existsSync(join(fixture.dir, "hail-daemon.log")), false);
      });
    }
  },
);

test(
  "Puppy EXPECT_ID refuses a missing identity without creating identity or directory state",
  { skip: process.platform === "win32" },
  async (t) => {
    const fixture = puppyFixture(t);
    const result = await fixture.runScript("expected-node");

    assert.notEqual(result.code, 0, result.out);
    assert.match(result.out, /missing; cannot match EXPECT_ID/);
    assert.equal(existsSync(fixture.identityPath), false);
    assert.equal(existsSync(fixture.statePath), false);
    assert.equal(existsSync(fixture.calls), false, "neither daemon detection nor launch was attempted");
    assert.equal(existsSync(join(fixture.dir, "hail-daemon.log")), false);
  },
);

test(
  "Puppy EXPECT_ID accepts matching current and legacy identities and pins actual daemon launch",
  { skip: process.platform === "win32" },
  async (t) => {
    for (const legacy of [false, true]) {
      await t.test(legacy ? "legacy" : "current", async (t) => {
        const fixture = puppyFixture(t);
        const { generated } = writeIdentityFixture(fixture.identityPath, legacy);
        const expected = fingerprint(generated.publicKey).slice(0, 12);
        const result = await fixture.runScript(expected);

        assert.equal(result.code, 0, result.out);
        const persisted = JSON.parse(readFileSync(fixture.identityPath, "utf8"));
        assert.equal(persisted.publicKey, generated.publicKey);
        assert.equal(persisted.privateKey, generated.privateKey);
        assert.match(persisted.sealPublicKey, /BEGIN PUBLIC KEY/);
        assert.match(persisted.sealPrivateKey, /BEGIN PRIVATE KEY/);
        if (!legacy) {
          assert.equal(persisted.sealPublicKey, generated.sealPublicKey);
          assert.equal(persisted.sealPrivateKey, generated.sealPrivateKey);
        }
        assert.equal(existsSync(fixture.statePath), true, "the matching node may persist normal startup state");
        const calls = readFileSync(fixture.calls, "utf8");
        assert.match(calls, /setsid sh -c exec .*daemon/);
        assert.ok(
          calls.includes(`--refuse-new-identity`) && calls.includes(`EXPECT_ID=${expected}`),
          `daemon launch must inherit strict mode and the expected identity; calls were:\n${calls}`,
        );
      });
    }
  },
);

test("daemon EXPECT_ID itself rejects wrong current, legacy, and missing identities before writes", async (t) => {
  for (const kind of ["current", "legacy", "missing"]) {
    await t.test(kind, async (t) => {
      const dir = scratch(t);
      const statePath = join(dir, "directory.json");
      const identityPath = join(dir, "identity.json");
      const original = kind === "missing" ? null : writeIdentityFixture(identityPath, kind === "legacy").original;
      const result = await command(
        process.execPath,
        [CLI, "--state", statePath, "--refuse-new-identity", "daemon", "--port", "0"],
        { env: { ...process.env, EXPECT_ID: "not-this-node" } },
      );

      assert.notEqual(result.code, 0, result.out);
      if (kind === "missing") {
        assert.match(result.out, /missing; cannot match EXPECT_ID/);
        assert.equal(existsSync(identityPath), false);
      } else {
        assert.match(result.out, /does not match expected not-this-node; refusing to start/);
        assert.equal(readFileSync(identityPath, "utf8"), original);
      }
      assert.equal(existsSync(statePath), false, "daemon startup did not persist directory state");
    });
  }
});

test("daemon EXPECT_ID accepts its matching identity and completes startup", async (t) => {
  const dir = scratch(t);
  const statePath = join(dir, "directory.json");
  const identityPath = join(dir, "identity.json");
  const identity = loadIdentity(identityPath);
  const expected = fingerprint(identity.publicKey).slice(0, 12);

  const out = await new Promise((resolve, reject) => {
    const child = execFile(
      process.execPath,
      [CLI, "--state", statePath, "--refuse-new-identity", "daemon", "--port", "0"],
      { env: { ...process.env, EXPECT_ID: expected } },
    );
    let output = "";
    let started = false;
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`matching daemon did not start and stop cleanly:\n${output}`));
    }, 8000);
    const collect = (chunk) => {
      output += chunk;
      if (!started && output.includes("[daemon] nothing is being served")) {
        started = true;
        setTimeout(() => child.kill("SIGTERM"), 50);
      }
    };
    child.stdout?.on("data", collect);
    child.stderr?.on("data", collect);
    child.once("error", reject);
    child.once("exit", () => {
      clearTimeout(timer);
      if (started) resolve(output);
      else reject(new Error(`matching daemon exited before startup:\n${output}`));
    });
    t.after(() => {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    });
  });

  assert.match(out, /\[daemon\] nothing is being served/);
  assert.equal(JSON.parse(readFileSync(identityPath, "utf8")).publicKey, identity.publicKey);
  assert.equal(existsSync(statePath), true);
});
