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

import { generateIdentity, loadIdentity } from "../src/identity.js";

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
    return { code: 0, out: stdout + stderr };
  } catch (error) {
    return { code: error.code ?? 1, out: `${error.stdout ?? ""}${error.stderr ?? ""}` };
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

test(
  "Puppy EXPECT_ID strict mode stops before daemon launch on a fingerprint mismatch",
  { skip: process.platform === "win32" },
  async (t) => {
    const dir = scratch(t, "peerhailer-puppy-strict-");
    const identityPath = join(dir, "peerhailer", "identity.json");
    const original = loadIdentity(identityPath).publicKey;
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
    stub("setsid", 'echo "setsid $*" >> "$PH_TEST_CALLS"\nexit 1');

    const result = await command("/bin/sh", [join(REPO, "scripts", "peerhailer-up.sh")], {
      env: {
        ...process.env,
        EXPECT_ID: "not-this-node",
        HOME: dir,
        PEERHAILER_HOME: dir,
        XDG_CONFIG_HOME: dir,
        PATH: `${bin}:${process.env.PATH ?? ""}`,
        PH_TEST_CALLS: calls,
        REPO,
      },
    });

    assert.notEqual(result.code, 0, result.out);
    assert.match(result.out, /ERROR: expected not-this-node.*daemon not started/);
    assert.equal(existsSync(calls), false, "neither daemon detection nor launch was attempted");
    assert.equal(JSON.parse(readFileSync(identityPath, "utf8")).publicKey, original);
    assert.equal(existsSync(join(dir, "hail-daemon.log")), false);
  },
);
