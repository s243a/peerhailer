/**
 * Machine-local encrypted identity storage at rest — isolated prototype tests.
 *
 * Every identity, provider, keystore state file, and directory is synthetic and
 * disposable. No OS key store, subprocess provider CLI, daemon, network socket,
 * or live user identity/state directory is ever touched.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

import {
  AT_REST_FORMAT,
  AT_REST_LIMITS,
  AT_REST_VERSION,
  MIGRATION_FORMAT,
  MIGRATION_VERSION,
  atRestJournalPath,
  atRestStagingPath,
  inspectIdentityAtRestMigration,
  loadIdentityAtRest,
  migrateIdentityToAtRest,
  openIdentityAtRest,
  recoverIdentityAtRestMigration,
  sealIdentityAtRest,
  sealIdentityAtRestToFile,
} from "../src/identityAtRest.js";
import {
  fingerprint,
  generateIdentity,
  loadIdentity,
  readCompleteIdentity,
  sameKey,
  signPayload,
  verifyPayload,
} from "../src/identity.js";
import {
  BACKUP_FORMAT,
  createIdentityBackup,
  restoreIdentity,
  verifyIdentityBackup,
} from "../src/identityBackup.js";
import { createDirectory } from "../src/directory.js";
import { loadState, saveState, sidecarPath } from "../src/state.js";
import { openSigned, seal } from "../src/sealing.js";
import { createFakeProvider } from "./fakeIdentityKeyProvider.mjs";

const PROTOTYPE_URL = pathToFileURL(fileURLToPath(new URL("../src/identityAtRest.js", import.meta.url))).href;
const FAKE_PROVIDER_URL = pathToFileURL(fileURLToPath(new URL("./fakeIdentityKeyProvider.mjs", import.meta.url))).href;
const BACKUP_PASSPHRASE = "synthetic-test-passphrase-only-not-live";

function scratch(t, label = "peerhailer-at-rest-") {
  const dir = mkdtempSync(join(tmpdir(), label));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function codes(code) {
  return (error) => {
    assert.equal(error?.code, code, `expected code ${code}, got ${error?.code}: ${error?.message}`);
    return true;
  };
}

async function rejectsCode(promiseOrFn, codeOrPredicate) {
  await assert.rejects(
    promiseOrFn,
    typeof codeOrPredicate === "function" ? codeOrPredicate : codes(codeOrPredicate),
  );
}

function assertLoadedIdentity(actual, expected) {
  assert.deepEqual(actual, { ...expected, created: false });
}

function assertExactIdentity(actual, expected) {
  assert.deepEqual(actual, {
    publicKey: expected.publicKey,
    privateKey: expected.privateKey,
    sealPublicKey: expected.sealPublicKey,
    sealPrivateKey: expected.sealPrivateKey,
  });
}

function assertSameFourKeys(actual, expected) {
  for (const field of ["publicKey", "privateKey", "sealPublicKey", "sealPrivateKey"]) {
    assert.equal(actual[field], expected[field], `${field} string must be preserved verbatim`);
  }
  assert.equal(fingerprint(actual.publicKey), fingerprint(expected.publicKey));
}

/** Write plaintext identity exactly as #60 does on disk (sorted 4 fields + newline, 0600). */
function writePlaintextIdentity(dir, identity, rawText) {
  const identityPath = join(dir, "identity.json");
  const body = rawText ?? `${JSON.stringify(identity, null, 2)}\n`;
  writeFileSync(identityPath, body, { mode: 0o600 });
  return { identityPath, body };
}

function makeLiveState(root, me) {
  const liveDir = join(root, "live");
  mkdirSync(liveDir);
  const statePath = join(liveDir, "directory.json");
  const alice = generateIdentity();
  const bob = generateIdentity();
  const carol = generateIdentity();
  const until = Date.now() + 3_600_000;

  const dir = createDirectory({ self: { name: "me", publicKey: me.publicKey } });
  dir.admit(
    { name: "alice", publicKey: alice.publicKey, addresses: [{ value: "https://127.0.0.1:9443" }] },
    { profile: "trusted", until },
  );
  dir.bindSealKey("alice", alice.sealPublicKey, alice.publicKey);
  dir.admit({ name: "bob", publicKey: bob.publicKey });
  dir.blockPeer("bob");
  dir.admit({ name: "carol", publicKey: carol.publicKey }, { profile: "member" });
  saveState(dir.snapshot(), statePath, { durable: true });

  const sidecarNames = ["route-replay.json", "route-keys.json", "route-observations.json"];
  const sidecarPaths = sidecarNames.map((name) => sidecarPath(name, statePath));
  sidecarPaths.forEach((path, index) => {
    writeFileSync(path, `${JSON.stringify({ sidecar: index, entries: { k: index + 1 } })}\n`, "utf8");
  });

  // A remote peer's directory pinning OUR Ed25519 identity and bound X25519 key.
  const peerDirPath = join(root, "peer-home", "directory.json");
  mkdirSync(dirname(peerDirPath), { recursive: true });
  const peerView = createDirectory({ self: { name: "alice", publicKey: alice.publicKey } });
  peerView.admit({ name: "me", publicKey: me.publicKey, addresses: [{ value: "https://127.0.0.1:8443" }] }, { profile: "trusted" });
  peerView.bindSealKey("me", me.sealPublicKey, me.publicKey);
  saveState(peerView.snapshot(), peerDirPath, { durable: true });

  const filesToFreeze = [statePath, ...sidecarPaths, peerDirPath];
  const frozenBytes = new Map(filesToFreeze.map((path) => [path, readFileSync(path)]));

  return { liveDir, statePath, sidecarPaths, peerDirPath, frozenBytes };
}

function assertFrozenFilesUnchanged(frozenBytes) {
  for (const [path, before] of frozenBytes.entries()) {
    assert.deepEqual(readFileSync(path), before, `frozen file must be byte-identical: ${basename(path)}`);
  }
}

// ---------------------------------------------------------------------------
// Envelope crypto, canonical AAD, provider interface
// ---------------------------------------------------------------------------

test("seal/open round-trips exact Ed25519 and X25519 PEM strings verbatim, leaking no PEM bytes", async (t) => {
  for (const model of ["blob", "keystore"]) {
    const fake = createFakeProvider({ model });
    const base = generateIdentity();
    // CRLF public PEM is valid per #60 and must survive verbatim (fingerprint unchanged).
    const identity = { ...base, publicKey: base.publicKey.replace(/\n/g, "\r\n") };
    const envelope = await sealIdentityAtRest({ identity, provider: fake });

    assert.deepEqual(Object.keys(envelope).sort(), ["cipher", "ciphertext", "format", "keyRef", "provider", "version"]);
    assert.equal(envelope.format, AT_REST_FORMAT);
    assert.notEqual(envelope.format, BACKUP_FORMAT);
    assert.equal(envelope.version, AT_REST_VERSION);
    assert.deepEqual(envelope.provider, { id: fake.id });
    assert.deepEqual(Object.keys(envelope.cipher).sort(), ["iv", "name", "tag"]);
    assert.equal(envelope.cipher.name, "aes-256-gcm");

    const serialized = JSON.stringify(envelope);
    assert.ok(!serialized.includes("BEGIN"), "no PEM armor in envelope");
    for (const pem of [identity.privateKey, identity.sealPrivateKey]) {
      const body = pem.replace(/-----[^-]+-----|\s+/g, "");
      assert.ok(!serialized.includes(body.slice(0, 24)), "no private-key base64 fragment in envelope");
    }

    const opened = await openIdentityAtRest({ envelope, provider: fake });
    assert.deepEqual(Object.keys(opened).sort(), ["privateKey", "publicKey", "sealPrivateKey", "sealPublicKey"]);
    assertExactIdentity(opened, identity);
    assert.equal(opened.publicKey.includes("\r\n"), true, "CRLF formatting preserved verbatim");
  }
});

test("every seal uses a fresh DEK and fresh IV even for identical plaintext", async () => {
  for (const model of ["blob", "keystore"]) {
    const fake = createFakeProvider({ model });
    const identity = generateIdentity();
    const envelopes = [];
    for (let i = 0; i < 12; i += 1) {
      envelopes.push(await sealIdentityAtRest({ identity, provider: fake }));
    }
    assert.equal(new Set(envelopes.map((e) => e.cipher.iv)).size, 12, "all IVs unique");
    assert.equal(new Set(envelopes.map((e) => e.ciphertext)).size, 12, "all ciphertexts unique");
    assert.equal(new Set(fake.protectDekDigests).size, 12, "provider protected 12 distinct DEKs (never DEK reuse)");
    assert.equal(fake.openedDekDigests.length, 0);
    for (const envelope of envelopes) {
      const opened = await openIdentityAtRest({ envelope, provider: fake });
      assertExactIdentity(opened, identity);
    }
    assert.equal(new Set(fake.openedDekDigests).size, 12, "each envelope unwrapped its own distinct DEK");
  }
});

test("canonical sorted keyRef keys in AAD tolerate reordering but reject any value change", async () => {
  const inner = createFakeProvider({ model: "blob", id: "inner-blob" });
  // Wrap inner keyRef in a two-key locator to test key order independence.
  const provider = {
    id: "outer-two-key",
    async protectKey({ dek, context }) {
      const innerRef = await inner.protectKey({ dek, context });
      return { zeta: innerRef, alpha: "v1" };
    },
    async openKey({ keyRef }) {
      return inner.openKey({ keyRef: keyRef.zeta });
    },
  };
  const identity = generateIdentity();
  const envelope = await sealIdentityAtRest({ identity, provider });
  assert.deepEqual(Object.keys(envelope.keyRef), ["alpha", "zeta"]);

  const reordered = structuredClone(envelope);
  reordered.keyRef = { zeta: envelope.keyRef.zeta, alpha: "v1" };
  assertExactIdentity(await openIdentityAtRest({ envelope: reordered, provider }), identity);

  const changed = structuredClone(envelope);
  changed.keyRef.alpha = "v2";
  await rejectsCode(openIdentityAtRest({ envelope: changed, provider }), "ERR_AT_REST_AUTH");
});

test("provider.openKey receives a defensive copy and cannot mutate envelope keyRef", async () => {
  const inner = createFakeProvider({ model: "blob" });
  const identity = generateIdentity();
  const provider = {
    id: inner.id,
    protectKey: (req) => inner.protectKey(req),
    openKey: ({ keyRef }) => {
      keyRef.wrapped = "corrupted-by-provider";
      return inner.openKey({ keyRef: structuredClone(envelope.keyRef) });
    },
  };
  const envelope = await sealIdentityAtRest({ identity, provider });
  const keyRefBefore = JSON.stringify(envelope.keyRef);
  assertExactIdentity(await openIdentityAtRest({ envelope, provider }), identity);
  assert.equal(JSON.stringify(envelope.keyRef), keyRefBefore);
});

test("strict envelope schema and size/depth/base64 bounds refuse before calling openKey", async () => {
  const fake = createFakeProvider({ model: "keystore" });
  const identity = generateIdentity();
  const good = await sealIdentityAtRest({ identity, provider: fake });

  const mutations = [
    (e) => (e.extra = 1),
    (e) => delete e.cipher,
    (e) => (e.format = BACKUP_FORMAT),
    (e) => (e.version = 2),
    (e) => (e.version = "1"),
    (e) => (e.cipher.name = "aes-256-cbc"),
    (e) => (e.cipher.iv = randomBytes(11).toString("base64")),
    (e) => (e.cipher.tag = randomBytes(17).toString("base64")),
    (e) => (e.cipher.iv = e.cipher.iv.slice(0, -2) + "==\n"),
    (e) => {
      // Flip trailing pad bits only: same decoded 16 bytes, non-canonical base64.
      const t = e.cipher.tag;
      e.cipher.tag = `${t.slice(0, 22)}${t[22] === "A" ? "B" : "A"}${t.slice(23)}`;
    },
    (e) => (e.ciphertext = ""),
    (e) => (e.ciphertext = randomBytes(AT_REST_LIMITS.plaintextBytes + 1).toString("base64")),
    (e) => (e.keyRef = []),
    (e) => (e.keyRef = "not-an-object"),
    (e) => (e.keyRef = { entryId: "x".repeat(AT_REST_LIMITS.keyRefBytes + 16) }),
    (e) => (e.keyRef = { a: { b: { c: { d: { e: { f: { g: { h: { i: { j: { k: { l: { m: { n: { o: { p: { q: 1 } } } } } } } } } } } } } } } } }),
    (e) => (e.provider = {}),
    (e) => (e.provider = { id: "bad id with spaces" }),
    (e) => (e.provider = { id: fake.id, extra: true }),
  ];
  for (const mutate of mutations) {
    const copy = structuredClone(good);
    mutate(copy);
    const beforeOpen = fake.calls.open;
    await rejectsCode(openIdentityAtRest({ envelope: copy, provider: fake }), "ERR_AT_REST_INVALID_ENVELOPE");
    assert.equal(fake.calls.open, beforeOpen, "openKey never called for malformed envelope");
  }

  // Also reject non-object / null envelopes cleanly.
  await rejectsCode(openIdentityAtRest({ envelope: null, provider: fake }), "ERR_AT_REST_INVALID_ENVELOPE");
  await rejectsCode(openIdentityAtRest({ envelope: "x", provider: fake }), "ERR_AT_REST_INVALID_ENVELOPE");
});

test("wrong provider id refuses with zero provider calls; cross-provider substitution never decrypts", async () => {
  const fakeA = createFakeProvider({ model: "blob", id: "provider-a" });
  const fakeB = createFakeProvider({ model: "blob", id: "provider-b" });
  const identity = generateIdentity();
  const envelope = await sealIdentityAtRest({ identity, provider: fakeA });

  await rejectsCode(openIdentityAtRest({ envelope, provider: fakeB }), "ERR_AT_REST_PROVIDER_MISMATCH");
  assert.equal(fakeB.calls.open, 0);

  // Even if envelope metadata is relabelled to provider-b, its keyRef is A's blob:
  // provider-b cannot unwrap it, and there is no fallback to A.
  const relabelled = structuredClone(envelope);
  relabelled.provider.id = "provider-b";
  await rejectsCode(openIdentityAtRest({ envelope: relabelled, provider: fakeB }), "ERR_AT_REST_PROVIDER_KEY_MISSING");
  assert.equal(fakeA.calls.open, 0);

  // Same-id wrong key material: another provider instance with same id but different master secret.
  const impostor = createFakeProvider({ model: "blob", id: "provider-a" });
  await rejectsCode(openIdentityAtRest({ envelope, provider: impostor }), "ERR_AT_REST_PROVIDER_KEY_MISSING");
});

test("ciphertext, tag, IV, keyRef, wrong DEK, and corrupt provider entry fail loudly and uniformly", async () => {
  for (const model of ["blob", "keystore"]) {
    const fake = createFakeProvider({ model });
    const other = generateIdentity();
    const identity = generateIdentity();
    const envelope = await sealIdentityAtRest({ identity, provider: fake });
    const otherEnvelope = await sealIdentityAtRest({ identity: other, provider: fake });

    const flipBase64Byte = (b64) => {
      const buf = Buffer.from(b64, "base64");
      buf[0] = (buf[0] ?? 0) ^ 0x01;
      return buf.toString("base64");
    };

    const variants = [];
    const ctTamper = structuredClone(envelope);
    ctTamper.ciphertext = flipBase64Byte(ctTamper.ciphertext);
    variants.push(ctTamper);

    const tagTamper = structuredClone(envelope);
    tagTamper.cipher.tag = flipBase64Byte(tagTamper.cipher.tag);
    variants.push(tagTamper);

    const ivTamper = structuredClone(envelope);
    ivTamper.cipher.iv = randomBytes(12).toString("base64");
    variants.push(ivTamper);

    const swappedKeyRef = structuredClone(envelope);
    swappedKeyRef.keyRef = structuredClone(otherEnvelope.keyRef);
    variants.push(swappedKeyRef);

    for (const bad of variants) {
      await rejectsCode(openIdentityAtRest({ envelope: bad, provider: fake }), "ERR_AT_REST_AUTH");
    }

    // Corrupt stored DEK (keystore) or wrong master secret (both) -> loud errors.
    if (model === "keystore") {
      fake.corruptEntry(envelope.keyRef);
      await rejectsCode(openIdentityAtRest({ envelope, provider: fake }), "ERR_AT_REST_AUTH");
    }
    fake.simulateWrongMachine();
    await rejectsCode(openIdentityAtRest({ envelope, provider: fake }), "ERR_AT_REST_PROVIDER_KEY_MISSING");
  }
});

test("provider locked, unavailable, missing entry, bad DEK length, and thrown errors map to distinct codes", async () => {
  const fake = createFakeProvider({ model: "keystore" });
  const identity = generateIdentity();
  const envelope = await sealIdentityAtRest({ identity, provider: fake });

  fake.lock();
  await rejectsCode(openIdentityAtRest({ envelope, provider: fake }), "ERR_AT_REST_PROVIDER_LOCKED");
  await rejectsCode(sealIdentityAtRest({ identity, provider: fake }), "ERR_AT_REST_PROVIDER_LOCKED");
  fake.unlock();

  fake.setAvailable(false);
  await rejectsCode(openIdentityAtRest({ envelope, provider: fake }), "ERR_AT_REST_PROVIDER_UNAVAILABLE");
  await rejectsCode(sealIdentityAtRest({ identity, provider: fake }), "ERR_AT_REST_PROVIDER_UNAVAILABLE");
  fake.setAvailable(true);

  fake.loseEntry(envelope.keyRef);
  await rejectsCode(openIdentityAtRest({ envelope, provider: fake }), "ERR_AT_REST_PROVIDER_KEY_MISSING");

  const env2 = await sealIdentityAtRest({ identity, provider: fake });
  fake.failNextOpen = new Error("unexpected internal error");
  await rejectsCode(openIdentityAtRest({ envelope: env2, provider: fake }), "ERR_AT_REST_PROVIDER_ERROR");
  fake.failNextProtect = "PROVIDER_UNAVAILABLE";
  await rejectsCode(sealIdentityAtRest({ identity, provider: fake }), "ERR_AT_REST_PROVIDER_UNAVAILABLE");

  const shortDekProvider = {
    id: fake.id,
    protectKey: (req) => fake.protectKey(req),
    openKey: async () => randomBytes(31),
  };
  await rejectsCode(openIdentityAtRest({ envelope: env2, provider: shortDekProvider }), "ERR_AT_REST_PROVIDER_ERROR");

  // Uncommitted external key entry is cleaned up when keyRef normalization fails.
  const leakingBefore = fake.entryCount();
  const messyProvider = {
    id: "fake-keystore-messy",
    async protectKey(req) {
      const ref = await fake.protectKey(req);
      return { ...ref, invalid: undefined }; // undefined is not valid JSON
    },
    openKey: (req) => fake.openKey(req),
    removeKey: (req) => fake.removeKey(req),
  };
  await rejectsCode(sealIdentityAtRest({ identity, provider: messyProvider }), "ERR_AT_REST_INVALID_ENVELOPE");
  assert.equal(fake.entryCount(), leakingBefore, "uncommitted key entry removed after failed seal");
});

test("expectId prefix pin works and rejects empty or mismatched pins", async () => {
  const fake = createFakeProvider({ model: "blob" });
  const identity = generateIdentity();
  const fp = fingerprint(identity.publicKey);
  const envelope = await sealIdentityAtRest({ identity, provider: fake });

  assertExactIdentity(await openIdentityAtRest({ envelope, provider: fake, expectId: fp.slice(0, 11) }), identity);
  await rejectsCode(openIdentityAtRest({ envelope, provider: fake, expectId: "zzzzz" }), "ERR_AT_REST_FINGERPRINT_MISMATCH");
  await rejectsCode(openIdentityAtRest({ envelope, provider: fake, expectId: "" }), "ERR_AT_REST_INVALID_ARGUMENT");
});

test("seal rejects invalid, legacy, mismatched, or non-identity objects before calling provider", async () => {
  const fake = createFakeProvider({ model: "keystore" });
  const good = generateIdentity();
  const other = generateIdentity();
  const badInputs = [
    null,
    "string",
    { publicKey: good.publicKey, privateKey: good.privateKey }, // legacy 2-key
    { ...good, privateKey: other.privateKey }, // mismatched Ed25519 pair
    { ...good, sealPrivateKey: other.sealPrivateKey }, // mismatched X25519 pair
    { ...good, publicKey: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n" },
  ];
  for (const bad of badInputs) {
    await rejectsCode(sealIdentityAtRest({ identity: bad, provider: fake }), "ERR_AT_REST_INVALID_IDENTITY");
  }
  assert.equal(fake.calls.protect, 0, "protectKey never called for invalid identity");
});

test("payload with valid GCM tag but non-4-field or invalid identity plaintext is rejected", async () => {
  // Construct a real envelope whose GCM tag is valid for a payload that is NOT a 4-field identity.
  const inner = createFakeProvider({ model: "blob" });
  const realIdentity = generateIdentity();
  const baseEnvelope = await sealIdentityAtRest({ identity: realIdentity, provider: inner });
  // Recover DEK via inner.openKey so we can forge a GCM-valid payload for negative testing only.
  const dek = await inner.openKey({ keyRef: baseEnvelope.keyRef });
  try {
    const aadFor = (keyRef, ivB64) =>
      Buffer.from(
        JSON.stringify([AT_REST_FORMAT, AT_REST_VERSION, inner.id, keyRef, "aes-256-gcm", ivB64]),
        "utf8",
      );
    for (const payload of [
      { ...realIdentity, extra: "field" },
      { publicKey: realIdentity.publicKey, privateKey: realIdentity.privateKey },
      { ...realIdentity, privateKey: generateIdentity().privateKey },
      { hello: "world" },
    ]) {
      const iv = randomBytes(12);
      const ivB64 = iv.toString("base64");
      const cipher = createCipheriv("aes-256-gcm", dek, iv);
      cipher.setAAD(aadFor(baseEnvelope.keyRef, ivB64));
      const ct = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(payload), "utf8")), cipher.final()]);
      const forged = {
        ...structuredClone(baseEnvelope),
        cipher: { name: "aes-256-gcm", iv: ivB64, tag: cipher.getAuthTag().toString("base64") },
        ciphertext: ct.toString("base64"),
      };
      await rejectsCode(openIdentityAtRest({ envelope: forged, provider: inner }), "ERR_AT_REST_PAYLOAD_INVALID");
    }
  } finally {
    dek.fill(0);
  }
});

// ---------------------------------------------------------------------------
// Format separation and plaintext non-fallback
// ---------------------------------------------------------------------------

test("portable #61 passphrase backups and local at-rest envelopes are mutually unreadable", async (t) => {
  const root = scratch(t);
  const liveDir = join(root, "live");
  const backupDir = join(root, "backups");
  const restoreDir = join(root, "restore-staging");
  mkdirSync(liveDir);
  mkdirSync(backupDir);
  mkdirSync(restoreDir);
  const identity = generateIdentity();
  const { identityPath } = writePlaintextIdentity(liveDir, identity);
  const statePath = join(liveDir, "directory.json");
  const archivePath = join(backupDir, "backup.json");

  const backup = createIdentityBackup({ identityPath, outputPath: archivePath, passphrase: BACKUP_PASSPHRASE });
  assert.equal(backup.fingerprint, fingerprint(identity.publicKey));

  // 1. loadIdentityAtRest pointed directly at the #61 backup refuses as not-an-at-rest-envelope.
  const fake = createFakeProvider({ model: "blob" });
  await rejectsCode(
    loadIdentityAtRest({ identityPath: archivePath, provider: fake }),
    "ERR_AT_REST_EXPECTED_ENCRYPTED",
  );
  assert.equal(fake.calls.open, 0);

  // 2. Putting a #61 backup at identityPath never triggers plaintext or backup fallback.
  const identityAtLive = readFileSync(identityPath);
  writeFileSync(identityPath, readFileSync(archivePath));
  await rejectsCode(
    loadIdentityAtRest({ identityPath, provider: fake }),
    "ERR_AT_REST_EXPECTED_ENCRYPTED",
  );
  assert.equal(fake.calls.open, 0);
  writeFileSync(identityPath, identityAtLive);

  // 3. #61 verify and restore refuse an at-rest envelope and create zero output files.
  const envelopePath = join(backupDir, "local-envelope.json");
  await sealIdentityAtRestToFile({ path: envelopePath, identity, provider: fake });
  assert.throws(() => verifyIdentityBackup({ archivePath: envelopePath, passphrase: BACKUP_PASSPHRASE }));
  const restoreTarget = join(restoreDir, "restored.json");
  const restoreDirBefore = readdirSync(restoreDir);
  assert.throws(() =>
    restoreIdentity({
      archivePath: envelopePath,
      outputPath: restoreTarget,
      passphrase: BACKUP_PASSPHRASE,
      statePath,
    }),
  );
  assert.deepEqual(readdirSync(restoreDir), restoreDirBefore, "no restore output or temp files created");
  assert.equal(existsSync(restoreTarget), false);

  // 4. migrate refuses an at-rest envelope or #61 backup as a plaintext source.
  writeFileSync(identityPath, readFileSync(envelopePath));
  const encBytes = readFileSync(identityPath);
  await rejectsCode(
    migrateIdentityToAtRest({ identityPath, provider: fake }),
    "ERR_AT_REST_ALREADY_ENCRYPTED",
  );
  assert.deepEqual(readFileSync(identityPath), encBytes);
  assert.equal(existsSync(atRestJournalPath(identityPath)), false);
});

test("loadIdentityAtRest never falls back to plaintext, legacy files, or minting on ENOENT", async (t) => {
  const root = scratch(t);
  const fake = createFakeProvider({ model: "keystore" });
  const identity = generateIdentity();

  // ENOENT: refuses, creates nothing, calls provider zero times.
  const missingDir = join(root, "empty-live");
  mkdirSync(missingDir);
  const missingPath = join(missingDir, "identity.json");
  await rejectsCode(loadIdentityAtRest({ identityPath: missingPath, provider: fake }), "ERR_AT_REST_IDENTITY_MISSING");
  assert.deepEqual(readdirSync(missingDir), [], "zero files created on missing identity");
  assert.equal(fake.calls.open, 0);
  assert.equal(fake.calls.protect, 0);

  // Plaintext complete identity at identityPath: refuses, never returns it, bytes untouched.
  const plainDir = join(root, "plain-live");
  mkdirSync(plainDir);
  const { identityPath, body } = writePlaintextIdentity(plainDir, identity);
  await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_EXPECTED_ENCRYPTED");
  assert.equal(readFileSync(identityPath, "utf8"), body);
  assert.equal(fake.calls.open, 0);

  // Legacy 2-key file: refuses too.
  writeFileSync(identityPath, JSON.stringify({ publicKey: identity.publicKey, privateKey: identity.privateKey }));
  await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_EXPECTED_ENCRYPTED");
  assert.equal(fake.calls.open, 0);

  // Malformed JSON at identityPath: refuses loudly.
  writeFileSync(identityPath, "{not json");
  await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_EXPECTED_ENCRYPTED");

  // Unmodified #60 loadIdentity on ciphertext fails closed without overwriting.
  await sealIdentityAtRestToFile({ path: identityPath, identity, provider: fake, overwrite: true });
  const cipherBefore = readFileSync(identityPath);
  assert.throws(() => loadIdentity(identityPath, { log: () => {}, refuseNewIdentity: true, expectId: undefined }));
  assert.deepEqual(readFileSync(identityPath), cipherBefore);
});

// ---------------------------------------------------------------------------
// Explicit migration, preservation of pins/grants/relationships, file policy
// ---------------------------------------------------------------------------

test("migrateIdentityToAtRest preserves keys, peer pins, grants, seal ratchets, and state/sidecar bytes", async (t) => {
  for (const model of ["blob", "keystore"]) {
    const root = scratch(t);
    const fake = createFakeProvider({ model });
    const me = generateIdentity();
    const { liveDir, statePath, peerDirPath, frozenBytes } = makeLiveState(root, me);
    const { identityPath, body: plaintextBody } = writePlaintextIdentity(liveDir, me);
    const stateBefore = loadState(statePath);
    const liveDirEntriesBefore = readdirSync(liveDir).sort();

    // Operator pre-migration backup (#61) verified before starting.
    const backupDir = join(root, "backups");
    mkdirSync(backupDir);
    const archivePath = join(backupDir, "pre-at-rest-backup.json");
    createIdentityBackup({ identityPath, outputPath: archivePath, passphrase: BACKUP_PASSPHRASE });
    assertExactIdentity(verifyIdentityBackup({ archivePath, passphrase: BACKUP_PASSPHRASE }), me);

    const fp = fingerprint(me.publicKey);
    const result = await migrateIdentityToAtRest({ identityPath, provider: fake });
    assert.deepEqual(result, { identityPath, fingerprint: fp, providerId: fake.id });

    assert.equal(existsSync(atRestJournalPath(identityPath)), false, "journal removed after cutover");
    assert.equal(existsSync(atRestStagingPath(identityPath)), false, "staging renamed away");
    assertFrozenFilesUnchanged(frozenBytes);

    // Ciphertext on disk: envelope format, no PEM text, 0600 mode on POSIX.
    const onDisk = readFileSync(identityPath, "utf8");
    assert.notEqual(onDisk, plaintextBody);
    const parsed = JSON.parse(onDisk);
    assert.equal(parsed.format, AT_REST_FORMAT);
    assert.ok(!onDisk.includes("BEGIN"));
    if (process.platform !== "win32") {
      assert.equal(statSync(identityPath).mode & 0o777, 0o600);
    }

    // loadIdentityAtRest returns exact original keys, created: false, and writes nothing.
    const inoBefore = statSync(identityPath).ino;
    const loaded = await loadIdentityAtRest({ identityPath, provider: fake, expectId: fp.slice(0, 15) });
    assert.deepEqual(loaded, { ...me, created: false });
    assert.equal(statSync(identityPath).ino, inoBefore);
    assert.deepEqual(readdirSync(liveDir).sort(), liveDirEntriesBefore, "load creates no sidecar/journal/lock files");

    // Directory state reloads identically: pins, grants (profile + expiry), seal ratchets, blocklist.
    const stateAfter = loadState(statePath);
    assert.deepEqual(stateAfter, stateBefore);
    const reloadedDir = createDirectory(stateAfter);
    const aliceAfter = reloadedDir.listAdmitted().find((p) => p.name === "alice");
    assert.equal(aliceAfter.profile, "trusted");
    assert.equal(typeof aliceAfter.profileUntil, "number");
    const preAlice = stateBefore.admitted.find((p) => p.name === "alice");
    assert.equal(aliceAfter.sealPublicKey, preAlice.sealPublicKey);
    assert.equal(aliceAfter.sealSeen, true);
    assert.equal(aliceAfter.sealRequired, true, "sealRequired ratchet preserved");
    assert.deepEqual(stateAfter.blocklist, stateBefore.blocklist);

    // Peer's stored pin of our identity and our seal key still matches loaded keys.
    const peerState = loadState(peerDirPath);
    const peerRecordForMe = peerState.admitted.find((p) => p.name === "me");
    assert.ok(sameKey(peerRecordForMe.publicKey, loaded.publicKey));
    assert.ok(sameKey(peerRecordForMe.sealPublicKey, loaded.sealPublicKey));
    assert.equal(peerRecordForMe.sealRequired, true);

    // Real signing + seal-then-open interop using preserved Ed25519 and X25519 keys.
    const payload = { k: "vouch", u: Date.now() + 60_000 };
    const sig = signPayload(payload, loaded.privateKey);
    assert.equal(verifyPayload(payload, sig, loaded.publicKey), true);
    assert.equal(verifyPayload(payload, sig, peerRecordForMe.publicKey), true);

    const boxed = seal("sealed-for-me", loaded.sealPublicKey, {
      signer: { privateKey: loaded.privateKey, publicKey: loaded.publicKey },
    });
    const unboxed = openSigned(boxed, loaded.sealPrivateKey);
    assert.equal(unboxed.plaintext.toString("utf8"), "sealed-for-me");
    assert.ok(sameKey(unboxed.from, loaded.publicKey));

    // Re-running migration on an already-encrypted identity refuses cleanly without changes.
    const encryptedBefore = readFileSync(identityPath);
    await rejectsCode(
      migrateIdentityToAtRest({ identityPath, provider: fake }),
      "ERR_AT_REST_ALREADY_ENCRYPTED",
    );
    assert.deepEqual(readFileSync(identityPath), encryptedBefore);
  }
});

test("sealIdentityAtRestToFile is no-overwrite by default, atomic on overwrite, and never follows target symlinks", async (t) => {
  const root = scratch(t);
  const fake = createFakeProvider({ model: "blob" });
  const identity = generateIdentity();
  const target = join(root, "envelope.json");

  await sealIdentityAtRestToFile({ path: target, identity, provider: fake });
  const firstBody = readFileSync(target, "utf8");
  await rejectsCode(
    sealIdentityAtRestToFile({ path: target, identity, provider: fake }),
    "ERR_AT_REST_ALREADY_EXISTS",
  );
  assert.equal(readFileSync(target, "utf8"), firstBody);

  const otherIdentity = generateIdentity();
  await sealIdentityAtRestToFile({ path: target, identity: otherIdentity, provider: fake, overwrite: true });
  const otherOpened = await loadIdentityAtRest({ identityPath: target, provider: fake });
  assertLoadedIdentity(otherOpened, otherIdentity);

  // Symlink at target with overwrite: true replaces the link itself, leaving pointee untouched.
  const sentinel = join(root, "sentinel.txt");
  writeFileSync(sentinel, "do not touch\n");
  const linked = join(root, "linked-envelope.json");
  symlinkSync(sentinel, linked);
  await sealIdentityAtRestToFile({ path: linked, identity, provider: fake, overwrite: true });
  assert.equal(lstatSync(linked).isSymbolicLink(), false, "target replaced atomically, not written through");
  assert.equal(readFileSync(sentinel, "utf8"), "do not touch\n");
  assertLoadedIdentity(await loadIdentityAtRest({ identityPath: linked, provider: fake }), identity);

  // Invalid source identity or trailing-separator destination fails before provider work.
  const protectBefore = fake.calls.protect;
  await rejectsCode(
    sealIdentityAtRestToFile({ path: join(root, "bad.json"), identity: { publicKey: identity.publicKey }, provider: fake }),
    "ERR_AT_REST_INVALID_IDENTITY",
  );
  await rejectsCode(
    sealIdentityAtRestToFile({ path: `${root}/`, identity, provider: fake }),
    "ERR_AT_REST_INVALID_PATH",
  );
  assert.equal(fake.calls.protect, protectBefore);
});

test("all path-taking APIs require explicit non-trailing-separator paths and never create parents", async (t) => {
  const root = scratch(t);
  const fake = createFakeProvider({ model: "blob" });
  const identity = generateIdentity();
  const nonExistentDir = join(root, "must-not-be-created");
  const nestedPath = join(nonExistentDir, "identity.json");

  for (const badPath of ["", "identity.json/", "identity.json\\", "a\0b", undefined, null, 42]) {
    await rejectsCode(loadIdentityAtRest({ identityPath: badPath, provider: fake }), "ERR_AT_REST_INVALID_PATH");
    await rejectsCode(migrateIdentityToAtRest({ identityPath: badPath, provider: fake }), "ERR_AT_REST_INVALID_PATH");
    await rejectsCode(
      recoverIdentityAtRestMigration({ identityPath: badPath, provider: fake, action: "abort" }),
      "ERR_AT_REST_INVALID_PATH",
    );
    assert.throws(() => atRestJournalPath(badPath), codes("ERR_AT_REST_INVALID_PATH"));
    assert.throws(() => atRestStagingPath(badPath), codes("ERR_AT_REST_INVALID_PATH"));
  }

  await rejectsCode(loadIdentityAtRest({ identityPath: nestedPath, provider: fake }), "ERR_AT_REST_INVALID_PATH");
  await rejectsCode(migrateIdentityToAtRest({ identityPath: nestedPath, provider: fake }), "ERR_AT_REST_INVALID_PATH");
  await rejectsCode(
    recoverIdentityAtRestMigration({ identityPath: nestedPath, provider: fake, action: "resume" }),
    "ERR_AT_REST_INVALID_PATH",
  );
  await rejectsCode(
    sealIdentityAtRestToFile({ path: nestedPath, identity, provider: fake }),
    "ERR_AT_REST_INVALID_PATH",
  );
  assert.equal(existsSync(nonExistentDir), false, "parent directory never implicitly created");

  // Non-regular source files and oversized files are refused loudly without writes.
  const dirAsIdentity = join(root, "identity.json");
  mkdirSync(dirAsIdentity);
  await rejectsCode(migrateIdentityToAtRest({ identityPath: dirAsIdentity, provider: fake }), "ERR_AT_REST_READ");
  await rejectsCode(loadIdentityAtRest({ identityPath: dirAsIdentity, provider: fake }), "ERR_AT_REST_READ");

  const bigPath = join(root, "big-identity.json");
  writeFileSync(bigPath, " ".repeat(AT_REST_LIMITS.archiveBytes + 10));
  await rejectsCode(migrateIdentityToAtRest({ identityPath: bigPath, provider: fake }), "ERR_AT_REST_READ");
  await rejectsCode(loadIdentityAtRest({ identityPath: bigPath, provider: fake }), "ERR_AT_REST_READ");
});

test("migrate source validation refuses legacy, extra-field, mismatched, corrupt, and missing files without writes", async (t) => {
  const root = scratch(t);
  const fake = createFakeProvider({ model: "blob" });
  const identity = generateIdentity();
  const cases = [
    null,
    JSON.stringify({ publicKey: identity.publicKey, privateKey: identity.privateKey }),
    `${JSON.stringify({ ...identity, extra: true })}\n`,
    JSON.stringify({ ...identity, sealPrivateKey: generateIdentity().sealPrivateKey }),
    "{broken",
    "[]",
  ];
  for (const body of cases) {
    const dir = mkdtempSync(join(root, "case-"));
    const identityPath = join(dir, "identity.json");
    if (body !== null) writeFileSync(identityPath, body);
    await rejectsCode(migrateIdentityToAtRest({ identityPath, provider: fake }), (err) => {
      assert.ok(
        err.code === "ERR_AT_REST_SOURCE_INVALID" || (body === null && err.code === "ERR_AT_REST_IDENTITY_MISSING"),
        `unexpected code ${err.code}`,
      );
      return true;
    });
    assert.deepEqual(readdirSync(dir), body === null ? [] : ["identity.json"]);
    if (body !== null) assert.equal(readFileSync(identityPath, "utf8"), body);
    assert.equal(fake.calls.protect, 0, "provider never called on invalid source");
  }
});

// ---------------------------------------------------------------------------
// Journal invariants, recovery refusals, keyRef cleanup hygiene
// ---------------------------------------------------------------------------

test("recover requires valid action and matching provider id, and is a pure no-op without a journal", async (t) => {
  const root = scratch(t);
  const identity = generateIdentity();
  const { identityPath, body } = writePlaintextIdentity(root, identity);
  const fake = createFakeProvider({ model: "keystore", id: "ks-main" });

  await rejectsCode(
    recoverIdentityAtRestMigration({ identityPath, provider: fake, action: undefined }),
    "ERR_AT_REST_INVALID_ARGUMENT",
  );
  await rejectsCode(
    recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "delete" }),
    "ERR_AT_REST_INVALID_ARGUMENT",
  );

  // Orphan staging WITHOUT journal is never guessed at or deleted.
  const stagingPath = atRestStagingPath(identityPath);
  writeFileSync(stagingPath, "orphan-staging-bytes");
  for (const action of ["abort", "resume"]) {
    const res = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action });
    assert.deepEqual(res, { action, changed: false, state: "none", identityPath, fingerprint: null });
  }
  assert.equal(readFileSync(stagingPath, "utf8"), "orphan-staging-bytes");
  assert.equal(readFileSync(identityPath, "utf8"), body);
});

test("corrupt or non-canonical journals are refused loudly and never auto-deleted or overwritten", async (t) => {
  const identity = generateIdentity();
  const fake = createFakeProvider({ model: "blob" });

  const validJournal = {
    format: MIGRATION_FORMAT,
    version: MIGRATION_VERSION,
    state: "prepared",
    providerId: fake.id,
    identityDigest: "a".repeat(64),
    publicFingerprint: fingerprint(identity.publicKey),
    stagingSha256: null,
  };
  const badJournals = [
    "{not json",
    JSON.stringify({ ...validJournal, extra: 1 }),
    JSON.stringify({ ...validJournal, stagingSha256: "b".repeat(64) }), // prepared must have null sha
    JSON.stringify({ ...validJournal, state: "verified", stagingSha256: null }), // verified requires sha
    JSON.stringify({ ...validJournal, state: "cutover" }),
    JSON.stringify({ ...validJournal, identityDigest: "xyz" }),
    JSON.stringify({ ...validJournal, version: 2 }),
    JSON.stringify({ ...validJournal, format: BACKUP_FORMAT }),
    " ".repeat(AT_REST_LIMITS.journalBytes + 10),
  ];

  for (const badText of badJournals) {
    const root = scratch(t);
    const { identityPath, body } = writePlaintextIdentity(root, identity);
    const journalPath = atRestJournalPath(identityPath);
    writeFileSync(journalPath, badText);

    await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), (err) => {
      assert.ok(err.code === "ERR_AT_REST_JOURNAL_INVALID" || err.code === "ERR_AT_REST_READ");
      return true;
    });
    for (const action of ["abort", "resume"]) {
      await rejectsCode(
        recoverIdentityAtRestMigration({ identityPath, provider: fake, action }),
        (err) => {
          assert.ok(err.code === "ERR_AT_REST_JOURNAL_INVALID" || err.code === "ERR_AT_REST_READ");
          return true;
        },
      );
    }
    await rejectsCode(
      migrateIdentityToAtRest({ identityPath, provider: fake }),
      (err) => {
        assert.ok(err.code === "ERR_AT_REST_JOURNAL_INVALID" || err.code === "ERR_AT_REST_READ");
        return true;
      },
    );
    assert.throws(() => inspectIdentityAtRestMigration({ identityPath }));
    assert.equal(readFileSync(journalPath, "utf8"), badText, "corrupt journal never overwritten or deleted");
    assert.equal(readFileSync(identityPath, "utf8"), body);
  }
});

test("keystore locator hygiene: abort removes only uncommitted entries, even when removeKey fails", async (t) => {
  for (const checkpoint of ["after-prepared", "after-staging-written", "after-verified"]) {
    const root = scratch(t);
    const identity = generateIdentity();
    const { identityPath, body } = writePlaintextIdentity(root, identity);
    const fake = createFakeProvider({ model: "keystore" });

    await rejectsCode(
      migrateIdentityToAtRest({
        identityPath,
        provider: fake,
        onCheckpoint(name) {
          if (name === checkpoint) throw new Error(`stop at ${name}`);
        },
      }),
      (err) => err.message === `stop at ${checkpoint}`,
    );

    assert.equal(readFileSync(identityPath, "utf8"), body, "identityPath plaintext untouched");
    await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_MIGRATION_IN_PROGRESS");

    // Journal/staging keyRef is uncommitted; live identity has no entryId.
    let stagingKeyRef;
    if (existsSync(atRestStagingPath(identityPath))) {
      stagingKeyRef = JSON.parse(readFileSync(atRestStagingPath(identityPath), "utf8")).keyRef;
    }
    if (checkpoint === "after-verified" && stagingKeyRef) {
      assert.equal(fake.hasEntry(stagingKeyRef), true);
    }

    // Even if removeKey throws, abort must still remove staging + journal and preserve plaintext.
    fake.failRemove = true;
    const res = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "abort" });
    assert.equal(res.state, "plaintext");
    assert.equal(res.changed, true);
    assert.equal(readFileSync(identityPath, "utf8"), body);
    assert.equal(existsSync(atRestJournalPath(identityPath)), false);
    assert.equal(existsSync(atRestStagingPath(identityPath)), false);

    // With removeKey working on a fresh migration, that staging's uncommitted entry is reclaimed
    // (and pre-existing unrelated entries are never bulk-deleted).
    fake.failRemove = false;
    const entriesBeforeSecond = fake.entryCount();
    await rejectsCode(
      migrateIdentityToAtRest({
        identityPath,
        provider: fake,
        onCheckpoint(name) {
          if (name === "after-verified") throw new Error("stop again");
        },
      }),
      (err) => err.message === "stop again",
    );
    const committedStagingRef = JSON.parse(readFileSync(atRestStagingPath(identityPath), "utf8")).keyRef;
    assert.equal(fake.entryCount(), entriesBeforeSecond + 1);
    await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "abort" });
    assert.equal(fake.hasEntry(committedStagingRef), false);
    assert.equal(fake.entryCount(), entriesBeforeSecond, "targeted removal of staging's entry only");
  }
});

test("resume never deletes the live envelope's keyRef entry; superseded uncommitted entries are reclaimed", async (t) => {
  const root = scratch(t);
  const identity = generateIdentity();
  const { identityPath } = writePlaintextIdentity(root, identity);
  const fake = createFakeProvider({ model: "keystore" });

  // Interrupt after staging written (journal still `prepared`, staging unverified).
  await rejectsCode(
    migrateIdentityToAtRest({
      identityPath,
      provider: fake,
      onCheckpoint(name) {
        if (name === "after-staging-written") throw new Error("crash");
      },
    }),
    (err) => err.message === "crash",
  );
  const unverifiedRef = JSON.parse(readFileSync(atRestStagingPath(identityPath), "utf8")).keyRef;
  assert.equal(fake.entryCount(), 1);

  // Resume must not trust unverified staging: seals fresh, reclaims superseded entry, cuts over.
  const res = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "resume" });
  assert.equal(res.state, "encrypted");
  const liveEnvelope = JSON.parse(readFileSync(identityPath, "utf8"));
  const liveRef = liveEnvelope.keyRef;
  assert.notDeepEqual(liveRef, unverifiedRef);
  assert.equal(fake.hasEntry(unverifiedRef), false, "superseded uncommitted locator removed");
  assert.equal(fake.hasEntry(liveRef), true, "live locator present");
  assert.equal(fake.entryCount(), 1);
  assertLoadedIdentity(await loadIdentityAtRest({ identityPath, provider: fake }), identity);

  // Repeat abort on clean state is a pure no-op and never touches live keyRef.
  await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "abort" });
  assert.equal(fake.hasEntry(liveRef), true);
  assert.equal(fake.entryCount(), 1);
});

test("wrong provider id during recovery refuses without touching files or external key entries", async (t) => {
  const root = scratch(t);
  const identity = generateIdentity();
  const { identityPath, body } = writePlaintextIdentity(root, identity);
  const fakeA = createFakeProvider({ model: "keystore", id: "ks-A" });
  const fakeB = createFakeProvider({ model: "keystore", id: "ks-B" });

  await rejectsCode(
    migrateIdentityToAtRest({
      identityPath,
      provider: fakeA,
      onCheckpoint(name) {
        if (name === "after-verified") throw new Error("stop");
      },
    }),
    (err) => err.message === "stop",
  );
  const stagingBefore = readFileSync(atRestStagingPath(identityPath));
  const journalBefore = readFileSync(atRestJournalPath(identityPath));

  for (const action of ["abort", "resume"]) {
    await rejectsCode(
      recoverIdentityAtRestMigration({ identityPath, provider: fakeB, action }),
      "ERR_AT_REST_PROVIDER_MISMATCH",
    );
  }
  assert.deepEqual(readFileSync(atRestStagingPath(identityPath)), stagingBefore);
  assert.deepEqual(readFileSync(atRestJournalPath(identityPath)), journalBefore);
  assert.equal(readFileSync(identityPath, "utf8"), body);
  assert.equal(fakeB.calls.remove, 0);
  assert.equal(fakeB.calls.open, 0);
});

test("external deletion or corruption of identityPath during interrupted migration causes loud conflict, never mint or overwrite", async (t) => {
  for (const damage of ["delete", "corrupt", "different-plaintext"]) {
    const root = scratch(t);
    const identity = generateIdentity();
    const { identityPath, body } = writePlaintextIdentity(root, identity);
    const fake = createFakeProvider({ model: "keystore" });

    await rejectsCode(
      migrateIdentityToAtRest({
        identityPath,
        provider: fake,
        onCheckpoint(name) {
          if (name === "after-verified") throw new Error("crash before cutover");
        },
      }),
      (err) => err.message === "crash before cutover",
    );
    const journalBefore = readFileSync(atRestJournalPath(identityPath));
    const stagingBefore = readFileSync(atRestStagingPath(identityPath));
    const liveRef = JSON.parse(stagingBefore.toString("utf8")).keyRef;

    if (damage === "delete") rmSync(identityPath);
    else if (damage === "corrupt") writeFileSync(identityPath, "{garbage");
    else writeFileSync(identityPath, JSON.stringify(generateIdentity()));

    for (const action of ["abort", "resume"]) {
      const expected = action === "abort" ? "ERR_AT_REST_RECOVERY_REQUIRED" : "ERR_AT_REST_STATE_CONFLICT";
      await rejectsCode(recoverIdentityAtRestMigration({ identityPath, provider: fake, action }), expected);
    }
    await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_MIGRATION_IN_PROGRESS");

    if (damage === "delete") assert.equal(existsSync(identityPath), false, "never recreated/minted");
    else if (damage === "corrupt") assert.equal(readFileSync(identityPath, "utf8"), "{garbage");
    else assert.notEqual(readFileSync(identityPath, "utf8"), body);

    assert.deepEqual(readFileSync(atRestJournalPath(identityPath)), journalBefore);
    assert.deepEqual(readFileSync(atRestStagingPath(identityPath)), stagingBefore);
    assert.equal(fake.hasEntry(liveRef), true, "keyRef entry never deleted in conflict state");
  }
});

test("abort after cutover refuses and never overwrites ciphertext with plaintext", async (t) => {
  const root = scratch(t);
  const identity = generateIdentity();
  const { identityPath, body } = writePlaintextIdentity(root, identity);
  const fake = createFakeProvider({ model: "blob" });

  await rejectsCode(
    migrateIdentityToAtRest({
      identityPath,
      provider: fake,
      onCheckpoint(name) {
        if (name === "after-rename") throw new Error("crash after rename");
      },
    }),
    (err) => err.message === "crash after rename",
  );

  const liveCipher = readFileSync(identityPath);
  assert.notEqual(liveCipher.toString("utf8"), body);
  const status = inspectIdentityAtRestMigration({ identityPath });
  assert.equal(status.liveKind, "verified-staging");
  assert.equal(status.journal.state, "verified");

  await rejectsCode(
    recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "abort" }),
    "ERR_AT_REST_RECOVERY_REQUIRED",
  );
  assert.deepEqual(readFileSync(identityPath), liveCipher);
  await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_MIGRATION_IN_PROGRESS");

  const resumed = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "resume" });
  assert.equal(resumed.state, "encrypted");
  assert.deepEqual(readFileSync(identityPath), liveCipher, "post-rename resume keeps exact live ciphertext");
  assertLoadedIdentity(await loadIdentityAtRest({ identityPath, provider: fake }), identity);
});

test("operator disaster recovery via #61 backup + #62 staging restore after catastrophic loss, never auto-installed", async (t) => {
  const root = scratch(t);
  const identity = generateIdentity();
  const { liveDir, statePath } = makeLiveState(root, identity);
  const { identityPath } = writePlaintextIdentity(liveDir, identity);
  const fake = createFakeProvider({ model: "keystore" });

  const backupDir = join(root, "backups");
  mkdirSync(backupDir);
  const archivePath = join(backupDir, "safe-backup.json");
  createIdentityBackup({ identityPath, outputPath: archivePath, passphrase: BACKUP_PASSPHRASE });

  await rejectsCode(
    migrateIdentityToAtRest({
      identityPath,
      provider: fake,
      onCheckpoint(name) {
        if (name === "after-verified") throw new Error("crash");
      },
    }),
    (err) => err.message === "crash",
  );
  const journal = JSON.parse(readFileSync(atRestJournalPath(identityPath), "utf8"));

  // Catastrophic external loss of BOTH live identity and staging ciphertext.
  rmSync(identityPath);
  rmSync(atRestStagingPath(identityPath));
  for (const action of ["abort", "resume"]) {
    await rejectsCode(
      recoverIdentityAtRestMigration({ identityPath, provider: fake, action }),
      action === "abort" ? "ERR_AT_REST_RECOVERY_REQUIRED" : "ERR_AT_REST_STATE_CONFLICT",
    );
  }
  assert.equal(existsSync(identityPath), false, "prototype never recreates plaintext or mints");

  // Documented operator runbook: verify backup offline, restore to an external staging path,
  // and compare fingerprint against the journaled publicFingerprint before human action.
  assertExactIdentity(verifyIdentityBackup({ archivePath, passphrase: BACKUP_PASSPHRASE }), identity);
  const restoreDir = join(root, "offline-restore");
  mkdirSync(restoreDir);
  const restoredPath = join(restoreDir, "recovered-identity.json");
  const restored = restoreIdentity({
    archivePath,
    outputPath: restoredPath,
    passphrase: BACKUP_PASSPHRASE,
    statePath,
  });
  assert.equal(restored.fingerprint, journal.publicFingerprint);
  assert.equal(fingerprint(readCompleteIdentity(restoredPath).publicKey), journal.publicFingerprint);
  assertExactIdentity(readCompleteIdentity(restoredPath), identity);

  // Prototype still has not written identityPath or removed the journal behind operator's back.
  assert.equal(existsSync(identityPath), false);
  assert.equal(existsSync(atRestJournalPath(identityPath)), true);
});

// ---------------------------------------------------------------------------
// Real child-process SIGKILL crash injection across the migration protocol
// ---------------------------------------------------------------------------

const CRASH_HARNESS_TEMPLATE = `
import { writeFileSync } from "node:fs";
import { createFakeProvider } from "__FAKE_URL__";
import {
  migrateIdentityToAtRest,
  recoverIdentityAtRestMigration,
} from "__PROTOTYPE_URL__";

const [kind, identityPath, model, providerId, stateFile, targetCheckpoint, markerPath] = process.argv.slice(2);

process.on("exit", () => {
  writeFileSync(markerPath + ".exit-handler", "ran");
});

const provider = createFakeProvider({ id: providerId, model, stateFile });
let hit = false;
const onCheckpoint = (name) => {
  if (hit || name !== targetCheckpoint) return;
  hit = true;
  writeFileSync(markerPath, kind + ":" + name + "\\n", "utf8");
  process.kill(process.pid, "SIGKILL");
};

if (kind === "migrate") {
  await migrateIdentityToAtRest({ identityPath, provider, onCheckpoint });
} else if (kind === "resume") {
  await recoverIdentityAtRestMigration({ identityPath, provider, action: "resume", onCheckpoint });
} else {
  throw new Error("unexpected kind " + kind);
}
writeFileSync(markerPath + ".completed", "completed-without-sigkill", "utf8");
`;

function prepareCrashHarness(baseDir) {
  const scriptPath = join(baseDir, "crash-harness.mjs");
  const source = CRASH_HARNESS_TEMPLATE.replace("__FAKE_URL__", FAKE_PROVIDER_URL).replace(
    "__PROTOTYPE_URL__",
    PROTOTYPE_URL,
  );
  writeFileSync(scriptPath, source, "utf8");
  const check = spawnSync(process.execPath, ["--check", scriptPath], { encoding: "utf8" });
  assert.equal(check.status, 0, `child crash harness failed node --check:\n${check.stderr}`);
  return scriptPath;
}

function spawnCrash(scriptPath, { kind, identityPath, model, providerId, stateFile, checkpoint, markerPath }) {
  const result = spawnSync(
    process.execPath,
    [scriptPath, kind, identityPath, model, providerId, stateFile, checkpoint, markerPath],
    {
      encoding: "utf8",
      timeout: 20_000,
      env: { ...process.env, EXPECT_ID: "" },
    },
  );
  assert.equal(result.error, undefined, `spawn error: ${result.error?.message}`);
  assert.equal(
    result.signal,
    "SIGKILL",
    `expected SIGKILL death at ${kind}:${checkpoint}, got signal=${result.signal} status=${result.status}\nstdout=${result.stdout}\nstderr=${result.stderr}`,
  );
  assert.equal(result.status, null);
  assert.equal(readFileSync(markerPath, "utf8"), `${kind}:${checkpoint}\n`);
  assert.equal(existsSync(`${markerPath}.exit-handler`), false, "exit handlers must NOT run on SIGKILL");
  assert.equal(existsSync(`${markerPath}.completed`), false, "script must not reach normal completion");
}

function assertNoTempLeftovers(liveDir) {
  assert.deepEqual(
    readdirSync(liveDir).filter((name) => name.includes(".tmp-")),
    [],
    "no leftover temp files at protocol checkpoints",
  );
}

test("crash harness negative control: non-emitted checkpoint exits cleanly and is caught", (t) => {
  const base = scratch(t);
  const scriptPath = prepareCrashHarness(base);
  const me = generateIdentity();
  const identityPath = join(base, "identity.json");
  writePlaintextIdentity(base, me);
  const markerPath = join(base, "marker");
  const result = spawnSync(
    process.execPath,
    [
      scriptPath,
      "migrate",
      identityPath,
      "blob",
      "fake-blob",
      join(base, "ks.json"),
      "checkpoint-that-never-fires",
      markerPath,
    ],
    { encoding: "utf8", timeout: 20_000 },
  );
  assert.equal(result.signal, null);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(existsSync(markerPath), false);
  assert.equal(existsSync(`${markerPath}.exit-handler`), true, "exit handler ran on clean exit");
  assert.equal(existsSync(`${markerPath}.completed`), true);
});

const MIGRATE_CHECKPOINTS = [
  "after-source-validated",
  "after-prepared",
  "after-staging-written",
  "after-verified",
  "after-rename",
];

for (const model of ["blob", "keystore"]) {
  const providerId = model === "blob" ? "fake-blob" : "fake-keystore";

  test(`SIGKILL matrix (${model}): migrate crash at all 5 checkpoints -> abort where safe, resume everywhere`, async (t) => {
    const base = scratch(t);
    const scriptPath = prepareCrashHarness(base);
    let counter = 0;

    for (const checkpoint of MIGRATE_CHECKPOINTS) {
      await t.test(`checkpoint ${checkpoint} -> abort decision`, async (st) => {
        counter += 1;
        const root = join(base, `a-${counter}`);
        mkdirSync(root);
        const me = generateIdentity();
        const { liveDir, statePath: _sp, frozenBytes } = makeLiveState(root, me);
        const { identityPath, body } = writePlaintextIdentity(liveDir, me);
        const stateFile = join(root, "fake-os-keystore.json");
        const markerPath = join(root, "marker");

        spawnCrash(scriptPath, {
          kind: "migrate",
          identityPath,
          model,
          providerId,
          stateFile,
          checkpoint,
          markerPath,
        });

        const fake = createFakeProvider({ id: providerId, model, stateFile });
        const status = inspectIdentityAtRestMigration({ identityPath });
        assertNoTempLeftovers(liveDir);
        assertFrozenFilesUnchanged(frozenBytes);

        // While a journal exists, normal encrypted load refuses even if identityPath is plaintext.
        if (status.journal === null) {
          assert.equal(checkpoint, "after-source-validated");
          await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_EXPECTED_ENCRYPTED");
          const noop = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "abort" });
          assert.equal(noop.changed, false);
          assert.equal(readFileSync(identityPath, "utf8"), body);
          return;
        }

        await rejectsCode(loadIdentityAtRest({ identityPath, provider: fake }), "ERR_AT_REST_MIGRATION_IN_PROGRESS");

        if (checkpoint === "after-rename") {
          // Cutover already committed: abort must NEVER overwrite ciphertext with plaintext.
          const liveCipher = readFileSync(identityPath);
          await rejectsCode(
            recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "abort" }),
            "ERR_AT_REST_RECOVERY_REQUIRED",
          );
          assert.deepEqual(readFileSync(identityPath), liveCipher);
          assert.equal(existsSync(atRestJournalPath(identityPath)), true);

          const res = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "resume" });
          assert.equal(res.state, "encrypted");
          assert.deepEqual(readFileSync(identityPath), liveCipher);
          if (model === "keystore") assert.equal(fake.entryCount(), 1);
        } else {
          assert.equal(status.liveKind, "plaintext-source");
          assert.equal(readFileSync(identityPath, "utf8"), body);
          const res = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "abort" });
          assert.equal(res.state, "plaintext");
          assert.equal(readFileSync(identityPath, "utf8"), body, "plaintext byte-identical after abort");
          assert.equal(existsSync(atRestJournalPath(identityPath)), false);
          assert.equal(existsSync(atRestStagingPath(identityPath)), false);
          if (model === "keystore") {
            assert.equal(fake.entryCount(), 0, "no uncommitted DEK entries left after abort");
          }
          assertExactIdentity(readCompleteIdentity(identityPath), me);
        }

        assert.equal(existsSync(atRestJournalPath(identityPath)), false);
        assert.equal(existsSync(atRestStagingPath(identityPath)), false);
        assertFrozenFilesUnchanged(frozenBytes);
      });

      await t.test(`checkpoint ${checkpoint} -> resume directly`, async (st) => {
        counter += 1;
        const root = join(base, `r-${counter}`);
        mkdirSync(root);
        const me = generateIdentity();
        const { liveDir, frozenBytes } = makeLiveState(root, me);
        const { identityPath, body } = writePlaintextIdentity(liveDir, me);
        const stateFile = join(root, "fake-os-keystore.json");
        const markerPath = join(root, "marker");

        spawnCrash(scriptPath, {
          kind: "migrate",
          identityPath,
          model,
          providerId,
          stateFile,
          checkpoint,
          markerPath,
        });

        const fake = createFakeProvider({ id: providerId, model, stateFile });
        const res = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "resume" });
        if (checkpoint === "after-source-validated") {
          // Pre-journal crash: recovery is a documented no-op; re-running migrate cleanly completes.
          assert.equal(res.state, "none");
          assert.equal(res.changed, false);
          assert.equal(readFileSync(identityPath, "utf8"), body);
          await migrateIdentityToAtRest({ identityPath, provider: fake });
        } else {
          assert.equal(res.state, "encrypted");
        }
        assert.equal(existsSync(atRestJournalPath(identityPath)), false);
        assert.equal(existsSync(atRestStagingPath(identityPath)), false);
        assertFrozenFilesUnchanged(frozenBytes);
        const loaded = await loadIdentityAtRest({ identityPath, provider: fake, expectId: fingerprint(me.publicKey) });
        assert.deepEqual(loaded, { ...me, created: false });
        if (model === "keystore") {
          const liveRef = JSON.parse(readFileSync(identityPath, "utf8")).keyRef;
          assert.equal(fake.hasEntry(liveRef), true);
          assert.equal(fake.entryCount(), 1, "exactly one live DEK entry, no leaked uncommitted entries");
        }
        assertNoTempLeftovers(liveDir);
      });
    }
  });
}

for (const model of ["blob", "keystore"]) {
  const providerId = model === "blob" ? "fake-blob" : "fake-keystore";

  test(`SIGKILL during recover(resume) itself (${model}) converges cleanly on next resume`, async (t) => {
    const base = scratch(t);
    const scriptPath = prepareCrashHarness(base);
    for (const [index, checkpoint] of ["after-staging-written", "after-verified", "after-rename"].entries()) {
      await t.test(`crash inside resume at ${checkpoint}`, async () => {
        const root = join(base, `rr-${index}`);
        mkdirSync(root);
        const me = generateIdentity();
        const { liveDir, frozenBytes } = makeLiveState(root, me);
        const { identityPath } = writePlaintextIdentity(liveDir, me);
        const stateFile = join(root, "fake-os-keystore.json");
        const fake = createFakeProvider({ id: providerId, model, stateFile });

        // Seed a `prepared` interrupted migration without a child process.
        await rejectsCode(
          migrateIdentityToAtRest({
            identityPath,
            provider: fake,
            onCheckpoint(name) {
              if (name === "after-prepared") throw new Error("seed stop");
            },
          }),
          (err) => err.message === "seed stop",
        );

        // Now SIGKILL the child DURING recover(resume) at the target checkpoint.
        spawnCrash(scriptPath, {
          kind: "resume",
          identityPath,
          model,
          providerId,
          stateFile,
          checkpoint,
          markerPath: join(root, "resume-marker"),
        });

        // Explicit resume after crash inside resume converges to encrypted identity.
        const parentFake = createFakeProvider({ id: providerId, model, stateFile });
        const res = await recoverIdentityAtRestMigration({ identityPath, provider: parentFake, action: "resume" });
        assert.equal(res.state, "encrypted");
        assertLoadedIdentity(await loadIdentityAtRest({ identityPath, provider: parentFake }), me);
        assertFrozenFilesUnchanged(frozenBytes);
        assert.equal(existsSync(atRestJournalPath(identityPath)), false);
        if (model === "keystore") assert.equal(parentFake.entryCount(), 1);
      });
    }
  });
}

test("tampered staging after verified journal is never installed; resume re-seals from verified source or aborts", async (t) => {
  for (const action of ["abort", "resume"]) {
    const root = scratch(t);
    const me = generateIdentity();
    const { liveDir, frozenBytes } = makeLiveState(root, me);
    const { identityPath, body } = writePlaintextIdentity(liveDir, me);
    const fake = createFakeProvider({ model: "keystore" });

    await rejectsCode(
      migrateIdentityToAtRest({
        identityPath,
        provider: fake,
        onCheckpoint(name) {
          if (name === "after-verified") throw new Error("crash");
        },
      }),
      (err) => err.message === "crash",
    );

    // Replace staging bytes with a valid envelope for a DIFFERENT identity (sha mismatch).
    const attackerIdentity = generateIdentity();
    const attackerEnvelope = await sealIdentityAtRest({ identity: attackerIdentity, provider: fake });
    writeFileSync(atRestStagingPath(identityPath), `${JSON.stringify(attackerEnvelope, null, 2)}\n`, { mode: 0o600 });

    const res = await recoverIdentityAtRestMigration({ identityPath, provider: fake, action });
    assert.equal(res.state, action === "abort" ? "plaintext" : "encrypted");
    assert.equal(fake.hasEntry(attackerEnvelope.keyRef), false, "attacker envelope's keyRef is not retained");
    if (action === "abort") {
      assert.equal(readFileSync(identityPath, "utf8"), body);
      assertExactIdentity(readCompleteIdentity(identityPath), me);
    } else {
      const loaded = await loadIdentityAtRest({ identityPath, provider: fake });
      assertLoadedIdentity(loaded, me);
      assert.notEqual(loaded.publicKey, attackerIdentity.publicKey);
      const liveRef = JSON.parse(readFileSync(identityPath, "utf8")).keyRef;
      assert.equal(fake.hasEntry(liveRef), true);
      assert.notDeepEqual(liveRef, attackerEnvelope.keyRef);
    }
    assertFrozenFilesUnchanged(frozenBytes);
  }
});

test("journal and staging files are 0600 and contain no plaintext private keys", async (t) => {
  if (process.platform === "win32") t.skip("POSIX mode bits");
  const root = scratch(t);
  const identity = generateIdentity();
  const { identityPath } = writePlaintextIdentity(root, identity);
  const fake = createFakeProvider({ model: "blob" });

  await rejectsCode(
    migrateIdentityToAtRest({
      identityPath,
      provider: fake,
      onCheckpoint(name) {
        if (name === "after-verified") throw new Error("stop");
      },
    }),
    (err) => err.message === "stop",
  );
  const journalPath = atRestJournalPath(identityPath);
  const stagingPath = atRestStagingPath(identityPath);
  assert.equal(statSync(journalPath).mode & 0o777, 0o600);
  assert.equal(statSync(stagingPath).mode & 0o777, 0o600);
  for (const path of [journalPath, stagingPath]) {
    const text = readFileSync(path, "utf8");
    assert.ok(!text.includes("BEGIN"), `${basename(path)} contains no PEM text`);
    assert.ok(!text.includes(identity.privateKey.split("\n")[1]), "no private key base64 line");
    assert.ok(!text.includes(identity.sealPrivateKey.split("\n")[1]), "no seal private key base64 line");
  }
});

test("resume reuses verified staging without re-wrapping DEK, and removes journal without touching keyRef", async (t) => {
  const root = scratch(t);
  const identity = generateIdentity();
  const { identityPath } = writePlaintextIdentity(root, identity);
  const fake = createFakeProvider({ model: "keystore" });

  await rejectsCode(
    migrateIdentityToAtRest({
      identityPath,
      provider: fake,
      onCheckpoint(name) {
        if (name === "after-verified") throw new Error("crash");
      },
    }),
    (err) => err.message === "crash",
  );
  const stagingBodyBefore = readFileSync(atRestStagingPath(identityPath), "utf8");
  const stagingRef = JSON.parse(stagingBodyBefore).keyRef;
  const protectBefore = fake.calls.protect;
  const removeBefore = fake.calls.remove;

  await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "resume" });
  assert.equal(fake.calls.protect, protectBefore, "verified staging reused: protectKey NOT called again");
  assert.equal(fake.calls.remove, removeBefore, "removeKey NOT called on retained staging keyRef");
  assert.equal(readFileSync(identityPath, "utf8"), stagingBodyBefore, "live file is exact verified staging bytes");
  assert.equal(fake.hasEntry(stagingRef), true);
  assert.equal(fake.entryCount(), 1);
});

test("failed provider or expectId never produces partial files or overwrites existing targets", async (t) => {
  const root = scratch(t);
  const identity = generateIdentity();
  const fake = createFakeProvider({ model: "blob" });
  const existing = join(root, "existing-envelope.json");
  await sealIdentityAtRestToFile({ path: existing, identity, provider: fake });
  const beforeBody = readFileSync(existing);

  fake.setAvailable(false);
  const newTarget = join(root, "should-not-exist.json");
  await rejectsCode(
    sealIdentityAtRestToFile({ path: newTarget, identity, provider: fake }),
    "ERR_AT_REST_PROVIDER_UNAVAILABLE",
  );
  assert.equal(existsSync(newTarget), false);
  await rejectsCode(
    sealIdentityAtRestToFile({ path: existing, identity, provider: fake, overwrite: true }),
    "ERR_AT_REST_PROVIDER_UNAVAILABLE",
  );
  assert.deepEqual(readFileSync(existing), beforeBody, "failed seal leaves prior envelope untouched");
  assert.deepEqual(readdirSync(root), ["existing-envelope.json"], "no temp files left after failed seal");

  fake.setAvailable(true);
  await rejectsCode(
    loadIdentityAtRest({ identityPath: existing, provider: fake, expectId: "wrong-prefix" }),
    "ERR_AT_REST_FINGERPRINT_MISMATCH",
  );
  assert.deepEqual(readFileSync(existing), beforeBody);
});

for (const model of ["blob", "keystore"]) {
  const providerId = model === "blob" ? "fake-blob" : "fake-keystore";

  test(`chaos chain (${model}): 10 consecutive SIGKILLs across migrate and resume converge without key change or entry leak`, async (t) => {
    const base = scratch(t);
    const scriptPath = prepareCrashHarness(base);
    const root = join(base, "chaos-live");
    mkdirSync(root);
    const me = generateIdentity();
    const { liveDir, frozenBytes } = makeLiveState(root, me);
    const { identityPath, body } = writePlaintextIdentity(liveDir, me);
    const stateFile = join(base, "os-keystore-state.json");
    const markerPath = join(base, "chaos-marker");

    // 10 consecutive SIGKILL deaths with ZERO clean process exit in between.
    // Steps 1..9 all leave identityPath as the exact original plaintext bytes.
    const chain = [
      { kind: "migrate", cp: "after-source-validated" },
      { kind: "migrate", cp: "after-source-validated" },
      { kind: "migrate", cp: "after-source-validated" },
      { kind: "migrate", cp: "after-staging-written" },
      { kind: "resume", cp: "after-staging-written" },
      { kind: "resume", cp: "after-staging-written" },
      { kind: "resume", cp: "after-staging-written" },
      { kind: "resume", cp: "after-verified" },
      { kind: "resume", cp: "after-verified" },
      { kind: "resume", cp: "after-rename" },
    ];
    for (const [index, step] of chain.entries()) {
      spawnCrash(scriptPath, {
        kind: step.kind,
        identityPath,
        model,
        providerId,
        stateFile,
        checkpoint: step.cp,
        markerPath: `${markerPath}-${index}`,
      });
      if (step.cp !== "after-rename") {
        assert.equal(
          readFileSync(identityPath, "utf8"),
          body,
          `identityPath plaintext byte-identical after crash #${index + 1} (${step.kind} ${step.cp})`,
        );
      }
      assertFrozenFilesUnchanged(frozenBytes);
    }
    // After step 10 cutover happened, journal still blocks normal loading until explicit resume.
    const midFake = createFakeProvider({ id: providerId, model, stateFile });
    await rejectsCode(loadIdentityAtRest({ identityPath, provider: midFake }), "ERR_AT_REST_MIGRATION_IN_PROGRESS");

    // Converge explicitly with resume.
    const fake = createFakeProvider({ id: providerId, model, stateFile });
    await recoverIdentityAtRestMigration({ identityPath, provider: fake, action: "resume" });
    assertLoadedIdentity(await loadIdentityAtRest({ identityPath, provider: fake }), me);
    assertFrozenFilesUnchanged(frozenBytes);
    assert.equal(existsSync(atRestJournalPath(identityPath)), false);
    assert.equal(existsSync(atRestStagingPath(identityPath)), false);
    if (model === "keystore") assert.equal(fake.entryCount(), 1);

    // Also prove a fresh plaintext identity can still be cleanly aborted after chaos.
    const root2 = join(base, "chaos-abort-live");
    mkdirSync(root2);
    const { identityPath: id2 } = writePlaintextIdentity(root2, me);
    for (const cp of ["after-prepared", "after-staging-written", "after-verified"]) {
      const markerFile = join(root2, `m-${cp}`);
      spawnCrash(scriptPath, {
        kind: "migrate",
        identityPath: id2,
        model,
        providerId,
        stateFile: join(root2, "ks.json"),
        checkpoint: cp,
        markerPath: markerFile,
      });
      const fake2 = createFakeProvider({
        id: providerId,
        model,
        stateFile: join(root2, "ks.json"),
      });
      await recoverIdentityAtRestMigration({ identityPath: id2, provider: fake2, action: "abort" });
      assert.equal(readFileSync(id2, "utf8"), body, `abort after crash at ${cp} restores exact source plaintext`);
      if (model === "keystore") assert.equal(fake2.entryCount(), 0);
    }
  });
}
