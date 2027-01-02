# Machine-local encrypted identity storage at rest (design + isolated prototype)

**Status: design + unwired, isolated prototype — NOT active, NOT wired into the
daemon, NOT a real OS keyring backend.** This document specifies opt-in
machine-local encryption at rest and records an explicit migration/recovery
protocol. The prototype lives in `src/identityAtRest.js` and is tested only with
synthetic identities and an in-memory/file-backed fake provider
(`test/fakeIdentityKeyProvider.mjs`, `test/identityAtRest.test.mjs`).

In this slice:

- `src/identity.js`, `src/identityBackup.js`, `src/identityBackupCli.js`,
  `src/state.js`, `bin/hail.js`, and `src/index.js` are **unchanged**.
- `package.json` `exports` and CI workflow are **unchanged** (the prototype module
  is not exported from the package's public entry points, and nothing in `src/`
  imports it).
- No real OS key store is called, no subprocess provider CLI is spawned, no
  daemon behavior or default loading changes, no wire protocol changes, and no
  live `identity.json`, `directory.json`, or route sidecar is touched.
- Zero runtime dependencies are added. Envelope crypto uses only Node's `crypto`
  (`aes-256-gcm`, `randomBytes`, `createHash`); identity validation and bounded
  file reads reuse the reviewed helpers in `src/identity.js`.

Related documents: `docs/identity-security.md` (threat model and posture),
`docs/identity-backup.md` (portable passphrase backups and offline staging
restore), `docs/backlog.md` ("Identity persistence + encryption at rest").

## 1. Roadmap reconciliation with #60, #61, and #62

`docs/backlog.md` and `docs/identity-security.md` were written before the
identity persistence and offline backup/restore chain landed. What is actually
shipped on `main` (`12388d9d…`, post-#62) is narrower and more precise than the
original "silent regeneration" summary:

| Milestone | What it delivered | What it deliberately did **not** do |
| --- | --- | --- |
| **#60** (`b5567032`) — persistence fail-closed hardening | Strict single-SPKI PEM + canonical DER + pair-match validation (`validateCompleteIdentity`); non-ENOENT read/malformed errors throw rather than overwrite; legacy 2-key identities gain an X25519 seal key once under a non-stealing migration lock (`withMigrationLock`, never proceeds lock-less); opt-in `--refuse-new-identity` and `EXPECT_ID` fingerprint pin (library, daemon CLI, and Puppy launch script). | **Bare default `loadIdentity()` / `hail daemon` without flags still mints a new identity on ENOENT.** `--refuse-new-identity` and `EXPECT_ID` are opt-in, not default. `saveIdentity` still writes plaintext 0600 JSON. |
| **#61** (`203a0e4e`) — offline encrypted backup + verify | Portable passphrase-protected archive `peerhailer-identity-backup` v1 (`scrypt` + `aes-256-gcm`, AAD-bound KDF/cipher parameters, strict canonical base64, bounded archive/plaintext/passphrase sizes and scrypt work/memory bounds, uniform auth failure message, best-effort buffer zeroization); `hail identity backup <output>` and `hail identity verify <archive>` with hidden-PTY / bounded piped passphrase reading (never argv); bounded non-blocking regular-file reader (`readBoundedRegularFile`); no-overwrite `0600` temp + fsync + hard-link publication (`publishNewFile`); source read via non-initializing `readCompleteIdentity`. | Passphrase-protected backups are **cross-machine by design** (portable). They do not encrypt the live `identity.json`, do not use an OS keystore, and do not touch loading or daemon startup. |
| **#62** (`12388d9d`) — offline restore | `hail identity restore <archive> <output>` restores a verified #61 archive to a **new plaintext staging file** only: destination policy rejects trailing path separators before archive verification or any output open, rejects reserved `identity.json` basenames/aliases and canonical directories of configured and platform-default state/identity/sidecar derivations (both raw and lexical `sidecarPath` spellings), resolves canonical parent once, publishes via hard-link no-overwrite `0600` file. | Restore **never installs a live identity**, never deletes its plaintext output, never migrates or encrypts an existing live file, and never activates encryption at rest. |

### Where the roadmap stands after #60–#62

- **Backlog part (a) — rotation-safety portability and loud ENOENT refusal:** mostly
  delivered as *tools and opt-in flags*. An operator can export (`#61`), verify
  (`#61`), restore to staging (`#62`), and launch a daemon with
  `--refuse-new-identity` or `EXPECT_ID` (`#60`) so a missing file fails loudly
  instead of silently becoming a new node (`TLS pin failed` on every peer). The
  remaining part of (a) — changing the *unflagged default* so silent first-run
  generation is not the surprise — is **not** done and is **not** changed by this
  prototype. Any future default-policy change is a separate compatibility decision.
- **Backlog part (b), Stage 1 — dedicated uid, `--refuse-new-identity`, export/import:**
  tooling and opt-in flags shipped (`#60`–`#62`); operator guidance for dedicated
  uid and FDE remains documentation practice, not enforced by code.
- **Backlog part (b), Stage 2 — opt-in OS-keyring wrap of Ed25519 and X25519 with a
  migration path:** this is the stage this PR designs and prototypes **in
  isolation**, plus a separate recommendation for the first real backend and
  smallest migration CLI.
- **Stage 3 — encrypted by default, passwordless by default, with honest headless
  fallback:** explicitly **out of scope**. Nothing here makes encryption default-on.

The two gaps in `docs/identity-security.md` therefore need precise restatement:
(1) `identity.json` is plaintext at rest by default — **still true**; (2) silent
ENOENT regeneration still exists on an *unflagged* load, but #60 already provided
the loud opt-in refusal (`--refuse-new-identity` / `EXPECT_ID`). For encrypted
storage, loud failure on decrypt/missing/provider errors is non-negotiable and
never optional.

## 2. Two open questions answered for this design

`docs/identity-security.md` left four open questions. This design answers the first
two concretely; the other two are deferred with reasons (section 9).

1. **Does the X25519 sealing key share the wrap, or get its own?**
   **One atomic wrap of all four fields.** `sealIdentityAtRest` encrypts one JSON
   object containing exactly `publicKey`, `privateKey` (Ed25519), and
   `sealPublicKey`, `sealPrivateKey` (X25519) under one fresh DEK and one GCM tag.
   - *Why:* separate wraps can be mixed or rolled back independently (signing as
     identity K1 while sealing with K2, or restoring an older seal key), creating
     split-key states that peers' `sealRequired` ratchets and pins treat as key
     rotation or attack. A single AEAD tag makes partial update or partial
     rollback impossible.
   - *Why not separate protection:* the same daemon process decrypts and uses both
     keys in one address space. Two wraps in the same OS key store add failure
     modes without adding a meaningful boundary against a live reader.
   - *Pin and relationship preservation:* `validateCompleteIdentity` returns the
     original four PEM strings **verbatim** (LF/CRLF/wrapping preserved), and the
     prototype never re-canonicalizes or regenerates them. `fingerprint(publicKey)`,
     peer TLS vouch pins (`{k, u}` signed by Ed25519 in `src/cert.js`), bound
     `sealPublicKey` records, `sealSeen` / `sealRequired` ratchets, grants/profiles
     and expiries, blocklists, and tombstones in `directory.json` all remain valid
     without modification. `directory.json` and route sidecars
     (`route-replay.json`, `route-keys.json`, `route-observations.json`) are never
     read for writing or rewritten by this module — tests assert byte-identical
     files and identical reloaded directory state, plus real `signPayload` /
     `verifyPayload` and `seal` / `openSigned` interop.

2. **Migration for existing plaintext `identity.json` — silent upgrade on next start,
   or an explicit `hail identity encrypt`?**
   **Explicit operator-run offline cutover while the daemon is stopped — never
   silent upgrade on daemon startup, and never `unlink(identityPath)`.**
   - *Why not silent upgrade on start:* daemon startup is where keystore lock state,
     D-Bus session absence, or provider CLI prompts are least predictable. An
     implicit migration on startup risks hanging boot on an invisible prompt,
     creating an unverified wrap during a transient provider fault, or racing a
     second process. First-run default generation also already exists on ENOENT,
     so implicit cutover logic mixed into the loader multiplies branches around
     the crown jewels.
   - *Why never `unlink` + write:* unlinking `identity.json` creates an ENOENT
     window at the live path. A concurrent or subsequent bare `loadIdentity()`
     (which still mints on ENOENT by default!) would see an empty path and **mint a
     brand-new identity** — the exact silent-rotation failure we are eliminating.
   - *What we do instead:* write and fsync staging **ciphertext**, verify the
     staging file by reading it back, hashing it, and decrypting it through the
     provider to prove it yields the exact original identity digest, record a
     `verified` journal with the staging SHA-256, and cut over with **one atomic
     `renameSync(stagingPath, identityPath)`**. `identityPath` never ceases to
     exist. Tests verify that `loadIdentity` (unmodified #60 loader) pointed at
     the resulting ciphertext file throws without overwriting it, and that
     `loadIdentityAtRest` never calls `loadIdentity` and never falls back to
     plaintext or minting.

## 3. Machine-local envelope format (v1)

Distinct format string from portable backups so the two formats can never be
confused by type tag, AAD, or schema.

- `AT_REST_FORMAT = "peerhailer-identity-at-rest"` (vs #61 `"peerhailer-identity-backup"`)
- `AT_REST_VERSION = 1`
- Cipher: `aes-256-gcm` (Node `crypto`), 32-byte DEK, 12-byte IV, 16-byte tag.

### Exact JSON shape

```json
{
  "format": "peerhailer-identity-at-rest",
  "version": 1,
  "provider": { "id": "dpapi-user" },
  "keyRef": { "wrapped": "<base64 for blob archetype, or locator fields for keystore archetype>" },
  "cipher": {
    "name": "aes-256-gcm",
    "iv": "<16-char-or-more canonical base64, 12 decoded bytes>",
    "tag": "<canonical base64, 16 decoded bytes>"
  },
  "ciphertext": "<canonical base64, 1..16384 decoded bytes>"
}
```

Validation rules (`validateEnvelopeShape`, applied before any provider call):

- Top-level object has **exactly** the 6 keys `format`, `version`, `provider`,
  `keyRef`, `cipher`, `ciphertext` — no extras, no omissions. `format` and
  `version` must match exactly (`version` numeric `1`, not string `"1"`).
- `provider` has **exactly** `{ id }`, where `id` matches `/^[A-Za-z0-9._-]{1,128}$/`.
  Provider id is a short allowlisted identifier, never a module path or URL.
- `cipher` has **exactly** `{ name, iv, tag }` with `name === "aes-256-gcm"`.
- All base64 strings must match canonical RFC 4648 base64 syntax
  (`/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/`), pass a
  `buf.toString("base64") === input` round-trip check (rejects non-zero trailing
  pad bits and ignored junk), fit within an encoded-character bound computed from
  the max decoded size *before* decoding, and decode to the exact required byte
  length (`iv` = 12, `tag` = 16, `ciphertext` ∈ `[1, 16384]`). Whole archive file
  reads are capped at `64 KiB` via `readBoundedRegularFile` (regular file check,
  non-blocking open, bounded read loop).
- `keyRef` must be a plain object (`Object.prototype` or `null` prototype, not an
  array or class instance) of **plain finite JSON** (no `undefined`, functions,
  symbols, BigInt, NaN, or Infinity), nesting depth ≤ **16** (root object = 1),
  and serialized UTF-8 size ≤ **32 KiB**.
- `keyRef` is **canonicalized by recursively sorting object keys** before it is
  placed in the envelope and before it is used in AAD at open time. Array order
  and all values are preserved. Consequence: harmless JSON key reordering inside
  `keyRef` does not break decryption, while changing any key or value fails GCM
  authentication.

### Nonce and DEK discipline — no nonce reuse by construction

On **every** call to `sealIdentityAtRest` (initial seal, re-seal, migration, or
recovery re-seal):

1. Generate a **brand-new random 32-byte DEK** (`randomBytes(32)`) and a **brand-new
   random 12-byte IV** (`randomBytes(12)`).
2. Ask the provider to protect that DEK (`provider.protectKey`), producing
   `keyRef`. The DEK is never reused for a second plaintext, so GCM never encrypts
   two messages under the same (key, nonce) pair — **no persistent nonce counter
   exists that could be lost, rolled back, or raced across crashes**. Crash
   recovery that re-seals simply generates another fresh DEK and IV.
3. Compute AAD and encrypt in one shot:

   ```
   AAD = UTF8(JSON.stringify([
     AT_REST_FORMAT,          // "peerhailer-identity-at-rest"
     AT_REST_VERSION,         // 1
     provider.id,             // e.g. "dpapi-user"
     keyRef,                  // canonical key-sorted plain JSON
     "aes-256-gcm",
     ivBase64                 // exact base64 string stored in cipher.iv
   ]))
   ```

   AAD binds the format tag, version, provider id, complete `keyRef` (including
   locator ids or wrapped blobs), cipher name, and IV. Substituting another
   envelope's `keyRef` — even one valid for the same provider on the same machine —
   yields a different DEK (or fails AAD) and fails GCM authentication with
   `ERR_AT_REST_AUTH`.
4. Plaintext is `JSON.stringify(validatedIdentity)` where `validatedIdentity` has
   exactly the four fields in fixed order (`publicKey`, `privateKey`,
   `sealPublicKey`, `sealPrivateKey`), checked to be ≤ **16 KiB** (`plaintextBytes`)
   **before** `provider.protectKey` is called. Plaintext is never written to disk
   by `sealIdentityAtRest` or migration staging: only `identityPath`'s pre-existing
   plaintext source remains on disk until atomic rename replaces it with ciphertext.
5. `dek` and `plaintext` `Buffer`s are zeroed (`fill(0)`) in `finally` after seal
   and after open. As with #61, this is best-effort for `Buffer`s only: JavaScript
   strings and V8 heap copies cannot be guaranteed erased. During `openKey`,
   providers receive a fresh DEK copy and a `structuredClone(keyRef)` so a
   misbehaving provider cannot mutate the caller's envelope object.

### Decryption and authentication rules (`openIdentityAtRest`)

1. Validate provider interface and `expectId` (if provided, non-empty string).
2. Validate envelope shape (above).
3. Require `envelope.provider.id === provider.id`. Mismatch throws
   `ERR_AT_REST_PROVIDER_MISMATCH` **before** calling `provider.openKey` — zero
   cross-provider fallback attempts.
4. Call `provider.openKey({ keyRef: structuredClone(keyRef) })`, mapping provider
   errors (section 4) to loud `ERR_AT_REST_PROVIDER_*` codes. Returned DEK must be
   32 bytes or `ERR_AT_REST_PROVIDER_ERROR` is thrown.
5. Decrypt with `aes-256-gcm`, AAD (using the canonicalized `keyRef` and the exact
   stored `ivBase64`), and `setAuthTag(tag)`. Any GCM failure throws one uniform
   error: `ERR_AT_REST_AUTH` (`"identity at-rest authentication failed: wrong key,
   wrong machine, or corrupt ciphertext"`). Like #61, wrong key material and
   tampering are deliberately indistinguishable at the cipher boundary.
6. Parse decrypted JSON, require **exactly** the four identity fields (no extra
   fields even with a valid GCM tag), run `validateCompleteIdentity` (single SPKI
   PEM, canonical DER, Ed25519 and X25519 pair-match checks), and if `expectId` is
   set require `fingerprint(identity.publicKey).startsWith(expectId)`
   (`ERR_AT_REST_FINGERPRINT_MISMATCH` on mismatch). Returns a fresh four-field
   object with verbatim original PEM strings.
7. Zero `dek` and `plaintext` buffers in `finally` on both success and failure.

### Error taxonomy

All prototype errors carry a stable `.code` string (repo `Object.assign(error, { code })` style):

| Code | Meaning |
| --- | --- |
| `ERR_AT_REST_INVALID_ARGUMENT` | Invalid `expectId` or recovery `action` / `onCheckpoint` argument. |
| `ERR_AT_REST_INVALID_PATH` | Missing/empty/NUL path, trailing `/` or `\`, non-existent parent directory, or parent not a directory. Parents are **never** created implicitly. |
| `ERR_AT_REST_ALREADY_EXISTS` | `sealIdentityAtRestToFile` with default `overwrite: false` found an existing target (`linkSync` `EEXIST` — never overwrites). |
| `ERR_AT_REST_WRITE` | Filesystem write/fsync/link/rename failure (temp file cleaned up when created by this call). |
| `ERR_AT_REST_READ` | Bounded read failure other than ENOENT (non-regular file such as a directory/FIFO, oversized file, permission error). |
| `ERR_AT_REST_INVALID_ENVELOPE` | Envelope shape, format/version, cipher, base64, size, or `keyRef` depth/JSON violation. |
| `ERR_AT_REST_PROVIDER_INVALID` | Provider object lacks valid `id`, `protectKey`, or `openKey`, or has non-function `removeKey`. |
| `ERR_AT_REST_PROVIDER_MISMATCH` | Envelope or journal provider id differs from supplied provider id; zero `openKey` calls made. |
| `ERR_AT_REST_PROVIDER_KEY_MISSING` | Provider cannot unwrap/find key (wrong Windows profile/machine for DPAPI, deleted Keychain/Secret Service item). Loud; never falls back or mints. |
| `ERR_AT_REST_PROVIDER_LOCKED` | OS keystore/keyring is locked (`PROVIDER_LOCKED` from provider). |
| `ERR_AT_REST_PROVIDER_UNAVAILABLE` | Provider binary/D-Bus service/companion app absent, timed out, or otherwise unavailable (`PROVIDER_UNAVAILABLE`). |
| `ERR_AT_REST_PROVIDER_ERROR` | Any other provider failure or wrong-length DEK (`ERR_AT_REST_PROVIDER_ERROR`). |
| `ERR_AT_REST_AUTH` | Uniform GCM authentication failure: wrong DEK/key, swapped `keyRef`, wrong IV/tag/ciphertext tamper. |
| `ERR_AT_REST_PAYLOAD_INVALID` | GCM-valid ciphertext decrypted to invalid JSON, non-4-field object, or invalid Ed25519/X25519 pair. |
| `ERR_AT_REST_INVALID_IDENTITY` | Input identity to seal/toFile is not a valid complete 4-field identity (checked before provider work). |
| `ERR_AT_REST_FINGERPRINT_MISMATCH` | Decrypted `publicKey` fingerprint does not start with `expectId`. |
| `ERR_AT_REST_IDENTITY_MISSING` | Required explicit path is ENOENT (`loadIdentityAtRest`, `migrate` source). Never mints. |
| `ERR_AT_REST_EXPECTED_ENCRYPTED` | `loadIdentityAtRest` found plaintext JSON, legacy 2-key JSON, a #61 backup, or non-JSON at `identityPath`. Zero plaintext fallback. |
| `ERR_AT_REST_SOURCE_INVALID` | Migration source is invalid JSON, not exact 4-field complete identity (including legacy 2-key file), or fails validation. |
| `ERR_AT_REST_ALREADY_ENCRYPTED` | Migration source at `identityPath` is already `AT_REST_FORMAT`. |
| `ERR_AT_REST_MIGRATION_IN_PROGRESS` | `loadIdentityAtRest` sees a migration journal. Explicit recovery required before loading. |
| `ERR_AT_REST_RECOVERY_REQUIRED` | Journal already exists at migrate entry, or `abort` requested when `identityPath` is not verified original source plaintext. |
| `ERR_AT_REST_JOURNAL_INVALID` | Journal is invalid JSON, oversized, or fails strict 7-field schema/invariants. Never auto-deleted. |
| `ERR_AT_REST_VERIFY_FAILED` | Staging read-back, SHA-256, JSON, or identity-digest check failed before cutover. |
| `ERR_AT_REST_STATE_CONFLICT` | `recover("resume")` finds `identityPath` matches neither original source digest nor verified staging hash (missing, corrupt, or foreign content). Nothing written or removed. |

## 4. Provider interface and archetypes

Prototype module spawns **no** subprocesses and imports **no** backend. It defines
one small async provider contract:

```js
/**
 * @typedef {Object} AtRestKeyProvider
 * @property {string} id
 * @property {(request: { dek: Buffer, context: { format: string, version: number } }) => Promise<Record<string, any>>} protectKey
 * @property {(request: { keyRef: Record<string, any> }) => Promise<Buffer | Uint8Array>} openKey
 * @property {(request: { keyRef: Record<string, any> }) => Promise<void>} [removeKey]
 */
```

- `protectKey({ dek, context })`: wraps/stores the 32-byte DEK and resolves to a
  plain JSON object `keyRef`. `context` is `{ format: "peerhailer-identity-at-rest",
  version: 1 }` so a backend can domain-separate its own inner wrapping (e.g.
  DPAPI optional entropy or Keychain label namespace). Providers must treat the
  passed `dek` as borrowed input and not retain references to caller buffers.
  If `protectKey` throws, `mapProviderError` maps its `.code`:
  - `"PROVIDER_KEY_MISSING"` → `ERR_AT_REST_PROVIDER_KEY_MISSING`
  - `"PROVIDER_LOCKED"` → `ERR_AT_REST_PROVIDER_LOCKED`
  - `"PROVIDER_UNAVAILABLE"` → `ERR_AT_REST_PROVIDER_UNAVAILABLE`
  - anything else → `ERR_AT_REST_PROVIDER_ERROR` (original error attached as `cause`,
    and raw provider errors never printed with secret buffers).
- `openKey({ keyRef })`: unwraps/retrieves and resolves to the 32-byte DEK, or
  throws an error with one of the three provider codes above. Non-32-byte returns
  fail closed with `ERR_AT_REST_PROVIDER_ERROR`.
- `removeKey({ keyRef })` (**optional**): deletes a key-store item for a `keyRef`.
  Called **only** through `bestEffortRemoveKey`, which never throws and passes a
  shallow copy of the `keyRef` (so even a `keyRef` that failed strict JSON
  canonicalization can be cleaned up). It is only called on `keyRef`s that are
  provably **not** referenced by live `identityPath` ciphertext or retained
  staging, and never on the post-cutover live envelope's `keyRef`.

### Two archetypes one interface covers

1. **`blob` archetype (self-contained wrapped DEK in `keyRef`)** — exemplified by
   **Windows DPAPI** (or TPM-sealed blobs, passphrase-wrapped DEKs):
   - `keyRef` is the complete wrapped-DEK blob itself, e.g. `{ wrapped: "<base64>" }`.
   - No external key item is allocated; `removeKey` is omitted entirely.
   - Rollback/orphan semantics are trivially clean: deleting staging bytes removes
     every reference to that wrapped blob. Even an orphan wrapped blob is useless
     without the machine/user's DPAPI master key.
   - Wrong machine / wrong Windows user profile / admin password reset that lost
     the DPAPI master key causes `CryptUnprotectData` to fail → provider throws
     `PROVIDER_KEY_MISSING` → `ERR_AT_REST_PROVIDER_KEY_MISSING`. (Roaming-profile
     nuance is covered in section 7.)
2. **`keystore` archetype (external item locator in `keyRef`)** — exemplified by
   **macOS Keychain** or **Linux Secret Service** items storing the DEK:
   - `protectKey` stores the 32-byte DEK as an item and returns a **non-secret**
     locator such as `{ entryId: "<uuid>" }` (real backends: `{ service, account }`
     or non-secret UUID reference).
   - `keyRef` contains **no secret bytes** — but for locator providers `keyRef` is
     still bound by envelope AAD so swapping locators fails closed.
   - Cleanup of *uncommitted* items is best-effort via `removeKey` only:
     - `sealIdentityAtRest` failure after `protectKey` returned a plain-object
       `keyRef` → best-effort `removeKey`.
     - `recover("abort")` (only after proving `identityPath` is original source
       plaintext) → removes staging's uncommitted `keyRef`, staging file, and
       journal. Failure of `removeKey` (tested with `failRemove = true`) **never**
       blocks abort or leaves `identityPath` altered.
     - `recover("resume")` when replacing unverified or stale staging → removes
       old staging's uncommitted `keyRef` **before** sealing the new DEK (so a
       crash after overwriting staging cannot strand a chain of unreferenced DEK
       entries — verified by the 10-consecutive-SIGKILL chaos test, where keystore
       entry count converges to exactly `1`).
   - Orphan `keyRef` items that somehow survive external tampering (e.g. operator
     overwrote staging with an unrelated file by hand) are **unreferenced random
     keys** — they cannot decrypt any envelope on disk, and recovery never deletes
     live `keyRef` entries.

### Provider subprocess rules (mandatory for real backends in follow-ups)

The prototype has no subprocess code. Real backends added later must obey:

- **Secrets never on argv, never in logs, never in error messages.** Pass DEKs or
  other secret inputs via the child process's **stdin pipe** (`stdio: ["pipe",
  "pipe", "pipe"]` with `shell: false`), close stdin after writing the exact
  bounded payload, and read bounded stdout/stderr. Do **not** pass secrets in
  environment variables either (same-uid processes can read `/proc/<pid>/environ`).
- **Timeouts and bounded output.** Enforce a short wall-clock timeout (kill with
  `SIGKILL` on expiry) and cap stdout/stderr bytes (for a 32-byte DEK or ~60-byte
  DPAPI blob, base64 output is under a few hundred bytes; cap at e.g. 8 KiB).
  Invisible pinentry/keychain confirmation prompts must surface as
  `PROVIDER_LOCKED` or `PROVIDER_UNAVAILABLE`, **never** hang daemon startup.
- **No interactive prompt by default.** Use non-interactive flags where the OS
  offers them (`-NoProfile -NonInteractive` for PowerShell; never
  `CRYPTPROTECT_PROMPT_ON_UNPROTECT` by default). If a provider requires operator
  unlock (locked login keychain, `UserNotAuthenticatedException` on Android after
  timeout), fail loudly with a specific code telling the operator to unlock the
  session — never retry in a loop or mint a replacement identity.

## 5. Separation from portable #61 backups (and plaintext)

| Property | Portable backup (#61) | Machine-local at-rest envelope (this design) |
| --- | --- | --- |
| Format tag | `peerhailer-identity-backup` | `peerhailer-identity-at-rest` |
| Top-level fields | `format, version, kdf, cipher, ciphertext` | `format, version, provider, keyRef, cipher, ciphertext` |
| Key source | Passphrase → `scrypt` (`N, r, p` in envelope, AAD-bound) | Fresh random 32-byte DEK per seal, wrapped by OS provider (`keyRef` + `provider.id` AAD-bound) |
| Portability | **Portable across machines by design** with passphrase | **Machine/user/provider-bound** (for blob archetypes; locator-bound for keychain items) |
| Normal home | Offline archive file chosen by operator | Live `<statedir>/identity.json` **only after explicit migration** |
| Passphrase at startup | Only when operator explicitly runs offline backup/verify/restore | **None** for OS-login-unlocked providers (passphrase local wrap not implemented here) |

Tests prove both directions of refusal:

- `loadIdentityAtRest` refuses a #61 archive (both when given its path and when the
  #61 bytes are placed at `identityPath`) with `ERR_AT_REST_EXPECTED_ENCRYPTED`,
  calling `provider.openKey` **zero times**.
- `verifyIdentityBackup` and `restoreIdentity` (#61/#62) refuse an at-rest
  envelope and create **no** output file or temp file.
- `migrateIdentityToAtRest` refuses an at-rest envelope (`ERR_AT_REST_ALREADY_ENCRYPTED`)
  and refuses a #61 backup as a source (`ERR_AT_REST_SOURCE_INVALID`).
- `loadIdentityAtRest` refuses plaintext complete identities, legacy 2-key files,
  and malformed JSON at `identityPath` (`ERR_AT_REST_EXPECTED_ENCRYPTED`), leaving
  bytes untouched and never minting on ENOENT (`ERR_AT_REST_IDENTITY_MISSING`).
- Unmodified #60 `loadIdentity` pointed at an at-rest ciphertext file throws
  (malformed/not-an-identity at that path) and leaves ciphertext bytes unchanged.
  **However**, #60 `loadIdentity` on a *missing* path still generates unless
  `--refuse-new-identity` or `EXPECT_ID` is set — which is exactly why wiring this
  into daemon startup later must route encrypted paths through `loadIdentityAtRest`
  **before** `loadIdentity` is ever called (section 8.2).

Because envelope bytes are pure JSON with ciphertext and non-secret metadata, #62
`restoreIdentity` (which only accepts #61 archives) cannot be abused to write an
at-rest envelope or plaintext into a live state directory.

## 6. Explicit migration and recovery protocol

### Scope and trust assumptions

- All functions take an **explicit** `identityPath` with **no default**
  (`atRestJournalPath` and `atRestStagingPath` reject trailing separators and NUL
  bytes). Companion paths derived from an explicit `identityPath` are:
  - journal: `${identityPath}.at-rest-migration.json`
  - staging: `${identityPath}.at-rest-staging`
  - temp files during atomic writes: `${target}.tmp-${process.pid}-${randomUUID()}`
    opened `wx` mode `0600`, `fchmod` via descriptor, `fsync`, then `linkSync`
    (no-overwrite for journal creation and default `sealIdentityAtRestToFile`) or
    `renameSync` (journal state updates, staging replacement), with temp cleanup
    in `finally` only when this call created it.
- Parent directory must already exist (`statSync(dirname).isDirectory()`); this
  module never calls `mkdirSync` or creates parent directories.
- Atomic rename **replaces** a target entry rather than writing through a symlink
  (tested: overwriting a symlinked target replaces the link and leaves the symlink
  target's bytes untouched). Bounded reads use `readBoundedRegularFile` with
  `O_NONBLOCK` and `fstat.isFile()`.
- **Trusted-directory threat model** (same as `src/identityBackup.js` and
  `saveIdentity`): the directory containing `identityPath` must be writable only
  by the intended OS account. An attacker who can replace entries in that
  directory can race pathnames or delete files; the protocol's job against such
  external tampering is **fail loudly and never mint or silently overwrite with
  something else**, not to pretend pathname operations are descriptor-rooted.
- **Daemon stopped / single writer.** Migration and recovery are offline operator
  operations with the daemon stopped. This module never starts or stops daemons.
  It deliberately does **not** use `withStateLock` from `src/state.js` (that lock
  steals stale locks and falls back to running lock-less after a timeout — fine
  for best-effort directory merges, unacceptable for identity cutover). Instead,
  journal creation uses **hard-link no-overwrite (`linkSync`, `EEXIST` →
  `ERR_AT_REST_RECOVERY_REQUIRED`)**, so a second migration refuses to clobber an
  existing journal and never steals it. Concurrent external writes to
  `identityPath` while offline tooling runs are outside the model and are caught
  afterward as `identityDigest`/hash mismatches (fail closed).

### Journal format

Path `${identityPath}.at-rest-migration.json`, mode `0600`, size ≤ `16 KiB`
(`journalBytes`), **exactly 7 fields**:

```json
{
  "format": "peerhailer-identity-at-rest-migration",
  "version": 1,
  "state": "prepared",
  "providerId": "fake-blob",
  "identityDigest": "<64 lowercase hex: SHA-256 of ordered 4 PEM strings>",
  "publicFingerprint": "xxxxx-xxxxx-xxxxx-xxxxx",
  "stagingSha256": null
}
```

Invariants checked on every `readJournal` (`ERR_AT_REST_JOURNAL_INVALID` on any violation):

- Exact 7 keys, `format === MIGRATION_FORMAT`, numeric `version === 1`.
- `state` is `"prepared"` or `"verified"` (no other state strings exist).
- `providerId` matches provider-id token regex.
- `identityDigest` matches `/^[0-9a-f]{64}$/` — SHA-256 hex of
  `JSON.stringify([publicKey, privateKey, sealPublicKey, sealPrivateKey])` in that
  exact order, binding **all four verbatim PEM strings** without writing any
  private key bytes into the journal.
- `publicFingerprint` is a non-empty string ≤ 64 chars (fingerprint of original
  `publicKey`, for human verification during disaster recovery).
- If `state === "prepared"`, `stagingSha256` must be `null`. If `state ===
  "verified"`, `stagingSha256` must be 64 lowercase hex.
- ENOENT on journal → `null` (no journal). **Any** other read error or parse/schema
  failure throws loudly. A corrupt journal is **never** ignored and **never**
  deleted or overwritten by `migrate` or `recover`; it blocks loading and requires
  manual operator inspection after verifying `identityPath` by hand.

### `migrateIdentityToAtRest` steps and checkpoints

Entry preconditions: valid explicit path and existing parent, valid provider, no
existing journal (`readJournal` non-null → `ERR_AT_REST_RECOVERY_REQUIRED`),
source file exists (`ERR_AT_REST_IDENTITY_MISSING` on ENOENT), bounded read,
valid JSON, not an `AT_REST_FORMAT` envelope, exact 4 fields, and passes
`validateCompleteIdentity` (`ERR_AT_REST_SOURCE_INVALID` otherwise — legacy 2-key
files and extra fields are refused, not silently rewritten).

Then:

1. Compute `sourceDigest = identityDigestOf(sourceIdentity)` and
   `publicFingerprint = fingerprint(sourceIdentity.publicKey)`.
2. Checkpoint **`after-source-validated`** (no journal or staging written by this
   call yet; `identityPath` is untouched plaintext).
3. Write and fsync journal `state: "prepared"`, `stagingSha256: null` via atomic
   no-overwrite `linkSync` publication. Checkpoint **`after-prepared`**.
4. Seal fresh envelope in memory (fresh DEK + IV via `provider.protectKey`),
   write staging ciphertext via atomic overwrite to staging path, read staging
   back with bounded reader and require **exact string equality** with the bytes
   written. Journal on disk is still `prepared`. Checkpoint
   **`after-staging-written`**.
5. Decrypt `staged.body` through `openIdentityAtRest` with provider `p` and require
   `identityDigestOf(opened) === sourceDigest`. (Provider errors here propagate
   with their specific `ERR_AT_REST_PROVIDER_*` / `ERR_AT_REST_AUTH` code so the
   operator sees locked vs missing vs unavailable — not a generic "verify failed".)
   Only after that proof, atomically write journal `state: "verified"` with
   `stagingSha256 = sha256(body)`. Checkpoint **`after-verified`**.
6. **Atomic cutover:** `renameSync(stagingPath, identityPath)` — `identityPath`
   now holds the exact verified ciphertext bytes and never passed through ENOENT.
   Best-effort directory `fsync`. Checkpoint **`after-rename`** (journal still on
   disk as `verified`, staging path gone because it was renamed).
7. `rmSync(journalPath, { force: true })` and best-effort directory `fsync`.
   Return `{ identityPath, fingerprint, providerId }`.

Durability honesty: file contents are fsync'd before rename/link and directory
fsyncs are attempted (ignored where unsupported, e.g. Windows or some
filesystems). Atomic rename guarantees VFS-level name atomicity against process
crash (`SIGKILL`); power-loss durability of directory entries depends on the
filesystem, just as documented in `src/state.js` and `src/identityBackup.js`.
Even in a worst-case power-loss rollback to an older directory entry, the journal
invariants and digest checks below refuse to guess.

### Crash state table and `recoverIdentityAtRestMigration`

`recoverIdentityAtRestMigration({ identityPath, provider, action, onCheckpoint })`
requires `action` `"abort"` or `"resume"`, valid provider, and (when a journal
exists) `provider.id === journal.providerId` (`ERR_AT_REST_PROVIDER_MISMATCH`
before touching anything — zero `removeKey` calls on wrong provider).

**No journal present:** pure read-only no-op returning
`{ action, changed: false, state: "none", identityPath, fingerprint: null }`.
It never touches `identityPath` and never guesses ownership of an orphan staging
file or temp file that has no journal.

`liveMatchesSource` means `identityPath` is non-null, exact 4-field valid identity,
and `identityDigestOf` equals `journal.identityDigest`. `liveMatchesStaging` means
`journal.state === "verified"` and `sha256(identityPath bytes)` equals
`journal.stagingSha256` (and therefore staging hash matches by construction).

| On-disk state at entry (journal valid) | `action: "abort"` | `action: "resume"` | Normal `loadIdentityAtRest` while journal present |
| --- | --- | --- | --- |
| **A. Journal `prepared`** (crash at `after-prepared` or `after-staging-written`), `identityPath` = source plaintext | **Allowed.** Best-effort `removeKey` of staging's `keyRef` (if parseable), `rmSync` staging, `rmSync` journal. `identityPath` **byte-identical** to source plaintext. | **Allowed.** `liveMatchesSource` → seals fresh (journal `prepared` is never trusted as verified staging; also `reuseStaging` requires journal `verified`), verifies read-back + decryption to `identityDigest`, writes `verified` journal, cleans old uncommitted `keyRef` *before* re-sealing, atomic rename, removes journal. | Refuses `ERR_AT_REST_MIGRATION_IN_PROGRESS` (never silently loads plaintext mid-migration). |
| **B. Journal `verified`** (crash at `after-verified`), `identityPath` = source plaintext | **Allowed**, same as A — proven `liveMatchesSource` is the guard, not journal state. Uncommitted staging `keyRef` removed best-effort. | **Allowed.** If staging sha matches journal **and** decrypts via provider to `identityDigest`, **reuses staging without calling `protectKey` again** (tested) → rename → remove journal. Otherwise re-seals fresh with new DEK/IV and converges identically. | Refuses `ERR_AT_REST_MIGRATION_IN_PROGRESS`. |
| **C. Post-cutover** (crash at `after-rename`, or crash after power-loss left `identityPath` = verified staging), journal `verified`, `identityPath` sha = `stagingSha256` | **REFUSED** `ERR_AT_REST_RECOVERY_REQUIRED`. Never overwrites installed ciphertext with plaintext. Leaves `identityPath` and journal untouched. | **Allowed.** Decrypts live `identityPath` via provider and verifies `identityDigest` equals `journal.identityDigest` (if provider locked/unavailable/key missing or GCM fails, throws that specific error and leaves ciphertext + journal intact). On success removes journal only; **never** calls `removeKey` on live `keyRef` and never rewrites `identityPath` bytes. | Refuses `ERR_AT_REST_MIGRATION_IN_PROGRESS` until operator finishes explicit recovery. |
| **D. External damage:** `identityPath` missing (`ENOENT`), corrupt JSON, or matches neither source digest nor verified staging sha | **REFUSED** `ERR_AT_REST_RECOVERY_REQUIRED`. Leaves everything untouched. | **REFUSED** `ERR_AT_REST_STATE_CONFLICT`. Leaves `identityPath` (still missing or unchanged), staging, journal, and external key entries untouched. Never mints, never auto-restores plaintext. | Refuses `ERR_AT_REST_MIGRATION_IN_PROGRESS`. |
| **E. Tampered staging** after `verified` journal (`identityPath` still source plaintext, staging bytes replaced/corrupt) | **Allowed.** `identityPath` proven source plaintext; staging deleted (corrupt staging JSON simply skips `removeKey`), journal removed. | **Allowed.** Staging sha mismatch or decrypt failure sets `reuseStaging = false`; re-seals fresh from source plaintext and cuts over only after fresh verification. Never installs substituted staging identity (tested with attacker envelope). | Refuses `ERR_AT_REST_MIGRATION_IN_PROGRESS`. |
| **F. Corrupt/invalid journal** (bad JSON, wrong keys, schema invariant broken, >16 KiB, or non-regular file) | **REFUSED** `ERR_AT_REST_JOURNAL_INVALID` or `ERR_AT_REST_READ`. Journal bytes never deleted or overwritten; `identityPath` untouched. | **REFUSED** same. | **REFUSED** `ERR_AT_REST_JOURNAL_INVALID` / `ERR_AT_REST_READ`. |
| **G. Crash *during* `recover("resume")`** (child `SIGKILL` at `after-staging-written`, `after-verified`, or `after-rename`) | Depending on where it died: `after-staging-written` → row A or B; `after-verified` → row B; `after-rename` → row C. Next `recover("abort")` or `recover("resume")` obeys the same row rules idempotently. | Same — re-running `recover("resume")` converges to clean encrypted state (tested via real child `SIGKILL` at all three checkpoints during recovery). | Refuses while journal remains. |

Recovery checkpoints in `recover("resume")` reuse `after-staging-written` (only
when fresh staging was written), `after-verified`, and `after-rename`, so the exact
same recovery function recovers a crash inside recovery itself. A SIGKILL landing
*inside* the micro-window of `writeFileAtomicDurable` before its `finally` cleanup
could leave an orphan `${target}.tmp-<pid>-<uuid>` file containing **only journal
metadata or ciphertext — never plaintext** (plaintext is never written to any temp
file by this module). Orphan temp files are never auto-glob-deleted (avoiding
races with any concurrent writer); they can be removed by hand after confirming no
migration/recovery process is running.

`sealIdentityAtRestToFile({ path, identity, provider, overwrite = false })` is a
separate helper primitive: it validates and seals fully in memory *before*
touching `path`, so a provider failure leaves zero partial files and leaves an
existing target untouched even with `overwrite: true` (tested). Default
`overwrite: false` refuses existing files via `linkSync` `EEXIST`.

### Operator disaster-recovery runbook (offline, tested end-to-end)

Suppose `identity.json` and/or staging ciphertext were externally lost or
corrupted (state D above) during an interrupted migration, or an operator lost a
machine entirely after encrypting:

1. **Keep the journal untouched.** Read `publicFingerprint` from
   `${identityPath}.at-rest-migration.json` (it contains no private keys). Both
   `recover` actions have already refused without changing bytes.
2. **Verify the pre-migration #61 passphrase backup offline** (created and verified
   before migration — see section 8.2 for making this mandatory in the follow-up
   CLI). Passphrase is typed at a hidden terminal prompt or piped on stdin — never
   on argv:

   ```sh
   hail identity verify /path/to/pre-at-rest-backup.json
   ```

3. **Restore to an explicit offline plaintext staging path outside live state
   directories.** Use a fresh filename that is not `identity.json` (reserved by
   #62's destination policy) and a directory that is not the live state directory:

   ```sh
   hail identity restore /path/to/pre-at-rest-backup.json /path/to/scratch-dir/recovered-identity.json
   ```

4. **Verify fingerprint match** against `journal.publicFingerprint` (and compare
   the four PEM fields to your records if needed) before any human decision to
   reinstall that identity onto the machine. For a total machine loss, also check
   peer pins out-of-band (`fingerprint(publicKey)` must equal the pin peers hold —
   never "fix" peers by accepting a freshly minted key).
5. **Human-controlled installation (out of scope of this prototype).** The
   prototype never writes plaintext to `identityPath` and never auto-deletes a
   journal after disaster. The operator (or the follow-up CLI's explicit,
   separately reviewed command) decides how to place the verified identity and
   whether to re-run encrypted migration from scratch. Deleting a journal by hand
   is a human act after verifying files — subsequent `recover` with no journal is
   a pure no-op and `loadIdentity` / `loadIdentityAtRest` behave strictly by their
   explicit rules.

### Honesty about old plaintext remnants

Migrating `identity.json` via atomic rename **does not securely erase prior
plaintext blocks**. On SSDs (wear leveling), copy-on-write filesystems (APFS,
btrfs, ZFS), filesystem snapshots, swap, and old filesystem backups, plaintext
copies of the old `identity.json` can persist after rename. Similarly, losing an
OS key store (deleted user profile, admin password reset, uninstalled keyring
app, uninstalled Termux:API companion app) permanently loses wrapped DEK access
unless a #61 passphrase backup exists.

Therefore:

- This design makes **no secure-erase claim**.
- A verified **#61 passphrase backup is mandatory operational practice** before
  migrating to OS-key-wrapped storage (recommended to be enforced by the follow-up
  CLI preflight, section 8.2).
- Full-disk encryption (BitLocker / FileVault / LUKS / Android FBE) and a
  **dedicated OS uid** remain valuable defense-in-depth for old media blocks,
  snapshots, and swap.

## 7. Per-platform assessment

Wrapping an exportable key with an OS-protected wrapping key is **not** the same
boundary as non-exportable hardware-backed signing. Wrapping keeps a 32-byte DEK
behind the OS keystore; once unwrapped in a logged-in session, the Ed25519 and
X25519 private keys exist as bytes in Node process memory (needed by Node
`crypto` today). Non-exportable signing keeps the long-term private key inside
hardware/keystore and only exports signatures — it prevents **exfiltration** of
the key, though a **live** same-host compromise during its access window can still
*request* signatures unless each request requires user presence/authentication
(bounding that window is a grants / short-lived-credential / user-auth policy
question, separate from at-rest encryption). Also note non-exportable signing
hardware support for **Ed25519 specifically** is inconsistent today (below).

### 7.1 Windows DPAPI (per-user `CryptProtectData`)

- **Archetype & mechanism:** `blob` archetype. Protect a fresh 32-byte DEK with
  DPAPI `CryptProtectData` in **per-user scope** (default — do **not** pass
  `CRYPTPROTECT_LOCAL_MACHINE`, which lets any local process on the box unprotect),
  no UI prompt flag (`0`, never `CRYPTPROTECT_PROMPT_ON_UNPROTECT` for unattended
  startup), optional static application entropy string (domain separation only,
  not a secret — any secret entropy would be a passphrase). `keyRef` is
  `{ wrapped: "<base64 DPAPI blob>" }`; `removeKey` omitted. Unprotect with
  `CryptUnprotectData` returns the 32-byte DEK; nonzero return (wrong user profile,
  admin password reset losing master key, wrong machine for non-roaming profile,
  corrupt blob) maps to `PROVIDER_KEY_MISSING` → `ERR_AT_REST_PROVIDER_KEY_MISSING`
  (or `PROVIDER_UNAVAILABLE` if PowerShell itself cannot run).
- **How to invoke without adding npm deps:** built-in Windows PowerShell
  `powershell.exe` (inbox on Windows 10/11) running a **static** `-NoProfile
  -NonInteractive -Command` script that uses `Add-Type` P/Invoke to `crypt32.dll`
  `CryptProtectData` / `CryptUnprotectData` directly.
  - *Why P/Invoke rather than `[System.Security.Cryptography.ProtectedData]`*:
    `ProtectedData` assembly loading differs between inbox Windows PowerShell 5.1
    (.NET Framework) and PowerShell 7 (`pwsh`, separate install where
    `System.Security.Cryptography.ProtectedData` may need explicit assembly
    loading). Direct `crypt32.dll` P/Invoke behaves identically on inbox
    PowerShell 5.1.
  - *Secret transport:* raw 32-byte DEK written to child **stdin pipe** (read via
    `[Console]::OpenStandardInput()` in PowerShell), base64 wrapped blob read from
    bounded stdout. Never on argv, never via command-line `-EncodedCommand`
    payloads containing secrets (script itself is static and non-secret).
- **Unlock model & startup:** DPAPI per-user master keys are protected by the
  user's logon credential and available once the user's profile is loaded; in an
  unlocked user session unprotect requires **no password at startup**. A scheduled
  task or service running as that user after interactive logon works
  passwordlessly. If a service runs before the user's profile is loaded (profile
  not yet loaded into the registry), unprotect can fail until profile load —
  surfaced loudly as `ERR_AT_REST_PROVIDER_KEY_MISSING` or
  `ERR_AT_REST_PROVIDER_UNAVAILABLE`, never plaintext fallback.
- **Offline theft:** resists stolen powered-off disk image / stolen file copy by
  another OS user (per-user scope ties to user's DPAPI master key). `LOCAL_MACHINE`
  scope would only tie to machine and allow other local users to unprotect — off
  by default.
- **Wrong machine vs roaming profiles (be honest):** for default local profiles,
  blobs copied to another PC fail `CryptUnprotectData` → loud
  `ERR_AT_REST_PROVIDER_KEY_MISSING`. With **roaming user profiles**, a user's
  DPAPI keys can roam to another domain-joined machine — so DPAPI is bound to the
  *user profile*, not guaranteed hardware-bound. GCM tag still enforces integrity
  and `expectId` still pins identity fingerprint.
- **Catastrophic loss modes:** admin-forced password reset (as opposed to user
  changing password while logged in, where Windows re-encrypts master key), deleted
  user profile, or profile corruption can permanently lose the DPAPI master key →
  `keyRef` unwrap fails loudly forever. **Pre-migration #61 passphrase backup is
  the only recovery** (plus `expectId` to confirm fingerprint before re-keying peers).
- **Live same-user compromise:** malware running as the same logged-on Windows
  user can call `CryptUnprotectData` itself (same user context, no prompt by
  default) or read Node process memory. Wrapping does **not** stop that.
- **Non-exportable signing distinction:** Windows CNG with TPM (`Microsoft
  Platform Crypto Provider`) gives non-exportable keys, but CNG KSP support is
  traditionally RSA and ECDSA P-256/P-384 — **universal Ed25519 CNG KSP support is
  not guaranteed** on stock Windows. Wrapping preserves our existing Ed25519 wire
  identity today without depending on CNG curve support.

### 7.2 macOS Keychain

- **Archetype & mechanism:** `keystore` locator archetype. Store the 32-byte DEK as
  a generic-password keychain item (`kSecClassGenericPassword`) with non-secret
  service/account attributes (`service = "peerhailer.identity-at-rest"`,
  `account = "<random UUID>"`); `keyRef` is `{ service, account }` (non-secret
  metadata; Secret Service/Keychain labels/attributes are not secret). `openKey`
  queries item data by exact attributes and returns the 32-byte DEK; `removeKey`
  deletes by exact attributes (only ever called on uncommitted items).
- **Invocation without leaking secrets to argv:**
  - `/usr/bin/security add-generic-password ... -w <secret>` puts the secret **on
    argv**, where other processes can read it via process listing (`ps`) while it
    runs — **do not use `-w` for DEKs**.
  - Prefer `/usr/bin/osascript -l JavaScript` (JXA, Apple-signed inbox binary)
    running a **static** script that reads the DEK from **stdin**
    (`$.NSFileHandle.fileHandleWithStandardInput` via `ObjC.import("Foundation")`)
    and calls Security.framework `SecItemAdd` / `SecItemCopyMatching` /
    `SecItemDelete` via `ObjC` bridge (or a small future Swift helper reading
    stdin if JXA `SecItem*` bridging proves awkward — feasibility to be proven in
    the backend follow-up before choosing JXA vs helper).
  - **ACL creator stability:** macOS keychain item access control trusts the
    *creating application's code signature* (`SecTrustedApplication` / partition
    list). `/usr/bin/security` and `/usr/bin/osascript` are Apple-signed binaries
    with stable code identity across PeerHailer updates — using a stable inbox
    binary as the keychain client avoids ad-hoc-signed local helper `cdhash`
    changes that would trigger "Allow / Always Allow" keychain prompts on every
    PeerHailer rebuild or `npm` install. However, on modern macOS keychain ACL
    prompts can still occur if a different binary or item partition list than
    creator accesses the item; any prompt on a daemon run must hit the strict
    timeout and map to `PROVIDER_LOCKED` / `PROVIDER_UNAVAILABLE` rather than
    hanging startup. Validate real-OS behavior on the maintainer's macOS version
    before activation (documented smoke step in backend follow-up).
- **Unlock model & startup:** login keychain unlocks at interactive GUI login with
  the user's login password (when keychain password matches login password — the
  default). At startup after GUI login: passwordless. Over SSH, before first GUI
  login after boot, after `security lock-keychain`, on keychain auto-lock timeout,
  or after certain sleep/reboot states: item read fails with keychain locked /
  interaction not allowed (`errSecInteractionNotAllowed`, `errSecAuthFailed`) →
  map to `PROVIDER_LOCKED` (never prompt indefinitely).
- **Offline theft:** protected by login keychain encryption (key derived from
  login password / keychain master key) plus FileVault for whole-disk theft. A
  stolen powered-off disk without login credentials cannot decrypt the DEK item.
- **Live same-user compromise:** a process running as the same logged-in macOS user
  may query ACL-permitted keychain items (subject to item ACL prompts/partition
  list) or read the running Node daemon's memory where the unwrapped PEM lives.
  Wrapping does not stop live same-uid compromise.
- **Non-exportable signing distinction:** Secure Enclave native `SecKey` keys are
  **P-256 (`ecdsaSignatureMessageX962SHA256`) only** — the Secure Enclave does not
  natively sign Ed25519. Keychain-held software Ed25519 keys (e.g. via
  CryptoKit/Curve25519 in a helper or `SecKey` with non-Secure-Enclave attributes)
  or wrapping a DEK in login keychain are **not** hardware non-exportable Ed25519
  signing. Wrapping DEK in Keychain keeps Ed25519 wire identity unchanged and
  passwordless-at-GUI-login; non-exportable Curve25519 signing is a separate,
  larger bridge/protocol question.

### 7.3 Linux Secret Service vs headless Linux

These are **two different operational realities** on Linux and must not be
conflated under "Linux keyring."

#### A. Desktop Linux with Secret Service (`org.freedesktop.secrets`)

- **Archetype & mechanism:** `keystore` locator archetype via session D-Bus. Use
  external system binary `secret-tool` (from `libsecret-tools`, a system package —
  **not** an npm runtime dependency, keeping `package.json` zero-dependency):
  - `secret-tool store --label="PeerHailer identity DEK" peerhailer <non-secret-label> account <uuid>`:
    **`secret-tool store` reads the secret from stdin**, not argv — safe transport
    for the 32-byte DEK.
  - `secret-tool lookup peerhailer <non-secret-label> account <uuid>`: prints DEK
    to bounded stdout (cap bytes; trim trailing newline added by tool — `secret-tool
    lookup` appends `\n` to output, so store raw 32-byte DEK and read exactly 32
    bytes plus at most one trailing newline — backend must verify exact length
    and document parsing).
  - `secret-tool clear peerhailer <non-secret-label> account <uuid>`: `removeKey`
    for uncommitted items only.
  - `keyRef` = `{ service: "peerhailer", account: "<uuid>" }` (or similar exact
    attribute set) — **non-secret**. Secret Service **attributes are cleartext
    lookup metadata** visible to other processes on the bus and in keyring files;
    never put secrets in `keyRef` or labels.
  - Detect missing `secret-tool` (`ENOENT` on spawn) or missing/unowned D-Bus
    service name → `PROVIDER_UNAVAILABLE`.
- **Unlock model & startup:** GNOME Keyring (or KWallet via Secret Service bridge)
  unlocks at graphical login via PAM *if* keyring password matches login password.
  In that session, lookup is passwordless. **Failure modes are common outside
  desktop sessions:**
  - `DBUS_SESSION_BUS_ADDRESS` unset (systemd service without graphical session,
    `setsid` daemon, cron, SSH-only session) or session bus socket unreachable →
    `PROVIDER_UNAVAILABLE`.
  - Keyring exists but is locked (e.g. auto-login skipped PAM unlock, or locked
    after timeout): D-Bus `GetSecret`/`Unlock` can trigger a GUI **pinentry prompt
    on the desktop** (or block waiting for it, or fail with "Cannot autolaunch D-Bus"
    if headless). Backend must never hang: strict timeout + `SIGKILL`, non-tty
    stdin handling, map prompt/lock outcomes to `PROVIDER_LOCKED` /
    `PROVIDER_UNAVAILABLE`.
- **Offline theft — and the auto-login trap:** with a normal PAM-unlocked keyring
  whose password matches a strong login password, keyring file encryption protects
  offline disk theft. **If the OS uses graphical auto-login with a blank-password
  keyring (common default on some distros with auto-login enabled), the keyring is
  effectively stored unencrypted on disk** — wrapping `identity.json` with it
  protects against casual file copy on a running system *only*, not offline image
  theft. Backends/docs must surface this honestly (an operator checking whether
  their keyring has a blank password is part of real-OS smoke guidance — never
  claim "encrypted by OS keyring = protected from offline theft" unconditionally).
- **Live same-user compromise:** another process in the same desktop user session
  can talk to the same D-Bus Secret Service and read unlocked secrets it can
  match/unlock, and can read Node process memory. Wrapping is not a boundary
  against live same-uid session malware.

#### B. Headless Linux (Puppy, `setsid` daemons, non-desktop systemd)

- Typical PeerHailer headless deployments (e.g. Puppy node, Termux-style background
  daemons started with `setsid`, containers, minimal Debian without GNOME) have
  **no unlocked Secret Service at all**. Defaulting to Secret Service there either
  fails (`PROVIDER_UNAVAILABLE` — correct, loud) or provokes pinentry nowhere.
- **What actually works passwordless on headless Linux:**
  1. **TPM 2.0 unseal via external `tpm2-tools`** (`tpm2_unseal` / `tpm2_create` with
     external system tools, not npm): `blob` archetype where `keyRef` holds the
     TPM-wrapped DEK blob. Non-exportable TPM-bound wrapping key in hardware;
     protects offline disk theft even on an unencrypted root filesystem *if*
     policy binds to PCRs or requires physical TPM access. Caveats: PCR policies
     break across firmware/Secure Boot/kernel-initrd changes (operational lockout
     risk — if used, document policy choice and keep #61 backup; simpler no-PCR
     seal with `tpm2_unseal` still requires physical/local TPM command access and
     protects offline theft of the disk image when TPM stays with machine, but any
     local user able to run `tpm2_unseal` on that box could unseal too — combine
     with dedicated uid/permissions). Live root/same-uid compromise can invoke
     TPM unseal or read daemon memory.
  2. **`systemd-creds` (`LoadCredentialEncrypted`)** on systemd distributions with
     TPM2 or host-key encryption: decrypts to a credential file/memfd passed to the
     service rather than a passphrase typed at boot. Host-key-only encryption
     stores `/var/lib/systemd/credential.secret` on the same machine (protects
     against casual file read with root-only ACL, weaker against offline full-disk
     image theft unless TPM2 is used — label honestly, do not call host-key wrap
     TPM-grade). Only applies to systemd services with `LoadCredentialEncrypted=`,
     not bare `setsid` or Puppy. Integration would happen at service config layer
     (loading a wrapped DEK file or passphrase), not via an unauthenticated daemon
     subprocess reading arbitrary host files.
  3. **Keystore-less explicit passphrase wrap:** strongest local software-only
     option without hardware, at the unavoidable cost of typing a passphrase at
     each startup (breaks unattended boot — honest trade-off, section 8 open
     decision #4; **not** implemented in this prototype).
  4. **Honest baseline fallback (Stage 1 posture):** FDE + dedicated OS uid +
     `mode 0600` + `--refuse-new-identity` / `EXPECT_ID` (already shipped in #60).
     Plainly labeled as *plaintext on disk protected by filesystem/uid/FDE*, never
     disguised as encrypted-at-rest.
- **Explicitly rejected "encryption theater":** wrapping `identity.json` with a key
  derived solely from `/etc/machine-id`, a static string, or a key file written
  readable beside `identity.json` (e.g. `identity.key` next to it). `identity-security.md`
  already rejects unlabeled weak wraps: a wrap whose key sits readable beside it
  (or is a world-readable static machine id) protects **nothing** against anyone
  who can copy the directory or disk image. TPM-unsealed blobs are different
  because the unsealing key never exists on the filesystem.

### 7.4 Android / Termux (non-rooted)

- **Threat boundary recap (unchanged and still decisive):**
  - Non-rooted Termux runs all its processes under **one app uid** (e.g.
    `u0_a352`) and **one SELinux domain**. Every Termux process can read Termux's
    private app data — including `identity.json` *and* staging/journal files
    during migration — and in the worst case can read another Termux process's
    memory via `ptrace`/`/proc/<pid>/mem` (debuggers such as `gdb` work in Termux).
  - **Other Android apps** have separate uids and SELinux domains and **cannot**
    read Termux's app data (kernel-enforced sandbox). Android File-Based Encryption
    (FBE) protects data before first unlock / powered-off theft.
  - Therefore wrapping `identity.json` inside Termux **does stop** offline file
    image theft (beyond FBE) and casual copying of the single `identity.json` file
    by something that cannot also reach the unwrap path. It **does not** stop a
    hostile script/process already running inside Termux's uid if that process can
    also invoke the unwrap mechanism or read daemon memory.
- **Correcting an imprecise claim in `identity-security.md`:** it previously said
  "Termux's `termux-api` does not expose the keystore." In fact:
  - The `termux-api` package (`pkg install termux-api`) **does** ship a `Keystore`
    script (`termux-keystore`, backed by `$PREFIX/libexec/termux-api Keystore -e
    command ...`) that talks to the **Termux:API companion Android app**.
  - That service exposes **asymmetric** operations: generate, list, delete,
    public-key export, and signing with Android Keystore keys — used via
    **`tergent`** (a Rust PKCS#11 `libtergent.so` library bridging OpenSSH to
    Termux:API Keystore). Documented curves via `termux-api`/`tergent` are RSA and
    NIST EC (`secp256r1`, `secp384r1`, `secp521r1`), not Ed25519.
  - `tergent`'s own documentation states **key import is not supported** ("import
    a key: not supported, generate a new key instead"), and `termux-keystore`'s
    default generation parameters are not even directly compatible with
    `tergent` without explicit algorithm/purposes/digests/curve/validity flags.
  - It exposes **no general-purpose non-exportable symmetric AES-GCM DEK
    wrap/unwrap CLI primitive** for wrapping arbitrary 32-byte DEKs (needed by our
    envelope format), and **no way to import our existing Ed25519 + X25519 PEM
    private keys** as non-exportable Keystore keys.
  - Operational bridge constraints: Termux:API companion app must be installed
    and running with a **matching app signing certificate** (mixing Play Store
    Termux with F-Droid/GitHub Termux:API breaks IPC — a classic real-world
    failure). Keystore keys created via AndroidKeyStore by Termux:API live in
    **Termux:API app's key namespace** (AndroidKeyStore namespaces keys by app
    uid); uninstalling Termux:API (or clearing its app data) destroys those keys
    permanently → #61 backup essential.
  - User-auth timeouts: keys generated with a `validity` timeout (e.g. 60 s or 10
    min, as `tergent` docs recommend) auto-lock after screen-off/unlock expiry;
    operations then throw **`UserNotAuthenticatedException`** until the device
    is unlocked again or `termux-fingerprint` succeeds. `termux-fingerprint` exits
    0 even on failure/cancel/no-hardware (JSON `auth_result` must be parsed —
    documented in `tergent` community guides) and on devices without fingerprint
    hardware may fail to prompt at all. All of these break **unattended daemon
    startup/signing** unless keys are created without user-auth (weaker) or the
    operator explicitly unlocks the device.
- **What a native Android Keystore bridge would have to be (feasibility-gated):**
  - Options: (a) small companion APK exposing a Binder/AIDL (or authenticated
    local socket) service; (b) JNI / `app_process` Java shim (note `app_process`
    runs under Termux's uid for keystore namespace unless talking to a separate
    app, and cannot display fingerprint prompts itself — Android BiometricPrompt
    requires an Activity); (c) upstream `termux-api` extension adding symmetric
    wrap/unwrap or Ed25519 operations. All three are native engineering projects
    outside zero-dependency Node source and outside this PR.
  - For **DEK wrapping** (symmetric AES-GCM key generated via Android Keystore
    `KeyGenerator` `KEY_ALGORITHM_AES`, non-exportable in TEE/StrongBox): backend
    must verify `KeyInfo.getSecurityLevel()` / `isInsideSecureHardware()` and
    **refuse silent software-backed fallback** (keystore providers can fall back
    to software or non-strongbox keys on some devices — silently accepting a
    software key mislabeled as hardware-backed is downgrade theater).
  - **Crucial same-uid caveat for DEK-unwrap bridges on Termux:** even a perfect
    Binder helper app that unwraps a DEK for Termux has to decide *who may ask*.
    All Termux processes share Termux's uid — so if the helper unwraps for any
    caller from Termux's uid (or any process able to reach its socket/binder), a
    hostile script inside Termux can ask the helper to unwrap the DEK too and then
    decrypt `identity.json` offline in memory! A non-interactive DEK-unwrap bridge
    therefore protects **offline file copies** but **not** live hostile Termux
    code. To resist live same-uid Termux code, the bridge would need per-use
    user authentication (fingerprint/device credential prompt per migration
    unlock — breaks unattended daemon) **or** must never release key bytes at all.
  - **Non-exportable signing via Android Keystore:** keeping the Ed25519 private
    key inside Keystore and asking the bridge only for signatures is the model
    that resists **exfiltration** (key never enters Termux process memory).
    Caveats: Android Keystore Ed25519 support is **Android-version- and
    device-dependent** — official AOSP CTS `Curve25519Test` gates
    `AndroidKeyStore` Ed25519 support behind
    `TestUtils.isEd25519AlgorithmExpectedToSupport()` (introduced around Android V
    preview in AOSP CTS), whereas RSA and EC P-256 are widely supported; community
    Keystore bridges often document only RSA/EC. Using P-256 instead of Ed25519
    would change the peerhailer wire identity algorithm (`src/identity.js`,
    `src/peerRecord.js`, vouch/cert checks) — a separate protocol decision, never
    something an at-rest wrapper silently does. And even non-exportable signing
    only prevents key theft: live same-uid malware in Termux could still ask the
    bridge to sign during its access window unless bridge requires per-use user
    auth or policy limits what identities/operations are signed.
- **Honest Termux posture today (unchanged recommendation):** rely on Android app
  sandbox (against other apps) + FBE (powered-off theft) + **treat everything run
  inside Termux as trusted with the identity** + `--refuse-new-identity`/`EXPECT_ID`
  where unattended rotation would break peers. Optional #61-style passphrase wrap
  for offline copies is useful for moving/backing up, not as a running daemon's
  file protection unless operator accepts passphrase-at-startup.

### Summary table

| Platform | Provider shape | Password at startup (normal case) | Stops offline disk/file theft | Stops live same-uid process from using identity | Non-exportable signing today | Main failure → `ERR_AT_REST_*` code |
| --- | --- | --- | --- | --- | --- | --- |
| **Windows DPAPI (per-user)** | `blob` (`{ wrapped }`) | None (unlocked logon session) | Yes (for per-user non-roaming profile; local user master key) | **No** (same user can call unprotect or read memory) | Not via wrap; CNG/TPM Ed25519 not universal | Wrong profile/machine, admin pw reset → `ERR_AT_REST_PROVIDER_KEY_MISSING`; PowerShell missing/timeout → `ERR_AT_REST_PROVIDER_UNAVAILABLE` |
| **macOS Keychain** | `keystore` (`{ service, account }`) | None after GUI login unlock | Yes (login keychain + FileVault) | **No** (ACL-permitted same-user access or memory read) | Not via wrap; Secure Enclave native `SecKey` is P-256 only | Keychain locked / SSH pre-login / ACL timeout → `ERR_AT_REST_PROVIDER_LOCKED` or `ERR_AT_REST_PROVIDER_UNAVAILABLE`; item deleted → `ERR_AT_REST_PROVIDER_KEY_MISSING` |
| **Linux Secret Service** | `keystore` (`{ service, account }` attrs, non-secret) | None *in unlocked desktop session* | Yes *if* keyring has non-blank password; **weak/none if auto-login blank-password keyring** | **No** (same session bus / same uid can query or read memory) | Not via wrap | No `secret-tool`/no session bus → `ERR_AT_REST_PROVIDER_UNAVAILABLE`; locked keyring / pinentry timeout → `ERR_AT_REST_PROVIDER_LOCKED`; item cleared → `ERR_AT_REST_PROVIDER_KEY_MISSING` |
| **Headless Linux (TPM2 `tpm2-tools` / `systemd-creds`)** | `blob` (TPM2 sealed blob) or service credential | None (hardware/credential unlock) | Yes for TPM2-sealed blob (hardware-bound; label host-key-only systemd-creds weaker) | **No** against root/same-uid on live host | TPM2 keys non-exportable but RSA/ECC curves vary (Ed25519 not universal) | Missing `tpm2-tools`/TPM → `ERR_AT_REST_PROVIDER_UNAVAILABLE`; PCR/unwrap lockout → `ERR_AT_REST_PROVIDER_KEY_MISSING` |
| **Headless Linux (no TPM, keystore-less)** | None — honest Stage 1 fallback | None (or explicit passphrase wrap opt-in, deferred) | Only FDE (for plaintext mode) or passphrase wrap (for offline mode) | **No** | No | FDE+uid+`--refuse-new-identity` fails loud on ENOENT; never encrypt theater with `machine-id` |
| **Android / Termux (non-rooted)** | Future DEK-wrap bridge (`keystore`/`blob` via Keystore AES) or future Keystore sign bridge; **none today** | None for no-auth-timeout keys; device unlock / biometric required after auth timeout | Yes for Keystore wrap (FBE already covers pre-unlock) | **No** for non-interactive DEK-unwrap bridge (any Termux uid process can call it); only non-exportable Keystore signing resists exfiltration (still allows live sign requests) | Only via bridge; Keystore Ed25519 version/device-dependent (AOSP CTS gated); P-256 widely supported but changes wire algorithm | `UserNotAuthenticatedException` → `ERR_AT_REST_PROVIDER_LOCKED`; companion app/bridge absent → `ERR_AT_REST_PROVIDER_UNAVAILABLE` |

## 8. Recommendations for separate follow-ups (not implemented in this PR)

This PR intentionally stops at design + isolated prototype + roadmap
reconciliation. We recommend **two separate narrow follow-up PRs** after this
one is reviewed, in this order.

### 8.1 Follow-up 1: first real platform backend — **Windows DPAPI (per-user)**

**Recommendation: implement Windows per-user DPAPI as the first real
`AtRestKeyProvider` backend**, unless John prioritizes macOS workstations above
Windows (in which case macOS Keychain via a stdin-fed JXA Security.framework
bridge is the close second).

Why DPAPI first:

1. **Simplest, cleanest archetype (`blob`, zero external lifecycle).**
   `keyRef = { wrapped: "<base64>" }` is self-contained. There are **no keychain
   items to orphan, label, ACL-prompt, or garbage-collect** (`removeKey` omitted).
   Abort and rollback never touch external key-store state at all.
2. **Truly passwordless at startup in the normal case**, tied to the user's Windows
   logon session without passphrase prompts or pinentry surprises, and no
   D-Bus/session-bus dependence.
3. **Narrow, deterministic PowerShell transport with no assembly-version trap.**
   Inbox `powershell.exe` (Windows PowerShell 5.1, always present on supported
   Windows) with static `-NoProfile -NonInteractive` script using `Add-Type`
   `crypt32.dll` `CryptProtectData`/`CryptUnprotectData` P/Invoke. DEK travels
   **only** over stdin pipe; base64 blob returns on bounded stdout. Avoids
   `ProtectedData` assembly differences and avoids `ConvertTo-SecureString`
   marshaling complexity.
4. **CI-compatible testing without weakening hosted CI assumptions.** Hosted CI
   (`.github/workflows/ci.yml`) runs only on `ubuntu-latest` (`node 20` and
   `node 22` matrix, plus `package` job) — it will **not** run real DPAPI or macOS
   `security` calls, and this PR does not change the CI matrix. So structure the
   backend as:
   - a **pure command-plan / argv builder** plus an **injected `runCommand`
     executor** (`runCommand(argv, stdinBuffer, { timeoutMs, maxStdoutBytes })`)
     called by `protectKey` / `openKey`; and
   - unit tests on `ubuntu-latest` with fake command runners covering exact argv
     (`-NoProfile`, `-NonInteractive`, no secret bytes anywhere in `argv` or `env` —
     negative assertions scanning every arg for DEK hex/base64!), stdin payload
     bytes exact and stdin closed, timeout → `SIGKILL` → `PROVIDER_UNAVAILABLE`,
     oversized stdout → `PROVIDER_ERROR`, spawn `ENOENT` → `PROVIDER_UNAVAILABLE`,
     nonzero exit on unprotect → `PROVIDER_KEY_MISSING` (and distinguishing
     PowerShell crash from `CryptUnprotectData` false return via structured exit
     codes/stderr codes — e.g. exit code `0` success, `2` `CryptUnprotectData`
     returned false → `PROVIDER_KEY_MISSING`, `1` script/transport error →
     `PROVIDER_ERROR`/`PROVIDER_UNAVAILABLE` — defined explicitly so wrong key vs
     broken runtime are never confused), non-base64/oversized/wrong-decoded-length
     stdout → `PROVIDER_ERROR`, and round-trip against an injected fake crypto
     runner plus `openIdentityAtRest` integration.
   - **Real-OS smoke receipts** documented in `docs/identity-at-rest.md` (or
     backend doc) and executed on a real Windows machine before merge/activation:
     protect/unprotect round-trip in user session; copied blob to a different
     Windows user or second Windows PC fails loudly; locked/unavailable profile
     fails loudly; verify no secret on `ps`/command line. Adding an optional
     `windows-latest` CI job is a separate decision for John/Dot (open decision #1).

**Caveats to state on the PR:** DPAPI protects per-user profile (roaming profiles
can roam); admin password reset/profile deletion orphans master key → follow-up
migration CLI must require a verified #61 backup before cutover (below).

### 8.2 Follow-up 2: smallest migration implementation (explicit offline CLI + strict startup dispatch)

Smallest safe implementation once one real provider exists — **still opt-in, never
auto-migrating or changing unencrypted defaults**:

1. **New explicit offline subcommands dispatched before `loadState` / `loadIdentity`
   / daemon startup**, exactly like `identity backup` / `verify` / `restore` are
   dispatched early today (`bin/hail.js` lines 91–95, `src/identityBackupCli.js`):
   - `hail identity at-rest-migrate --provider <id> --expect-id <fp-prefix> --backup <archive>`
     (exact flag spelling finalized in that PR; all paths explicit, no
     passphrase on argv).
   - `hail identity at-rest-recover --provider <id> --abort` or `--resume`.
   - `hail identity at-rest-status` (read-only wrapper around
     `inspectIdentityAtRestMigration` — prints journal state, `liveKind`,
     `publicFingerprint`, never any key material).
2. **Preflight for `at-rest-migrate` before writing any journal:**
   - Require daemon stopped: document and enforce via an explicit operator
     confirmation flag or a **non-stealing** lock check (never `withStateLock`
     stale stealing; if a lock file is used, `wx` create and fail closed if
     present without deleting someone else's lock — open decision #8).
   - Verify `--expect-id` matches `fingerprint(source.publicKey)` (reuses #60
     `expectId` semantics so operator explicitly confirms which node key they are
     wrapping — empty `expectId` rejected).
   - Require `--backup <archive>` pointing to an existing #61 passphrase backup
     **and verify it offline with the operator's passphrase before writing the
     journal**, plus assert the decrypted backup's `identityDigest` equals the
     source `identityDigest` — proving the operator has a tested recovery copy of
     *this exact* identity before making its only live copy machine-bound. Never
     accept "I already made a backup" on trust. Passphrase read via the reviewed
     hidden-PTY / bounded piped reader from `identityBackupCli.js` (never argv).
   - Construct provider from a **static allowlist map** (`{ "dpapi-user":
     makeDpapiProvider }` — never dynamic-import a path from CLI/file JSON).
   - Call the exact `migrateIdentityToAtRest` / `recoverIdentityAtRestMigration`
     protocol from this milestone (already crash-tested by SIGKILL matrices).
3. **Startup dispatch for encrypted identities (before `loadIdentity`):**
   In the identity load path for an explicit `identityPath` (without changing
   behavior for plaintext paths):
   - Read bounded file. If **journal exists** → **refuse daemon startup loudly**
     with `ERR_AT_REST_MIGRATION_IN_PROGRESS` and stderr instruction naming the
     explicit `hail identity at-rest-recover` command. **Never auto-recover on
     daemon boot** (avoids boot loops against locked/unavailable providers and
     never surprises operator with implicit cutover).
   - If JSON parses with `format === AT_REST_FORMAT` → require explicit configured
     provider selection (CLI `--identity-provider <id>` or config allowlist entry
     matching `envelope.provider.id` — mismatch refuses with zero provider calls),
     call `loadIdentityAtRest({ identityPath, provider, expectId: process.env.EXPECT_ID || undefined })`,
     and pass the returned `{ publicKey, privateKey, sealPublicKey, sealPrivateKey }`
     to the daemon as `{ ...identity, created: false }`. **Never call `loadIdentity`
     for these files and never fall back to plaintext on provider/lock/auth
     failure.**
   - If file is ENOENT **and** operator selected at-rest mode (e.g. passed
     `--identity-provider` for an expected encrypted identity, or an explicit
     opt-in state marker) → refuse with `ERR_AT_REST_IDENTITY_MISSING` (never mint
     on ENOENT — `loadIdentity` is never invoked on this branch).
   - If file is a plaintext identity and no journal exists and no at-rest mode
     flag is set → fall through to the **exact existing `loadIdentity` path
     unchanged** (so existing unencrypted users see zero behavior change).
   - Also note `loadIdentity` non-ENOENT errors already throw, and non-ENOENT
     corrupt/malformed files never get overwritten; startup dispatch must keep
     that invariant for both plaintext and encrypted branches.

## 9. Open design decisions (for Dot / John)

1. **First backend priority & real-OS verification lane.** Windows DPAPI per-user
   first (recommended) vs macOS Keychain first — depends on which workstation OS
   John wants protected first. Also: is injected-runner unit testing on
   `ubuntu-latest` plus documented maintainer real-OS smoke receipts sufficient
   for the first backend PR, or should a `windows-latest` / `macos-latest` CI
   matrix job be added (larger CI change)? *Lean:* injected-runner tests on
   existing `ubuntu-latest` CI + recorded real-OS smoke receipts before merge; no
   CI matrix change in the small backend PR unless requested.
2. **Provider selection UX on startup.** Auto-recognize `format ===
   AT_REST_FORMAT` at `identityPath` + require configured provider id match (our
   lean) vs also requiring an explicit `--identity-storage at-rest` flag even
   when envelope format is recognized. Either way, plaintext and ciphertext must
   never cross-fallback, and provider ids must resolve through a static allowlist.
3. **Journal present at daemon startup: always refuse (our lean) vs narrow
   auto-resume.** Prototype always refuses (`ERR_AT_REST_MIGRATION_IN_PROGRESS`)
   and leaves recovery to explicit `recover` — predictable, no boot-time keychain
   thrash. Auto-resume on boot would only be safe in narrow cases (`liveMatchesSource`
   with unlocked provider) and risks repeated DEK creation on failing boots; we
   recommend keeping it explicit.
4. **Keystore-less local passphrase wrap at startup — needed now or deferred?**
   Prototype implements only OS-provider wrapping, not passphrase-wrapped local
   DEKs. If keystore-less headless users want local at-rest encryption without TPM,
   a future `passphrase-local` provider could wrap the DEK via bounded `scrypt`
   KEK + AES-256-GCM under a **distinct local envelope tag/domain** (never reusing
   #61 backup AAD/format, never cross-decryptable with portable archives), with
   the same size/KDF work bounds as #61. Trade-off: passphrase typed at every
   startup breaks unattended boot and (like all passphrase wraps) does not protect
   a live compromised process from keylogging or memory reads. *Lean:* defer out
   of the first two follow-ups; ship OS-provider wrap first, document TPM2/FDE/uid
   for headless, add passphrase-local later only if operators ask.
5. **Legacy 2-key (Ed25519-only) identities.** Prototype `migrate` refuses them
   (`ERR_AT_REST_SOURCE_INVALID` via `validateCompleteIdentity`). Follow-up CLI
   should require the operator to run the existing #60 loader once (which adds the
   X25519 key under `withMigrationLock` and logs fingerprint/seal addition) before
   at-rest migration, or explicitly offer a documented two-step command — never
   silently mint an X25519 key inside at-rest migration. *Lean:* refuse in migrate
   with clear message pointing to one prior normal load/migration step.
6. **Mandatory backup verification in follow-up CLI (lean: yes).** Requiring
   `--backup <archive>` + passphrase verification matching source digest before
   journal creation adds a step to migration UX but prevents an operator from
   bricking their identity's recoverability via admin password reset / lost
   keychain. Library functions stay composable (no passphrase parameter added to
   `migrateIdentityToAtRest` itself, keeping passphrase handling in CLI layer like
   `identityBackupCli.js`).
7. **Old plaintext block/snapshot retention & user expectations.** Should docs/CLI
   print an explicit notice at migration that rename does not wipe old SSD/CoW
   plaintext blocks and that FDE + dedicated uid remain recommended? *Lean:* yes,
   print concise non-alarmist stderr notice plus `docs/identity-at-rest.md`
   section 6 reference; make no secure-wipe promises.
8. **Daemon concurrency guard during cutover.** Prototype relies on `linkSync`
   no-overwrite journal creation against concurrent *migrations* and requires
   operator to stop daemon. Should follow-up CLI additionally take a **dedicated
   non-stealing** cutover lock (`wx`, never unlinked by another process while
   alive) or verify daemon socket is closed? *Lean:* explicit non-stealing cutover
   lock with `EEXIST` refusal and operator runbook to stop daemon first; never
   reuse stale-stealing `withStateLock` and never auto-delete unexplained locks.
9. **Termux / Android investment target.** Given the finding that a non-interactive
   DEK-unwrap bridge callable by Termux's uid does not stop hostile same-uid Termux
   code from unwrapping too, should future Android effort prioritize (a) only
   offline/copy protection via Keystore wrap, or (b) non-exportable Keystore
   *signing* bridge (where key never enters Termux memory) with realistic curve
   choices (Keystore Ed25519 support check on target device vs P-256 protocol
   work)? *Lean:* document and defer bridge work until target threat (offline copy
   vs same-uid hostile Termux code) and curve support are explicitly chosen; keep
   interim Termux guidance on app sandbox + FBE + trust boundary inside Termux.
10. **Non-exportable hardware signing roadmap separation.** Confirm that TPM/CNG,
    Secure Enclave, and Android Keystore non-exportable signing (with its
    live-compromise signature-request window and grant/short-lived-credential
    mitigations) stays a **separate milestone** from opt-in encrypted storage at
    rest, and never bundled into migration PRs.

## 10. Test coverage summary (prototype)

`test/identityAtRest.test.mjs` (synthetic identities and fake providers only)
covers:

- Exact Ed25519 + X25519 PEM string preservation (including CRLF PEM strings with
  unchanged `fingerprint`), envelope schema, canonical sorted `keyRef` AAD, fresh
  DEK + IV per seal (12 seals → 12 distinct DEK digests and 12 IVs), defensive
  copies to provider, and `expectId` pin checks.
- Negative controls with **zero provider calls** on malformed envelopes,
  provider-id mismatches, and invalid identities (legacy 2-key, mismatched
  Ed25519/X25519 pairs, malformed PEM); strict base64 non-zero-pad-bit rejection;
  size/depth bounds; GCM-valid forged payloads with extra/missing/invalid fields.
- Tamper on ciphertext/tag/IV/`keyRef` (swapped valid `keyRef` from another
  envelope → `ERR_AT_REST_AUTH`), wrong machine (`simulateWrongMachine` →
  `ERR_AT_REST_PROVIDER_KEY_MISSING`), corrupt stored DEK, locked/unavailable
  providers, missing key-store entries, bad DEK length, provider exceptions, and
  cleanup of uncommitted `keyRef` when `keyRef` validation itself fails.
- Format separation from #61 backups in both directions (`loadIdentityAtRest`,
  `verifyIdentityBackup`, `restoreIdentity`, `migrate` source), refusal of
  plaintext and legacy files at `identityPath` without writes or `openKey` calls,
  and unmodified #60 `loadIdentity` refusing to overwrite an at-rest envelope.
- Preservation end-to-end on a live-shaped directory: Ed25519 + X25519 keys,
  `fingerprint`, remote peer pin on `publicKey` and bound `sealPublicKey`,
  `sealRequired`/`sealSeen` ratchets, temporary grant profile + `profileUntil` +
  `profileAfter`, blocklist, `directory.json` and all three route sidecar files
  **byte-identical**, `0600` file modes, no extra files created by
  `loadIdentityAtRest`, and real `signPayload`/`verifyPayload` and
  `seal`/`openSigned` interop.
- Path hygiene (trailing separators, NUL, empty, non-string, missing parent never
  created, directory/oversize non-regular files refused), no-overwrite default,
  symlink target replaced rather than written through, no partial files on
  provider failure.
- Journal schema/invariant refusals (corrupt journal never deleted/overwritten),
  pre-existing journal `EEXIST` conflict, wrong-provider recovery refusal,
  abort-with-failing-`removeKey` still preserving plaintext and deleting staging,
  targeted locator cleanup (live `keyRef` never removed), external `identityPath`
  deletion/corruption/substitution causing loud refusal without writes or minting.
- **Real child-process `SIGKILL` crash injection** (child syntax checked with
  `node --check`; negative control proves non-emitted checkpoint exits cleanly and
  is not mistaken for a crash; each crash asserts `signal === "SIGKILL"`,
  `status === null`, exit handler **not** run, and exact checkpoint marker
  written):
  - all 5 migration checkpoints × 2 provider models (`blob`, `keystore`), each
    tested for both abort-decision and direct-resume outcomes;
  - `SIGKILL` **during `recover("resume")`** itself at 3 checkpoints × 2 models;
  - **10 consecutive `SIGKILL` crashes with zero clean exits between them**
    (alternating pre-journal `migrate`, `prepared` staging, and `recover` resume
    checkpoints) — plaintext `identityPath` byte-identical after every pre-cutover
    crash, final resume converges with exact keys and exactly 1 keystore entry.
- Operator disaster-recovery runbook via `createIdentityBackup` /
  `verifyIdentityBackup` (#61) and `restoreIdentity` (#62) after catastrophic
  external loss of both `identityPath` and staging, asserting prototype never
  auto-recreates `identityPath` or auto-deletes the journal, and restored staging
  fingerprint equals `journal.publicFingerprint`.
