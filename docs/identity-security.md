# Identity security (design)

**Status: threat model + partially built — machine-local encryption at rest is NOT
default and NOT active.** Stage 1's rotation-safety and portability tooling shipped
in #60–#62 (`--refuse-new-identity` / `EXPECT_ID`, passphrase backup/verify, offline
staging restore). Stage 2's opt-in OS-keyring wrap exists as a **design and an unwired,
fake-provider prototype only** in `docs/identity-at-rest.md` and `src/identityAtRest.js`.
This document records how peerhailer stores a node's identity today, what an attacker
gains by stealing or faking it, and the protections worth building — with an honest
account of what each one does and does *not* stop. The concrete work items live in
`docs/backlog.md` under "Identity persistence + encryption at rest".

## What the identity is

A peerhailer node **is** its Ed25519 identity key (`src/identity.js`). The name is a
label; the key is what signs, and a key either signed something or it did not. The
private key, plus an X25519 **sealing** key beside it, lives at
`<statedir>/identity.json` — JSON, written atomically, `mode 0o600`.

The identity key is the root of every trust decision on the wire:

- **TLS impersonation.** The TLS cert key is a *disposable subkey* the identity
  **vouches** for: the daemon generates a fresh Ed25519 cert key and has the identity
  sign `{k: cert-key, u: until}`, carried as a `subjectAltName` (`src/cert.js`,
  `docs/tls.md`). A peer pins by checking that vouch against the identity key it holds.
  So whoever holds the identity key can mint a vouch for *any* cert key and pass the
  pin — full impersonation at the transport layer. The subkey indirection means an
  OpenSSL bug leaks only a throwaway cert key, but it does nothing to protect the
  identity key *at rest*, which is the crown jewel.
- **Signed directory records.** The identity signs a node's own record — its
  addresses and metadata — so peers accept "find me here" as a claim only the key
  holder could make (`src/peerRecord.js`).
- **Routing.** The origin signs the route manifest and self-record; receipts are
  signed (`src/routeManifest.js`, `src/routeReceipt.js`). Faking the identity forges
  origin attribution across the fabric.
- **Sealing relationship.** The identity anchors which sealing key is "mine," so
  stealing it undermines confidential delivery too.

One stolen file, therefore, is not "a key" — it is the node. Every pin, grant, seal
marker and route attribution other machines hold for it becomes forgeable.

## Current state, and its two gaps

1. **Plaintext at rest.** `identity.json` is unencrypted, protected only by `mode
   600` — and that is weak exactly where it is relied on: on Windows the NTFS ACL is
   inherited, not set by `chmod` (noted in `src/identity.js`'s own header). A file
   people are invited to `cat`, back up, and paste is a poor place for the one secret
   that is the node.
2. **Unflagged silent regeneration (opt-in refusal now exists).** Since #60,
   `loadIdentity` accepts `refuseNewIdentity` and `expectId` (wired to
   `--refuse-new-identity` and `EXPECT_ID` for `hail daemon` and the Puppy launch
   script), which refuse to mint a new identity on ENOENT and fail loudly on a
   fingerprint mismatch. #60 also hardened `loadIdentity` so non-ENOENT read errors,
   malformed JSON, and invalid or mismatched keys throw rather than overwrite, and
   serialized the one-time legacy X25519 sealing-key migration under a non-stealing
   lock. **However, an unflagged `loadIdentity()` / `hail daemon` on a missing file
   (ENOENT) still mints a *brand-new* identity** (with only a stderr log line), so a
   fresh, moved, cleaned, or wrong-`--home` state dir launched without the flags can
   still silently become a *different node* that peers reject with `TLS pin failed`.
   We hit this live before #60: a Puppy node's key rotated `BvXN7…` → `z7R3j…` across
   a rebuild and broke the caller's pin.

Portable passphrase backups (`hail identity backup` / `verify`, #61) and offline
staging restore (`hail identity restore` to a new non-live file, #62) now ship in
`src/identityBackup.js` (`docs/identity-backup.md`). They make a node's key portable
across a rebuild or move, but restore deliberately leaves plaintext at a staging
path and neither backup nor restore encrypts live `identity.json`.

These are one feature, not two: any encryption-at-rest scheme that can *fail to
decrypt* (moved dir, missing keyring entry, locked keystore) must fail **loud**, never
by minting a new identity or falling back to plaintext. Otherwise it trades the
plaintext-secret footgun for the silent-rotation footgun. The machine-local envelope
and migration design (`docs/identity-at-rest.md`) enforces this unconditionally on
its code paths; wiring that loader choice into daemon startup is a separate follow-up.

## Threat model

Enumerate the adversary, and the boundary each one runs into.

| Adversary | What they want | What actually stops them |
| --- | --- | --- |
| **Network MITM** | Impersonate a peer on the wire | The pin/vouch (`docs/tls.md`). *Out of scope here* — already handled, and the reason the at-rest key matters so much. |
| **Offline theft** — a backup, a disk image, a powered-off stolen device | Read `identity.json` later | Encryption at rest (any wrap), or full-disk encryption while powered off. |
| **Other OS users** on a shared box | Read the file / ptrace the daemon | `mode 600` + a **dedicated uid** for the daemon. |
| **Same-uid live process** — malware running as the daemon's own user | Read the decrypted key from memory, or read the plaintext file | The hard case. Neither file mode nor an at-rest passphrase helps once the daemon is running: to sign, the key is decrypted in memory, and a same-uid process can read it (`/proc/pid/mem`, ptrace) or capture the passphrase. Only **process isolation** or a **keystore that signs without exposing the key** helps. |
| **Other apps on Android** | Read Termux's files | Android's per-**app** sandbox already isolates them — a *different* uid per app, enforced by the kernel and SELinux. Strong, and free, *as long as the key stays in Termux's private app data*. |

The uncomfortable row is **same-uid live process**. A passphrase answers *offline*
theft — a narrower threat than the one usually meant by "a malicious process could
fake my identity." Say so plainly rather than let an encrypted file imply a
protection it does not give.

## What each mitigation buys

- **Encryption at rest (passphrase or keystore-wrapped).** Stops offline theft and a
  casual same-uid *file* read (the bytes are ciphertext). Does **not** stop a same-uid
  process reading the running daemon's memory, nor a keylogged passphrase. Real, but
  bounded.
- **Dedicated uid.** Makes `mode 600` mean something: other users can neither read the
  file nor ptrace the process. The cheapest genuine win on a multi-user OS — **and
  unavailable on a non-rooted Android phone** (see below).
- **A keystore that signs without exposing the key** — TPM, Secure Enclave, Android
  Keystore (TEE/StrongBox), or a PKCS#11 token. The private key never becomes
  app-readable bytes; a compromise can *request* signatures while it has access but can
  never exfiltrate the identity, and the key survives a wipe of the box. This is the
  real answer to impersonation. Honest residual: a *live* compromise can still ask it
  to sign during its window — bounding that is a grants / short-lived-credential
  question, separate from protecting the long-term key.

## The Android / Termux case

A non-rooted Termux node is the sharpest instance of the same-uid problem, and worth
spelling out because the usual "dedicated uid" advice does not apply.

- **No separate uids.** Without root you cannot run the daemon under its own user.
  Termux is a single Android app with a single uid (e.g. `u0_a352`), and *every*
  Termux process shares it and the same SELinux domain.
- **The file is the soft target.** `identity.json` sits in Termux's private app data.
  Other **apps** cannot read it — the Android sandbox is a real, kernel-enforced
  boundary between apps. But every **Termux process** can: same uid, same domain, same
  app-data directory. A hostile script you run inside Termux reads the key directly,
  no exploit required.
- **Memory: assume readable.** In principle Yama `ptrace_scope` and SELinux restrict
  cross-process `ptrace`/`/proc/pid/mem` even at the same uid. In practice ptrace works
  *within* Termux (debuggers like `gdb` run there), so treat a same-uid process as able
  to read the daemon's decrypted key in the worst case. **The user's assumption — "if
  it's not rooted we can't have different users, so the memory is readable" — is the
  correct conservative posture.** The file is merely the *easier* target; encrypting it
  does not close the memory path.

What this leaves for a phone:

- **Android Keystore is the right non-exportable-signing fix** — hardware-backed
  (TEE/StrongBox), a non-exportable key never enters app-readable space, and it signs
  on request. Reaching it from Termux Node still has a **bridge gap**, but the
  `termux-api` situation is narrower and more specific than "does not expose the
  keystore": `pkg install termux-api` *does* provide `termux-keystore` (backed by
  `$PREFIX/libexec/termux-api Keystore`), which talks to the Termux:API companion app
  and exposes asymmetric key generation, listing, deletion, public-key export, and
  signing (used via the `tergent` PKCS#11 library). Its documented keys are RSA and
  NIST EC curves (`secp256r1` etc.), **key import is not supported**, it offers **no
  general-purpose symmetric DEK wrap/unwrap CLI** for wrapping arbitrary local DEKs,
  and it requires matching app signatures between Termux and Termux:API plus device
  unlock / `termux-fingerprint` after key user-auth timeouts expire. So it cannot
  today wrap PeerHailer's local DEK bridge-free, nor import an existing Ed25519
  identity for non-exportable Ed25519 signing. Reaching Ed25519 (device/OS-dependent
  in Android Keystore) or symmetric wrapping for arbitrary DEKs takes a native
  companion mechanism — a small helper APK, a JNI/`app_process` shim, or an upstream
  `termux-api` extension — and a non-interactive DEK-unwrap bridge callable by
  Termux's shared uid would still let hostile same-uid Termux code request unwraps.
  Full analysis: `docs/identity-at-rest.md` §7.4.
- **Interim honest posture.** Until a Keystore path exists, a Termux node's practical
  protections are: the Android app sandbox (against other apps), full-disk encryption
  (against powered-off theft), and treating **Termux itself as a trust boundary you
  own** — only run inside it what you would trust with the identity. Optionally
  passphrase-wrap the file: it turns a same-uid *file* read into ciphertext and covers
  offline theft, at the cost of unattended boot (a headless phone daemon cannot type a
  passphrase). It does **not** protect the running key in memory. That trade is the
  operator's to make, stated as such.

## Target posture: encrypted by default, passwordless by default

The design we want, once the pieces exist:

- **Never plaintext by default.** The wrapping key comes from the strongest
  *passwordless* mechanism a platform offers — an OS keystore (macOS Keychain, Windows
  DPAPI, libsecret, Android Keystore), unlocked by the login session. Encrypted at rest
  **and** nothing to remember. This is the actual resolution of "I hate passwords":
  don't build around one.
- **A passphrase is the exception, not the mechanism** — reserved for the portable
  **export/backup** path and for a keystore-less machine where the operator explicitly
  wants at-rest protection.
- **Two conditions keep default-on honest.** (1) It MUST fail *loud* when it cannot
  decrypt and never silently mint a new identity — the same fix as the regeneration
  gap. (2) A headless node cannot default to a typed passphrase (it breaks unattended
  boot), so where there is no keystore, "by default" degrades to a machine-bound wrap
  **labeled as weak** against a same-uid/live process, or plaintext + `600` +
  dedicated-uid with a warning — never *unlabeled* encryption theater. A wrap whose key
  sits readable beside it protects nothing.

## Per-platform recommendation

| Node | At-rest protection | Password? | Notes |
| --- | --- | --- | --- |
| Interactive workstation | OS keychain (login-unlocked), or passphrase via an agent | none / once per boot | Dedicated uid is the cheap immediate win. |
| Headless relay (e.g. Puppy) | TPM, or FDE + dedicated uid | none, or one at boot via an agent | No interactive prompt at boot; lean on hardware or isolation. |
| **Android / Termux (non-rooted)** | Android Keystore non-exportable signing via native bridge *(feasibility-gated)*; interim: app-sandbox + FBE + `--refuse-new-identity`/`EXPECT_ID` | none for bridge-free baseline | **No separate uid possible**; same-uid Termux processes can read the key file and memory in the worst case. `termux-keystore`/`tergent` covers NIST-EC/RSA signing only (no import, no symmetric DEK wrap bridge). |
| Portable backup / moving a node | passphrase-wrapped export | one, rarely | The one place a remembered password earns its keep. |

## Staging (respecting zero-runtime-dep)

Real keyring integration means shelling out to platform CLIs (`security`,
`secret-tool`, DPAPI via PowerShell, an Android keystore helper) rather than adding an
npm dependency — per platform. So default-on is the end state, not the first step.

1. **Stage 1 — partially shipped (#60–#62):** `--refuse-new-identity` and `EXPECT_ID`
   (opt-in, not default-on for unflagged loads) plus identity **export/backup/verify**
   (#61) and **offline staging restore** (#62) are merged. Dedicated-uid guidance and
   hardening default launch scripts to pass the refusal flags remain operational
   practice; unflagged `loadIdentity` still generates on first use for compatibility.
2. **Stage 2 — design + isolated prototype only (`docs/identity-at-rest.md`):**
   machine-local envelope (`peerhailer-identity-at-rest` v1, AES-256-GCM under fresh
   DEK+IV per seal, provider-wrapped DEK) wrapping **both** Ed25519 and X25519 keys
   atomically, with an explicit journal + verify + atomic-rename cutover migration
   and explicit `abort`/`resume` recovery. Prototype is **unwired** and uses fake
   providers. Recommended separate follow-ups: first real backend (Windows per-user
   DPAPI) and smallest explicit offline migration CLI + startup dispatch.
3. **Stage 3 (future, not started):** make encryption the default with passwordless
   OS-provider unlock and the honest headless fallback above.

## Open questions

- ~~Does the X25519 sealing key share the wrap, or get its own?~~ **Answered in design
  (`docs/identity-at-rest.md` §2): one atomic wrap of all four fields under one DEK —
  avoids split-key/rollback skew, and daemon already holds both keys in one process.**
- ~~Migration for existing plaintext `identity.json` — silent upgrade on next start,
  or an explicit `hail identity encrypt`?~~ **Answered in design: explicit operator-run
  offline cutover (daemon stopped) via stage/verify + atomic `renameSync`, never silent
  upgrade on daemon start and never `unlink` (avoids an ENOENT mint window).** Remaining
  CLI flag names and startup dispatch details are listed in `docs/identity-at-rest.md` §9.
- An ssh-agent-style holder for keystore-less interactive nodes (type once per boot)?
  Still open; deferred out of the prototype. Local passphrase-at-startup wrap vs TPM2 /
  dedicated-uid+FDE on headless nodes is open decision #4 in `docs/identity-at-rest.md`.
- The Termux → Android Keystore bridge: helper APK vs. JNI shim vs. upstream
  `termux-api` extension — still open and feasibility-gated, with sharper threat
  questions now documented (DEK-unwrap oracle for shared uid vs non-exportable signing;
  device/OS Ed25519 support; user-auth timeouts). See `docs/identity-at-rest.md` §7.4 and §9.

## Non-goals

- Network-layer impersonation — handled by the pin/vouch (`docs/tls.md`).
- Protecting a *live, already-compromised* host from being asked to sign during the
  compromise window — a grants / short-lived-credential concern, not an at-rest one.
- Hand-rolled cryptography — any wrap must use vetted primitives from Node's `crypto`
  (AES-256-GCM and scrypt, as already used in `src/sealing.js` and `src/identityBackup.js`,
  plus reviewed key formats), never an invented cipher or nonce/DEK reuse scheme.

## Prior art in-repo

- `src/identity.js` — `loadIdentity` / `saveIdentity` / `defaultIdentityPath`, opt-in
  `refuseNewIdentity` / `expectId` (#60), `validateCompleteIdentity`, bounded offline
  reads, non-stealing migration lock, unflagged ENOENT generation, `mode 600` caveat.
- `src/identityBackup.js`, `src/identityBackupCli.js`, `docs/identity-backup.md` —
  shipped #61 portable passphrase backups/verify and #62 staging-only restore.
- `docs/identity-at-rest.md`, `src/identityAtRest.js` — machine-local at-rest design
  and **unwired** fake-provider-tested prototype (not imported by daemon or CLI).
- `src/cert.js`, `docs/tls.md` — the vouch/subkey model the identity anchors.
- `src/gate.js` — `hashPassword` and the session model, the closest existing password
  UX to borrow from.
- `docs/backlog.md` — the tracked work items and their sequencing.
