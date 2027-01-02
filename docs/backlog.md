# Backlog

A triaged list of known issues and follow-ups, with a plan to work through them. Built from
several review passes (Kimi, Sol, Fable 5) over the sealing and UI work, plus feature work
deliberately deferred, and refined by a Sol review of this plan itself. Kept here so the
roadmap is shared, not scattered across PR threads.

**Status:** `TODO` · `IN PROGRESS` · `DONE (#PR)`. Source tags: `[fable]` `[sol]` `[kimi]`
= who surfaced it; `[deferred]` = a feature follow-up we chose to postpone.

## Done

- **DONE (#22)** — `[sol]` UI async-staleness: stale download status, upload generation/ABA,
  chat-send ABA, compose in-flight-stop repaint. Tied every async op to the state that started it.
- **DONE (#23)** — `[fable]` Malformed request-target crashed the daemon (`new URL` above the
  handler's `try`) — an unauthenticated remote crash. Moved inside the try; regression test.
- **DONE (#24)** — `[kimi]` Profile fail-open **security core**: `resolveProfile` now fails
  closed (named-but-missing → `unknown`, absence → default `trusted`); assignment validated at
  the CLI/API/`hail trust` door via `isAssignableProfile`; removal copy corrected. The honesty
  layer is the follow-up below.

---

## Phase 1 — security & robustness (do first)

- **DONE (across #24/#26/#28 + CLI-visibility PR)** — `[kimi/sol]` **Profile fail-closed: honesty
  layer** (follow-up to #24). Delivered by *surfacing*, which is what keeps fail-closed from reading
  as a network fault:
  - **Removal semantics:** `hail profiles remove` refuses while the profile is still assigned (lists
    holders), `--force` demotes to `unknown` (never `trusted`), `--reassign <name>` moves them. ✓
  - **Surface a parked peer:** `profileStatus` carries `parked` + the "assigned 'X' no longer exists"
    reason, rendered in `hail peers`, the page, and a `[daemon]` startup warning. ✓ (The CLI's markers
    were false for *external* plugin profiles until the CLI-visibility PR below — now fixed.)
  - **Startup warning** for state files naming a missing profile: the daemon logs parked peers at
    boot. ✓
  - **Validate at the library boundary (`directory.admit`):** deliberately **not** done as a *refusal*
    — admit's contract is park-don't-refuse (it can't know the plugin-suggested set at construction,
    and refusing would break replay/reload of a record naming a since-removed profile), and
    `createDirectory` takes no log to warn through. The "must not *silently* store" goal is met by the
    parked surfacing above (it is never silent). A boundary *warning* (not refusal) would need a log
    threaded through `createDirectory` — deferred as low value given the surfacing already lands
    everywhere a reader looks.
  - Note: this reverses a documented availability choice — missing profiles used to preserve
    connectivity; they now revoke capabilities, **visibly**.
- **DONE** — `[kimi, from #26 review]` **CLI parked markers were false for external plugin
  profiles.** The CLI never loaded plugins, so its resolvable set was built-ins + stored custom; a
  peer on an *external* plugin's suggested profile falsely read `⚠ parked` in `hail peers` and its
  `--profile`/`--reassign` were falsely refused (bundled plugins add only built-ins, so no false
  marker there). Fixed: `bin/hail.js` gains a memoised `resolvableProfiles()` that loads the
  configured external plugins (like `hail plugins` does) and folds their suggestions in; used by
  `hail peers` (via `useProfiles`) and the `add`/`trust`/`profiles --reassign` assignability checks.
  `loadPlugins([])` is instant, so a config with no external plugins pays nothing; fail-closed intact
  (a genuinely-unknown profile is still refused/parked). Test in `test/cli.test.mjs` with a fixture
  plugin.
- **DONE (#28)** — `[kimi, from #26 review; extended per fable]` **A profile removal/rename
  never reached a running daemon.** `adopt()` refreshed admitted/candidates/blocklist/trust but
  not `profileSet`. Fixed: `applyChange` re-applies the **merged** (built-ins + plugin-suggested
  + stored) set via `useProfiles` after `adopt`. A Fable confirm caught two divergences the
  one-liner left, both closed here: (A) `applyChange` collected from the *startup* plugin list
  while `rebuild` used a fresh one — the closure's plugin list is now a `let` rebound on reload,
  so the merge uses the current set; (B) the server kept a *separate* `profiles` copy feeding
  `/api/profiles` and page assignment-validation, which lagged resolution — the server now reads
  the profile set from the directory (single source, `directory.currentProfiles()`), so the
  page's offered/accepted set tracks resolution. Note: this is a down-payment on the
  `buildRuntime` extraction (Phase 4), which should absorb the whole plugin+profile build so the
  three sites can't diverge again. Tests: adopt-leaves-profileSet contract, and page
  listing/validation track the live set.
<!-- CLI parked-marker visibility: DONE — folded into the "Profile fail-closed: honesty layer" entry
     above (resolvableProfiles() in bin/hail.js loads external plugins so the CLI resolves the daemon's set). -->

- **CHECKLIST (release-gated, no code now)** — `[kimi]` **Renamed-built-in migration map.** The
  interim measure is shipped: the daemon logs parked peers at boot, so a record naming a missing
  profile is surfaced, not silent. Nothing to build until a built-in is actually renamed — building a
  map speculatively is YAGNI. **Release checklist:** any release that renames a built-in profile must
  ship a one-line `old → new` migration map applied on load, or every record holding the old name
  parks at upgrade.
- **DONE (#27)** — `[sol]` **Resource lifecycle.** `close()` never called plugin `stop()`,
  orphaning `shell`/`service`/`tunnel` child processes and tunnels on shutdown. Fixed:
  `close()` stops listeners first, then plugins (`Promise.allSettled`, best-effort), then
  composer/mounts; `reload()` builds the replacement routes into a temporary, swaps
  synchronously, then tears down the replaced plugins fire-and-forget (`allSettled`). Note
  from implementation: `collectRoutes` degrades gracefully (logs-and-skips, never throws) and
  `reload` is synchronous, so the reload restaging is defensive hardening — the definite bug
  was `close()`. Tests: close stops plugins, a throwing stop() doesn't block the rest, reload
  swaps and stops the old set.
- **DONE** — `[fable, moved from Phase 2; refined by kimi + sol]` **Blocking a candidate ignores its
  key** — a security *bypass* (a gossiped-key candidate blocked by name renames back in), so Phase 1.
  The first cut (`recordFor` → `block`, key-first on any resolved key) was reviewed and *rejected*: a
  candidate's key is **hearsay** (a gossiper's `name → key` claim, unverified), so key-blocking it on
  a bare `block N` could silently deny an innocent third party who holds that key while the real peer
  renames free — *and* the confirmation message asserted a binding nobody verified. **Revised rule
  (supersedes the old "never dual-record"): never key-block hearsay implicitly.** New
  `directory.blockPeer(name, {includeKey})`: an *admitted* (verified) key blocks key-first, name
  reusable; a *candidate* blocks by **name** by default and only also blocks its reported key on an
  explicit `--include-key` / `includeKey:true`, disclosing the fingerprint + `heardFrom` provenance;
  an unknown name blocks by name. Returns a `BlockOutcome` the CLI and `/api/block` render honestly.
  Low-level `directory.block(peer)` kept for callers holding a key they already trust (grants, admitted
  records). Reversibility: added `directory.unblockKey(pemOrFingerprint)` + `hail unblock --key <..>`
  for a key that outlived its record (candidate blocked then forgotten). Tests in
  `test/blockCandidate.test.mjs`. Deferred follow-up: a web-UI affordance for the `--include-key`
  confirm (the UI block button correctly does the safe name-only default today).
- **DONE** — `[fable]` `reconcilePersist` marked `trust` (and any default-materialised key: an empty
  `blocklist`, `candidates`) as changed on the first load of a legacy state file, because the baseline
  was the *raw* stored file while `current` came through the constructor-materialised snapshot — so a
  pure default filled in by the constructor read as an edit and clobbered a concurrent writer's real
  edit to that key. **Fixed** by building the baseline the same way `current` is built: new exported
  `directory.reconcileBaseline(stored, snapshot)` takes the directory-managed keys through the startup
  snapshot on both sides, so materialisation is a no-op and only a real edit is written. `self` is the
  deliberate exception (kept raw) so identity stamping is still persisted on first sight — verified a
  brand-new machine still saves its identity and a legacy file gains no spurious `trust` key.
  Regression tests in `test/sealPersistence.test.mjs` (incl. an assertion documenting the pre-fix clobber).

## Phase 2 — correctness

- **DONE** — `[fable]` **`adopt()` ignores `state.self`**, so `hail name` + reload kept signing the
  old name. Fixed: `adopt` now `Object.assign(self, makePeerRecord(state.self), {publicKey, sealPublicKey})`
  — adopting the renamed name/addresses while the running daemon's signing + sealing public keys win
  over any persisted copy. `self` is mutated **in place** (not reassigned), avoiding the reference
  trap: it is handed out by reference via `api.self` and `snapshot().self`, so a new object would
  strand every existing reader on the old name. Regression tests in `test/directory.test.mjs` (rename
  adopted, identity keys preserved, same object reference, and no-self leaves self untouched).
- **DONE (#29, via buildRuntime)** — `[fable]` Reload rebuilt the command plugin without its
  history settings. `buildRuntime` now reads `maxHistory`/`historyMs` from the supplied
  `state.history`, so a reload preserves the operator's audit limits.
- **DONE** — `[sol, split from #12]` **Atomic validate-before-adopt.** `adopt()` cleared the live
  `admitted`/`candidates` maps *before* building the incoming records, so a malformed reload (a
  non-iterable `admitted`, a record that won't build) left the daemon serving an emptied directory.
  Fixed: normalise everything (admitted, candidates, blocklist, self) into locals first — the throw
  now happens before anything live is touched — then apply in a tail section that cannot throw, so the
  directory moves between consistent states atomically. Regression test in `test/directory.test.mjs`
  (a malformed adopt leaves admitted peers, the blocklist, and self intact). (The general
  immutable-read-views part remains Phase 4.)

## Phase 3 — UX (separate concerns — not one "UI batch")

- **DONE** — `[fable]` **New incoming conversations never appear in the chat UI.** The 4s poll only
  called `chOpen()` (the open thread's messages), never rebuilding the peer `<option>` list, so a peer
  who messaged first never showed in the dropdown. Fixed: the poll now runs `chPoll()`, which rebuilds
  the list from `/api/chat/state` and writes it **only when it changed** (`html !== chLastOpts`) **and**
  the selector isn't the focused element — so an open dropdown / mid-choice selection is never churned
  (same guard as the peer table). Selection preserved; the open thread still refreshes each tick.
  Option-building extracted to `chOptions`/`chApplyOptions` (shared by `chLoad`). Served-page guard in
  `test/ui.test.mjs`; visual pass deferred. `ui.js`.
- **DONE** — `[fable]` **`api()` discards the server's error message** — the 409 sealing explanations
  and "a name is required" were unreachable; `api()` threw a bare `HTTP <n>`. Fixed: `api()` now reads
  the body and throws `data.error ?? "HTTP <n>"`, mirroring `cxPost` (the server sends `{error}` on 20
  error paths). Guarded in `test/ui.test.mjs` at the served-page level (browser fetch/DOM code can't be
  unit-executed here). `ui.js`.
- **DONE** — `[fable]` `refresh()` replaced `#peers` innerHTML every 5s, closing a profile `<select>`
  open mid-choice. Fixed: guard the `#peers` repaint with `!peersEl.contains(document.activeElement)`,
  evaluated immediately before the write (after the async fetch), so the 5s refresh yields to an
  in-progress interaction. Clock, candidates, and error still update. Served-page guard in
  `test/ui.test.mjs`; visual pass deferred. `ui.js`.
- **DONE** — `[fable]` `/api/chat/send` didn't pre-check `MAX_MESSAGE`; an oversized non-UI send
  round-tripped and came back as a concealed generic 502. Fixed: the route now imports the receiver's
  `MAX_MESSAGE` and rejects `text.length > MAX_MESSAGE` locally with a 400 naming the limit (same `>`
  boundary as the peer, so parity is exact). Test in `test/chatSealed.test.mjs` (400-with-limit, not a
  502 round-trip; the boundary length itself passes). `server.js`.

## Phase 4 — structural refactors (larger; each its own PR)

- **DONE (#29)** — `[sol, extended by kimi]` **One `buildRuntime(state)`** for startup and reload.
  Extracted to `src/runtime.js` (testable): builds `{plugins, profiles}` from state, one canonical
  plugin order, command-history from `state.history`, `mergeProfiles` shared with `applyChange`.
  `rebuild()` is pure; `onReload` commits after `daemon.reload` accepts and **re-derives profiles
  from a fresh state read at commit** (closes a fail-open race Kimi found where a profile removed
  during the async build would resurrect). Removes the plugin-order + history + profile-copy drift.
  Follow-ups: (a) **fingerprint-keep** — reload preserves plugin instances whose config is unchanged,
  so a `tunnels add` reload doesn't wipe the chat replay-guard nonce cache or command history
  (Kimi's Q5; the reload now *logs* that reset in the meantime); (b) the CLI's profile set still
  lacks *external* plugin suggestions (bundled ones are all built-ins, so no false parked marker
  today) — the deferred CLI-visibility item.
- **DONE** — `[sol]` **Typed request errors — scope-sensitive.** Added `readJson(request)` throwing
  typed `RequestTooLarge` / `MalformedRequest`, replacing the ~13 inline
  `JSON.parse((await readBody) || "{}")` sites. Mapped **by scope** in the handler's outer catch:
  control API → **400** malformed / **413** oversize / **500** unexpected (a loopback management
  surface — a script/page deserves a status it can act on, not a blank 404); hail scope → concealed
  (`nothingHere`) as before. **Plugin routes conceal on either listener** (their body-read is wrapped
  to `nothingHere` inline), preserving the deliberate route/refusal concealment. `readBody` also gained
  a `content-length` pre-check so an over-declared body is refused *and answered* (413) rather than the
  socket being destroyed; the streaming guard still drops an under-declared flood. Tests in
  `test/malformedRequest.test.mjs` (control 400 + 413, hail plugin-route concealment). `server.js`.
- **DONE** — `[sol]` **CLI arg parsing** — the
  local typed parser (`docs/cli-arg-parsing.md` Candidate A) is built in `src/cliArgs.js` (typed +
  tested, out of the un-checked `bin/`): per-leaf schemas with `boolean`/`string`/`optional` kinds,
  `--` pass-through, unknown-option rejection, and positional-arity checks. Proven against the
  contract-matrix points in `test/cliArgs.test.mjs`. **Every `hail` command is now schemed** (2026-09-06):
  block, unblock, add, daemon, commands, profiles, route, seal, rotate, trust, gate, walk, shells,
  services, shares, tunnels, files, forget, id, name, peers, plugins, shell, tunnel, status. (`chat`/
  `compose` from the old list are not CLI commands — `chat` is a `daemon --chat` flag, `compose` has
  no CLI entry.) The lenient fallback stays for any *future* unschemed command. One intentional
  behavior change: a `shell`/`tunnel` send/exec payload carrying its own `--double-dash` flag must now
  come after `--` (previously the lenient parser silently dropped such flags from the payload).
  **Point 14 (2026-09-06):** `hail <cmd> --help` now prints a synopsis generated from the same schema
  the parser enforces (`helpFor()` in `src/cliArgs.js`), so it cannot drift; a bare `hail --help`
  still shows the curated overview. It is a shape, not prose (schemas carry no descriptions). Only
  optional future robustness remains: the Commander/Babashka dev-only differential+fuzz oracle
  (RFC "Future work"). Survey below:
- **DESIGN** — `[sol]` **CLI arg parsing** — surveyed in `docs/cli-arg-parsing.md`. The audit found
  several real bugs: booleans can consume positionals, forwarded flags disappear (there is no `--`
  terminator), unknown flags are ignored, and missing string values behave inconsistently. The
  documented `--debug [minutes]` is genuinely boolean-or-valued, which `node:util.parseArgs` cannot
  express directly. The revised design compares a local typed parser, stdlib, Commander,
  Lisp-origin `@babashka/cli`, CAC, Yargs, and Citty. Any runtime package would reverse the documented
  source-clone/no-`npm install` deployment promise unless vendored or bundled. If that policy changes,
  Commander 14 and `@babashka/cli` are the two package finalists and should face the same contract
  proof before handlers change; otherwise use a local typed schema. `bin/hail.js`.
- **DONE** — `[sol, split from #12]` **Immutable read views** — `get`/`getByKey`/`listAdmitted`/
  `listCandidates`/`holdersOf`/`snapshot`/`currentProfiles` handed out live records, so a caller
  mutating one (e.g. `record.addresses.push(...)`) corrupted directory state behind `commit`'s back
  (no revision bump). Fixed with a `readView(value)` = `deepFreeze(structuredClone(value))` applied to
  each getter: a deep clone (the nested `addresses`/`conflicts` arrays are copied, not shared) that is
  also deeply frozen, so a stray mutation is *loud* (throws in strict mode) rather than silently lost.
  `deepFreeze` only ever touches a fresh clone — never a live record, which `commit` still mutates.
  `mergeByRevision` is pure, so a frozen snapshot flows through the persist path untouched; the whole
  suite passed unchanged, confirming no consumer mutated a read view. `trust()`/`setTrust()` (a Fable
  follow-up — their `{...trust}` left `settings` live) now return read views too. Test in
  `test/directory.test.mjs`. (Mutator returns like `admit`'s are out of scope — the item is read
  getters.) `directory.js`.

## Phase 5 — deferred feature work

- **DONE (per-session; durable is a follow-up)** — `[kimi/sol, deferred]` **Sealing: receiver-side
  downgrade refusal.** A receiver accepted cleartext even from a peer it had received *sealed* messages
  from — a silent confidentiality downgrade, the missing receiver half of the sender's already-closed
  door. Fixed in `chatPlugin.js`: a per-instance `sealedFrom` set records the keys of peers that have
  sent a validated sealed message; a later cleartext from such a peer is refused (`REFUSE`, "no
  downgrade"), while an unrelated peer's cleartext and the peer's own continued sealing are unaffected.
  Kept in the plugin instance, in the same spirit as its nonce cache (a reload resets it and the next
  sealed message re-establishes it; the hail layer authenticates every caller regardless), so it is a
  **per-session** ratchet. Kimi (PR #49) approved and confirmed the arming is post-validation and the
  keying fail-closed. **Follow-up — durable marker: DEFERRED after a Sol design review** (see
  `docs/durable-seal-ratchet.md`). Verdict: do not build as proposed — the correctness cost
  (cross-process merge semantics, failure ordering, identity-rotation policy, an override state
  machine, mixed-version behaviour) presently outweighs closing a small operator-only restart window.
  Sol found real gaps the corrected design records: the persist seam must be a **caller-bound host
  capability applied before the message's side effects and failing the request on persist error** (not
  a post-return result directive, which arms too late); a revision-based `sealCleartextOk` **override
  is unsound** (a stale writer resurrects it past an operator clear — needs a field-level register, or
  no persistent override); the first draft's **lost-keypair recovery premise was wrong** (a peer needs
  only *our* sealing key + its Ed25519 identity to seal *to us*); and the receiver floor should
  **reset on identity rotation** (keyed by signing key), unlike the sender-side `sealRequired`.
  Revisit when routing adds a second seal consumer, and build **one general origin-keyed durable
  seal-observation seam** then. The `requireSealFrom` OR-floor design itself is sound and kept for that
  day. Tests for the shipped per-session ratchet in `test/chatSealed.test.mjs`. Relayed caveat
  (key on the in-payload origin, never `caller`) remains a hard requirement — see the NOTE in
  `chatPlugin.js`.
- **IN PROGRESS (M1 implementation complete on `routing-m1-wrapper`, awaiting PR —
  `docs/routing-security-roadmap.md`)** — `[sol/kimi/fable, deferred]`
  **Routing replay + authentication.** M0 done (#52: `child.id` propagates so the destination dedup
  catches accidental double-delivery; doc honesty corrected). **M1 primitive landed:** `src/routeManifest.js`
  — the origin-signed route manifest (fixed-order-array canonicalisation, key ids = SHA-256 of SPKI DER,
  strict field validation, origin-binding on verify), tested (#53). **M1 replay guard landed:**
  `src/routeReplayGuard.js` — the destination-side discipline over an already-verified manifest
  (time-window with skew + max-validity, `(origin,messageId,blockIndex)` dedup, fail-closed at
  capacity, per-origin ceiling, expired-sweep), a stated per-process/session guard (not restart-safe,
  per Sol), tested. **M1 integration + engine wiring complete on `routing-m1-wrapper`:**
  `src/routedMessage.js` — `wrapRoutedMessage` (build+sign the manifest at send, attach the origin's
  signed self-record, carry the body as digested bytes) and `openRoutedMessage` (the destination's
  fail-closed gates in order: cheap shape/size/destination → verify record + manifest → authorize
  authenticated origin → non-reserving replay/time preflight → strict payload validation → reserve),
  with canonical encodings, strict UTF-8/finite JSON, Ed25519/keypair enforcement, and a 700 kB body
  / 950 kB total-wrapper ceiling. `routePlugin` now wraps at host `send`, opens only at destination, exposes only a secure
  router facade, generates 128-bit IDs, and forces the unsigned outer M0 id to null so its pre-open
  cache cannot be poisoned. The daemon injects one replay guard across config reloads; a process
  restart remains the stated boundary. Live A→B→D and adversarial integration tests cover opaque
  relay, authenticated-origin attribution, outer-origin spoofing, outer-id poisoning/reminting,
  legacy refusal, self-send, reload persistence, concurrent replay, the full wire-size boundary,
  and multi-hop refusal propagation. Final adversarial review also added global/per-caller in-flight
  search ceilings and fail-closed accounting for untrusted downstream `spent`; the threaded response
  remains explicitly unauthenticated. **M1 MERGED (#55, `2a66485`).** **M2 (Tier-1 key discovery)
  implemented on `routing-m2-tier1`, awaiting broad review:** `src/routedKeyStore.js` — a session,
  identity-key-indexed store for record-carried sealing keys, quarantined from Tier-0's persisted
  model; `observe` stores a key only if the record is self-signed AND its identity hashes to the
  routing target AND it carries a sealing key; two differing keys → sticky conflict (survives
  eviction), never a selection. `routePlugin` wiring: the destination piggybacks a **key-only** signed
  record (no addresses — F2F reachability) on delivery responses; the origin observes it on `send`;
  read side `router.routedSealKey/State/Detail`. One store per daemon (survives reload). Live A→B→D
  proves an origin learns a destination's key without walking to it; Fable confirms folded (plain-object
  attach guard, key-only record, no manipulable age surface). **Next in M2/M3:** M3b (seal the routed
  payload to a Tier-0 or opted-in Tier-1 key; manifest stays outside the seal) which also activates the
  destination confidentiality floor (`requireSealedRouting`), and M3a (authenticated-origin observation
  seam). **M2 MERGED (#56, `8a842a2`).** **M3b + confidential-by-default hardening implemented on
  `routing-m3b-sealed` (`ec5bbb1`), Sol-reviewed twice + Fable-confirmed:** sealed routed payload; sends
  are confidential by default (no usable key → refuse, never cleartext; `public` opt-out for a data-free
  discovery probe); discovered Tier-1 keys are pending until per-key operator approval; Tier-0 posture
  aggregated by canonical identity key; Tier-1 invalidated synchronously from `adopt` on any Tier-0
  event (walk/accept/rotate/forget, including a peer that disappears); reload is atomic (adopt before
  swap), single-snapshot, generation-fenced + serialized, and SIGHUP-reloadable headless; the resolver
  fails closed on incoherent state. All of Sol's re-review highs #2/#3/#4 + the mediums closed.
- **CONFIDENTIALITY CORE FIXED + non-security residual CLOSED — `[sol]` directory multi-writer merge is
  now causal per field.** `mergeByRevision` picked the higher per-record `rev`, but `rev` is a local
  monotone counter, not a causal clock: a process that loaded a stale snapshot and made several mutations
  outranked another process's newer one-step rotation, restoring a **retired identity/sealing key**, and
  could clobber a concurrent non-security edit. Both fixed. Each record is reconciled through `mergeRecord`
  using the writer's baseline as the causal common ancestor: it classifies each side by whether its `rev`
  moved past the fork point, and on true concurrency (both moved) merges *per field*. Security fields keep
  the High-1 guard — whichever side rotated carries the identity+seal unit regardless of `rev`; a
  same-identity seal is a fail-closed 3-way merge (`mergeSecurityUnit`). Non-security fields go through a
  per-field 3-way content diff against the baseline (`mergeFields`): only-one-side-changed keeps that side
  (so a stale higher-`rev` writer no longer clobbers a concurrent edit it never made), both-changed-equal →
  disk, both-changed-different → the per-field rule (lastSeen/v max; addresses/conflicts union; the
  elevation triple as a unit, disk wins; note/anything-else → the committed disk side). The last
  `rev`-fallback is closed: **two concurrent rotations to *different* identities fail closed** to the disk
  identity (first committed under the lock), seal cleared to reverify, the losing key surfaced in
  `conflicts`. No `vc` field, `writer` role, or clock helpers were needed — under the single write lock a
  bounded vector clock is information-equivalent to `rev` + baseline. **Deferred (designed, not built):** a
  per-record vector clock, which would matter only for an *ancestor-less* merge — two state dirs syncing,
  or a phone and a laptop exchanging local directory state with no shared baseline. The on-disk record can
  gain a `vc` keyed-by-writer object later without a format change.
- **TODO** — `[deferred]` **Routing Stage 1.5 — what's left is chunking + route caching.** The
  sealing half this item used to list is **done**: identity-key-indexed sealing-key discovery for
  routed destinations (M2 Tier-1), end-to-end sealed payload and sealed response (M3b, #3), and
  origin authenticated from the signed manifest rather than the direct-chat `from === caller`
  binding (M1). Remaining (`docs/routing-security-roadmap.md` calls it M4): chunk a payload so the
  first block doubles as the route probe, cache the working path and source-route blocks 2…N
  down it (TTL, invalidate on any hop failure, hard per-message re-discovery cap), and bounded
  reassembly (total-block count capped and verified from block 1, receive window, timeout,
  per-sender and global in-flight caps). Until then a routed body is capped at 700 kB and every
  send pays a full route search. See `docs/routing.md` "Stage 1.5".
- **IN PROGRESS** — **Identity persistence + encryption at rest** (Stage 1 tooling shipped in #60–#62;
  Stage 2 design + unwired prototype in progress; nothing active by default). Live keys live at
  `<statedir>/identity.json`, **plaintext (mode 600)** by default, and an **unflagged `loadIdentity`
  still generates on ENOENT**. What #60–#62 already delivered on `main`:
  - **DONE (#60) — fail-closed persistence + opt-in loud ENOENT refusal:** strict single-SPKI PEM /
    canonical DER / pair-match validation (`validateCompleteIdentity`), non-ENOENT read and malformed
    file errors throw rather than overwrite, legacy 2-key identities gain X25519 once under a
    non-stealing migration lock, and `refuseNewIdentity` (`--refuse-new-identity`) plus `expectId`
    (`EXPECT_ID`) refuse to mint a replacement identity or accept an unexpected fingerprint. Default
    unflagged `loadIdentity()` still generates on first-use ENOENT for compatibility — not changed.
  - **DONE (#61) — portable encrypted backup + verify:** `hail identity backup <output>` and
    `hail identity verify <archive>` (`peerhailer-identity-backup` v1, scrypt + AES-256-GCM with
    AAD-bound KDF/cipher params, strict base64/size/work bounds, uniform auth failure, hidden-PTY or
    bounded stdin passphrase never on argv, bounded non-blocking regular-file reads, `0600` temp +
    fsync + hard-link no-overwrite publication). Portable across machines by passphrase — not live
    at-rest encryption. Docs: `docs/identity-backup.md`.
  - **DONE (#62) — offline restore to staging:** `hail identity restore <archive> <output>` restores
    a verified #61 archive to a new plaintext staging path only. Strict destination policy (trailing
    separator rejected before archive verify/open, reserved `identity.json` aliases and live state /
    default state / identity / sidecar derivation dirs refused via canonical realpath + lexical
    checks, canonical parent + basename publication) never installs or overwrites a live identity.
  - **Remaining part (a) gap:** unflagged bare `hail daemon` / `loadIdentity` on a missing state dir
    still mints a new identity unless operator passes `--refuse-new-identity` or `EXPECT_ID` (historical
    Puppy rotation `BvXN7…` → `z7R3j…` broke `TLS pin failed` pins). Changing that default or shipping
    hardened default launch scripts is a separate compatibility decision; encrypted-at-rest paths must
    never call `loadIdentity` and must never mint on ENOENT or fall back to plaintext.
  - **Part (b) — Stage 2 opt-in machine-local encryption at rest: IN PROGRESS (design + isolated
    prototype only).** Envelope format `peerhailer-identity-at-rest` v1 wraps **both** Ed25519 and
    X25519 keys in one atomic payload under one fresh 32-byte DEK and fresh 12-byte IV per seal
    (AES-256-GCM, AAD binds format/version/provider id/canonical `keyRef`/cipher/IV — fresh DEK per seal
    means no DEK reuse and no nonce counters). Provider contract supports `blob` (self-contained
    wrapped DEK, DPAPI-style, no external entries) and `keystore` (non-secret locator to OS keychain
    item) archetypes. Explicit offline migration stages and verifies ciphertext, journals `prepared` →
    `verified` (no private keys in journal), and cuts over via one atomic `renameSync` so `identityPath`
    never passes through ENOENT; `recover` requires explicit `"abort"` (only if `identityPath` still
    exact source plaintext) or `"resume"`, refuses missing/conflicting state without writing, and never
    removes a live `keyRef`. Prototype (`src/identityAtRest.js`, `test/fakeIdentityKeyProvider.mjs`,
    `test/identityAtRest.test.mjs`) is **not imported by daemon, `identity.js`, CLI, or `index.js`** and
    uses synthetic identities and fake providers only. Full design, migration state table, per-platform
    assessments, and open decisions: **`docs/identity-at-rest.md`**.
  - **Threat-model honesty (unchanged and non-negotiable):** an OS-keyring or passphrase wrap protects
    offline theft and casual file reads — **not** a live same-user process reading daemon memory,
    keylogging, or (for a non-interactive DEK-unwrap oracle in the same user context) requesting
    unprotect itself. Only a **dedicated uid** (process/uid isolation) or a **non-exportable signing
    keystore** (which stops key exfiltration, though live compromise can still request signatures in its
    window — bounded by grants/short-lived credentials separately) addresses the stronger threat. Where
    no real keystore exists, never do unlabeled encryption theater (`machine-id` or a key file beside
    ciphertext is explicitly rejected): label any weak wrap honestly or use FDE + dedicated uid +
    `--refuse-new-identity`/`EXPECT_ID`.
  - **Sequencing follow-ups (separate PRs, each needing review and John's approval):**
    1. First real backend — recommended **Windows per-user DPAPI** via inbox `powershell.exe` static
       script with `Add-Type` `crypt32.dll` P/Invoke, DEK only on stdin pipe (never argv/env), timeouts
       + bounded output, injected command runner for `ubuntu-latest` CI unit tests + real-Windows smoke
       receipts. (macOS Keychain stdin-fed JXA bridge is close second; see `docs/identity-at-rest.md` §7.)
    2. Smallest explicit offline migration CLI (`at-rest-migrate` / `at-rest-recover` / `at-rest-status`
       style commands, daemon stopped, mandatory pre-migration #61 backup verified against source digest
       and `--expect-id` check) + strict startup dispatch for `AT_REST_FORMAT` envelopes and journal
       refusal before `loadIdentity`, leaving plaintext/unflagged loading unchanged.
    3. Stage 3 (encrypted by default, passwordless via login-unlocked OS keystore) stays future, after
       real backends and migration/recovery paths are reviewed and proven.
  Open decisions (tracked in `docs/identity-at-rest.md` §9): first OS priority (DPAPI vs macOS Keychain)
  and whether to add a real-OS CI lane, startup provider-selection UX, strict journal refusal on daemon
  start vs narrow auto-resume, whether a keystore-less local passphrase wrap is needed at all, legacy
  2-key migration order, mandatory `--backup` verification, old plaintext media/snapshot remnants,
  non-stealing daemon cutover lock, Termux bridge target (non-interactive DEK unwrap vs non-exportable
  signing given shared Termux uid and device-dependent Keystore Ed25519 support), and keeping hardware
  signing as a separate milestone. Relates to identity-rotation policy under Phase 4 directory merge.
  Threat model: `docs/identity-security.md`; portable backups: `docs/identity-backup.md`.

## Minor / taste (batch opportunistically)

- **TODO** — `[live test]` **A peer admitted under a different name than it calls itself is
  silently dropped.** `identify` looks a caller up by the name it *claims* (`directory.get(claim.name)`,
  `src/server.js`), and an unidentified caller gets the `blocked` refusal style, which destroys the
  socket without a reply. So admitting A as `sol-a` while A's own name is `caller` makes every hail,
  walk and shell from A fail as `socket hang up` — indistinguishable from a network fault, with the
  pin and TLS both fine. Cost us a long diagnosis against a live Puppy node. Options: log
  `unknown peer <claimed-name>` even outside debug (a name is not a secret the drop protects); have
  `hail add` warn when a stored `--key` belongs to a peer whose signed self-record names itself
  differently; or fall back to identifying by the key the signature verifies against. The drop's
  purpose (reveal nothing to a *blocked* peer) doesn't need to cover a peer we *admitted*.
- **TODO** — `[live test]` `hail shells add` always prints "peers need shell:<name>; it is in no
  profile" (`bin/hail.js` shells `add`), without checking profiles — misleading when a custom profile
  (e.g. `remote-shell --allows …,shell:debug`) already grants it. Check `stored.profiles` and say which
  profiles grant it, or print the "grant it deliberately" advice only when none do.
- **DONE** — `[fable review]` `server.js` found the chat plugin by duck-typing but the route plugin by
  name (duplicated at 4 endpoints) — now one convention: `pluginNamed(plugins, name)`, keyed on the
  stable declared `name`. Fable confirmed both builtins declare the name on the exact object in the
  array, all 5 call sites handle `undefined` (feature-off), and 644/644 pass. Known pre-existing gap
  (not introduced, left as a separate item): no duplicate-plugin-name guard — an external plugin
  reusing `"chat"`/`"route"` could collide only while that builtin is off (builtins are appended
  first, so `.find` prefers them when loaded). A reserved-name refusal in `validatePlugin` is the fix
  if we ever want it.
- **DONE** — `[fable]` `bin/hail.js` called `publicKeyFromFlags()` twice — hoisted to a single call.
- **DONE** — `[fable]` `directory.js` snapshot/gossip filter resolved the profile then fed raw `record.profile`
  to `allows` — now computed once and reused for both the blocked gate and `allows("hail")`.
- **DONE (already implemented)** — `[fable]` `unblock` accepts `--key` (PEM or fingerprint) via `directory.unblockKey()`, so a forgotten peer's key can be unblocked.
- **DONE** — `[fable]` `admit` with `until` but no profile now throws at the library boundary (`admit: \`until\` needs a profile to raise to`); regression test added.
- **DONE** — `[fable]` `MAX_MESSAGE` comment now notes the check is UTF-16 code units (`String.length`), not bytes (limit/comparison unchanged).
- **DONE (comments) / already-correct (behaviors)** — `[sol]` an invalid file op already `fail()`s (not a silent `list`) and `block()` is already idempotent; the three drifted overview
  comments (`ui.js` "read-mostly", `directory.js` "only names/routes/timestamps",
  `server.js` "every refusal is a 404") are corrected.
- **DONE** — `[fable, from #27 review]` `composer.closeAll`'s unguarded `entry.gate?.close()` (`composer.js:293`)
  is wrapped in try/catch (`http.Server.close()` throws synchronously when not running, so a sync
  guard is correct) — shutdown can no longer throw.
- `[fable, from #29 review]` `loadState` returns `{}` on a read failure (never throws), so a
  transiently-unreadable state file at a reload's commit degrades to a near-empty runtime and
  `adopt({})` clears the admitted peers — fail-closed and near-unreachable (atomic-rename writes +
  lock), but "failed read keeps the old runtime" isn't literally true. Guard the reload commit
  against an empty re-read. Related: the `try/catch` around `loadState` in `gateConfig`
  (`bin/hail.js`) is dead code (loadState can't throw). Both pre-existing.
- `[kimi #26 / fable #29]` The CLI builds its profile set from `stored.profiles` + built-ins only
  (no plugin suggestions), so a profile suggested *only by an external plugin* is unassignable via
  the CLI while the daemon/page accept it. Fail-closed (refuses, never grants) and bundled profiles
  are all built-ins, so no false parked marker today. The deferred CLI-visibility item.

## Test gaps to pin

- `resolveProfile` named-but-missing semantics (landed with #24); removal + migration + parked-reason
  with the honesty PR.
- A reload round-trip preserving command-plugin options (Phase 2).
- `adopt` picking up a changed `self` while keeping runtime identity keys (Phase 2).
- Blocking a candidate records its key, key-first (Phase 1).
- `close()` calls `stop()` on a plugin that defines it; a reload whose new route table fails leaves
  the old plugins serving (Phase 1 lifecycle).

---

## How we work these

1. **Order:** Phase 1 → 5, pulling anything security-shaped forward. Security/trust-semantics changes
   get a **broad review pass (Kimi or Sol) first**, then implement, then a **narrow Fable 5 confirming
   pass** on the changed functions.
2. **One concern per PR** — and *don't* over-bundle: the two lifecycle changes are one PR; the profile
   validation/resolution/removal/migration/tests are one PR; but `adopt(self)` and reload-history are
   separate, and the UX items (chat discovery, api errors, table focus, message size) are each their own.
3. Every behaviour fix ships with a focused test; UI fixes keep `test/ui.test.mjs` green (the served
   script must parse) since there's no DOM harness for the async races.
</content>
