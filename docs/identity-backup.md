# Offline identity backup, verification, and restoration

**Status: opt-in backup, offline verification, and restoration to a new path.**
The commands create and verify encrypted copies of an existing identity, and can
write an authenticated copy to a newly selected offline file. They do not install
or rotate a live identity, change directory/trust state, transfer keys over a
network, or change encryption at rest for the running node.

## Create and verify

Use an output path in an existing directory that does **not** already exist:

```sh
node bin/hail.js identity backup ./node.backup.json
node bin/hail.js identity verify ./node.backup.json
```

To select an identity by its directory-state path, use the normal global option:

```sh
node bin/hail.js --state /path/to/directory.json identity backup ./node.backup.json
```

The identity is the `identity.json` beside that state path. Creation prompts for a
new passphrase twice. Verification prompts once. Interactive input is hidden and
prompts go to stderr. For non-interactive operation, stdin contains exactly two
passphrase lines for creation or one line for verification. There is deliberately
no passphrase command-line option, environment variable, or password-file option:
a passphrase must never appear in argv, stdout, or logs.

Successful output names the backup and its **public identity fingerprint only**.
Verification does not prove that the backup belongs to the currently configured
node; compare that fingerprint with the intended node's `hail status` fingerprint.

Both commands are offline and read-only with respect to node state:

- Creation reads a complete, valid Ed25519/X25519 identity directly. It never calls
  the initializing or legacy-migrating loader. Missing, legacy, malformed,
  incomplete, wrong-algorithm, or mismatched identities fail closed.
- Verification decrypts in memory and applies the same strict public/private pair
  and canonical-SPKI PEM validation to the payload. Original public PEM text,
  including LF/CRLF and line wrapping, is preserved exactly, so fingerprints do not
  change merely because a backup was made.
- Neither command reads or writes directory/trust state, initializes an identity,
  migrates sealing keys, opens a listener, starts a daemon, or performs network I/O.

## Restore to a new offline path

Restoration requires both an input archive and a new output path; there is no
default destination and no `--output` option:

```sh
node bin/hail.js identity restore ./node.backup.json ./recovered-identity.json
```

Pass the archive passphrase on one piped stdin line or enter it at the hidden
prompt. Restoration performs the same bounded archive read, authentication,
decryption, exact payload shape check, and complete Ed25519/X25519 key-pair
validation used by `identity verify` **before opening any output file**. Public
PEM strings are written back with their original line endings, wrapping, and
surrounding whitespace intact, so fingerprints remain unchanged.

The output file is **plaintext private-key material**, not another encrypted
backup. It contains the four identity fields (`publicKey`, `privateKey`,
`sealPublicKey`, and `sealPrivateKey`). Protect it accordingly and treat it as a
staging file for an explicitly reviewed later step; this slice never installs it
as a node's identity. Success output contains only the selected path and public
fingerprint, never key material or the passphrase.

Restoration refuses an existing destination without replacing it. This includes
regular files, directories, symlinks (including dangling symlinks), and special
files such as FIFOs. Refusal is enforced by atomic hard-link creation rather than
an overwrite-prone rename or a check-then-write sequence. Concurrent restorations
to one path elect at most one winner.

The parent directory of the new output must already exist and be trusted. Restore
never creates the parent, the default state directory, or any directory/trust
sidecar. The CLI also refuses the default live `identity.json` path derived from
`--state` (or the platform default when `--state` is omitted). It never loads that
live identity and never calls the initializing or migrating loader. `--state` is
not needed for a normal offline restore. As with backup and verification, no
listener is opened, no daemon is started, and no network I/O occurs.

## Version-1 format

The archive format is unchanged. The archive is JSON with exactly these
top-level fields:

| Field | Contents |
| --- | --- |
| `format` | The string `peerhailer-identity-backup`. |
| `version` | The integer `1`. Unknown versions are refused. |
| `kdf` | `name: "scrypt"`, base64 `salt`, and integer `N`, `r`, `p`. |
| `cipher` | `name: "aes-256-gcm"`, base64 `iv`, and base64 `tag`. |
| `ciphertext` | Canonical base64 containing the encrypted identity JSON. |

The authenticated plaintext is a JSON object with exactly `publicKey`,
`privateKey`, `sealPublicKey`, and `sealPrivateKey`. No private or public key text,
fingerprint, timestamp, hostname, or directory record is stored outside the
ciphertext. Unknown or missing envelope fields are refused rather than ignored.

The KDF produces a 32-byte key from a fresh 128-bit random salt. Encryption uses a
fresh 96-bit random IV and a 128-bit GCM authentication tag. The following compact
array is UTF-8 encoded and used as AES-GCM additional authenticated data (AAD):

```text
[format, version, "scrypt", salt, N, r, p, "aes-256-gcm", iv]
```

Thus every parameter affecting decryption is authenticated independently of JSON
whitespace and property order. Ciphertext or tag changes, IV changes, and accepted-
range KDF changes all fail authentication. Wrong passphrases and authenticated
tampering deliberately produce the same error. Base64 syntax and a canonical
round-trip are checked before decoding is trusted.

### Why these primitives

The format uses only Node's built-in `crypto` implementation and standard
constructions: **scrypt** for a memory-hard password KDF and **AES-256-GCM** for
authenticated encryption. There is no project-specific cipher, KDF, MAC, or key
format. A versioned JSON envelope keeps the small format inspectable and leaves
room for an explicitly different future version without silently reinterpreting a
version-1 archive.

Scrypt slows guessing but cannot make a weak passphrase strong. Anyone who obtains
the archive can attempt an offline dictionary attack without contacting a node.
Use a long, unique, randomly generated passphrase and treat the encrypted archive
as sensitive material all the same.

### Resource bounds

Version 1 refuses values outside these limits before invoking scrypt or processing
an identity payload:

| Resource | Version-1 boundary |
| --- | --- |
| Archive file (verify and restore) | At most 65,536 bytes. |
| Offline backup source identity | At most 65,536 bytes before JSON parsing. |
| Decrypted identity / ciphertext | At most 16,384 bytes, and ciphertext is nonempty. |
| Passphrase | Nonempty; at most 1,024 UTF-8 bytes. |
| Salt / IV / authentication tag | Exactly 16 / 12 / 16 decoded bytes. |
| scrypt `N` | Power of two from 2^14 through 2^17. |
| scrypt `r` / `p` | `r` from 1 through 16; `p` from 1 through 4. |
| Combined scrypt work | `N * r * p <= 2^20`. |
| scrypt memory ceiling passed to Node | 192 MiB. |

Creation uses `N = 32768`, `r = 8`, `p = 1`. These are format bounds, not operator
settings in this slice; keeping creation on one parameter set keeps the CLI small.
They are not a claim that one parameter set fits every machine forever.

Archives and offline source identities are opened with `O_NONBLOCK` where Node
supports it, then checked through the opened descriptor to be regular files before
any read. A writerless FIFO therefore fails instead of blocking the command. The
read itself remains capped one byte beyond the applicable bound so file growth after
`fstat` cannot bypass it. Normal daemon identity loading is unchanged by this
offline-only boundary.

## Output safety and platform limits

Backup creation and restoration open a temporary file in the output directory,
enforce mode `0600` with `fchmod` on the opened descriptor, write the complete body,
flush it with `fsync`, and publish it with a hard link. Link creation is atomic and
fails if the output entry already exists, including when creators or restorations
race. There is no overwrite mode. A temporary path is cleaned up only if this
invocation successfully created it, and a best-effort parent-directory `fsync`
follows publication where supported.

For restoration, this means private-key bytes never go into a partially written
destination: a failed open, write, or link either leaves no destination or leaves
an existing destination unchanged, and temporary files owned by the invocation
are removed on ordinary failure. Hard-link publication cannot prove durability
against every power loss or unclean process termination on every platform.

The important platform qualifications are:

- **Windows permissions are ACLs, not Unix modes.** Node's `mode`/`fchmod` support
  does not establish an equivalent private ACL; the file inherits the directory's
  security policy. This is especially important for a restored plaintext private
  key. Put archives and restored files in a directory with an ACL restricted to
  the intended account. Unix `0600` is not a claim of equivalent Windows privacy.
- **The filesystem must support hard links.** The temporary file and output share
  a directory, so publication never requires a cross-filesystem move. A filesystem
  that refuses hard links causes creation or restoration to fail rather than fall
  back to an overwrite-prone rename. Directory `fsync` is not available on every
  platform; atomic no-overwrite publication is not a promise of power-loss
  durability on every filesystem.
- **The output directory must be trusted.** Descriptor-based `fchmod` avoids a
  chmod-path race, and cleanup is conditional on this invocation creating the
  temporary file. However, hard-link publication and cleanup still use pathnames.
  An attacker able to replace entries in the output directory could race those
  operations or observe plaintext restoration material. Use a directory writable
  only by the intended account.
- **Secrets exist in process memory while working.** Derived-key and plaintext
  buffers are cleared best-effort, but JavaScript strings and runtime copies cannot
  be guaranteed completely erased. Restoration additionally leaves a plaintext
  key file on disk by design; this code never deletes or installs it automatically.
  A same-uid/live-process compromise remains outside this protection boundary.

## If the passphrase is lost

**A lost passphrase means the backup cannot be decrypted, restored, or otherwise
recovered.** There is no recovery key, reset mechanism, backdoor, or plaintext copy
in the archive. If the original identity still exists, make a new backup under a
new passphrase and securely retire the old archive. If both the original identity
and the passphrase are lost, this tool cannot reconstruct that identity or the
trust attached to it.

Live identity installation, rotation, network transfer, encrypted live identity
storage, and any new default behavior remain outside this slice.
