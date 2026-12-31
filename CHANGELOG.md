# Changelog

## Unreleased

### Rollback Protection

- Bundles can declare `version` and `products` in their signed header. Set
  them in the bundle manifest or use `--version` and repeated `--product` with
  `rugix-bundler bundle` and `rugix-bundler apps pack`. Unpack and delta
  preserve the fields. Rugix Bundler and Rugix Ctrl show them on inspection.
- Set `product` in `/etc/rugix/ctrl.toml` to require that product in system
  bundles and app bundles that declare products. Set `minimum-system` and
  `minimum-apps` under `[versions]` to refuse unversioned bundles and
  versions below the configured minimum.
- Rugix Ctrl records the version and products of each installed app
  generation. Activation, rollback, and recovery to another generation
  check the current policy. An active generation can keep running after
  the policy changes.
- `--insecure-allow-downgrade` on installation, activation, or rollback
  skips the version comparison. It emits `VersionCheckSkipped` when used
  to admit a downgrade. Daemon clients need `dangerously-insecure`.
  The daemon reads `ctrl.toml` for each request and uses protocol version 4.
- `system info` shows the configured product and minimum system version.
  `apps info` shows the configured minimum and each generation's version,
  products, and reason for refusal, if any.
- `rugix.lib.mkBundle` writes its `version` argument into the bundle manifest, and
  `rugix.lib.mkComposeBundle` passes it to `--version`. Both previously used it only
  for the derivation name. The manifest given to `mkBundle` must not set `version`.
- The NixOS module writes `services.rugix.ctrlSettings` to `/etc/rugix/ctrl.toml`, for
  example to set the `product`.

### Component Compatibility

- Rugix Ctrl can read the components of the system from the directories of the
  [System Runtime Specification](https://github.com/rugix/system-runtime-spec), such
  as `/usr/lib/system-runtime/components`. Set `source = "system-runtime"` under
  `[compatibility]` in `/etc/rugix/ctrl.toml`. Rugix Ctrl then ignores the
  `rugix/components` directories below `/usr/lib`, `/etc`, and `/run`, and does not
  provide the component `rugix.host`. Components of apps and bundles work with both
  sources.
- `rugix-ctrl components list` and `rugix-ctrl components check` show files and
  directories that were skipped or used despite a problem in `diagnostics`.
- The `rugix/components` directories below `/usr/lib`, `/etc`, and `/run` and TOML
  component files are deprecated. They continue to work in all 1.x versions.
  `rugix-ctrl components check` warns about these directories and about component files
  that it ignores. Rugix Bundler warns about TOML component files.
- The Rugix Apps installer and the NixOS module declare their components as JSON in the
  directory of the configured source. With `source = "system-runtime"`, the NixOS module
  also declares `rugix.host`.
- This is a breaking change: the IDs of components, capabilities, and claims must
  consist of ASCII letters, digits, and punctuation, without spaces. Rugix Ctrl refuses
  other declarations with an error.

### Block Indices

- This is a breaking change: every payload needs a block encoding, so that devices
  verify every block before using it. Rugix Bundler refuses to build a payload without
  `block-encoding` in the bundle manifest. Rugix Ctrl refuses to install bundles with
  such payloads, and `rugix-bundler inspect`, `unpack`, and `extract` reject them.
  `rugix-ctrl bundle inspect` reads only the bundle header and still shows them. The
  `--insecure-allow-missing-block-index` option of `rugix-ctrl update install` and
  `rugix-ctrl apps install` and its daemon request field are removed, so the daemon
  protocol changes; restart a daemon that was running before the upgrade.
  Rugix Bakery and `rugix-bundler apps pack` already set a block encoding for every
  payload; rebuild other bundles that lack one.

### Delta Payloads

- Rugix Bundler refuses to build, and Rugix Ctrl refuses to install, execute and
  app-archive payloads with a delta encoding. Rugix Ctrl previously handed their patch
  to the update handler or extracted it as an archive, instead of the content the patch
  produces.

### Encrypted Bundles

- Bundles can be encrypted, so that their payloads stay confidential wherever the bundle
  file goes. `rugix-bundler bundle --encrypt-with CONTENT_KEY` encrypts the bundle
  header, the payload headers with their block hashes, and every payload block. Apart
  from its signatures, the bundle reveals only the number and sizes of its payloads.
  Streaming installation,
  block-wise verification, deduplication, compression, and delta updates work as
  before. `--cipher chacha20-poly1305` selects ChaCha20-Poly1305 instead of the default
  AES-256-GCM, for devices without AES instructions. `rugix-bundler apps pack` and
  `rugix-bundler delta` take the same options.

- A bundle does not say who may decrypt it. A key envelope wraps its content key for
  the holders of pre-shared keys and is delivered separately as a `.rugixk` file or
  embedded with `rugix-bundler encryption embed-envelope`. Neither changes the bundle
  hash or its signatures, so one bundle serves any number of audiences. `rugix-bundler
  encryption` creates content keys, pre-shared keys, and key envelopes.

- Rugix Ctrl decrypts bundles with the pre-shared keys configured under
  `encryption.keys` in `/etc/rugix/ctrl.toml`. `rugix-ctrl update install`,
  `rugix-ctrl apps install`, and `rugix-ctrl bundle inspect` take key envelopes with
  `--key-envelope`. Rugix Ctrl decrypts a bundle only once its signatures satisfy the
  signature settings or its hash is given with `--bundle-hash`, and accepts a content
  key only if it matches the commitment in the signed header.
  `--insecure-skip-bundle-verification` does not apply to encrypted bundles, and
  `rugix-ctrl bundle inspect` shows the content of an encrypted bundle only if its
  signatures satisfy the signature settings.

- Earlier versions of Rugix Ctrl reject encrypted bundles. Keep shipping unencrypted
  bundles until all devices, including the systems they may roll back to, run a
  version that supports encryption.

### Packaging

- Add Bash, Fish and Zsh completions for `rugix-ctrl`. The Debian packages install all three scripts.
- Rugix Util moved to Rugix Bakery, its only user. Rugix's binary archives and Nix
  flake no longer include it.

- Releases come with build provenance attestations, which show that an asset was
  built by Rugix's release workflow from the release tag. Verify an asset with `gh
  attestation verify`, as `RELEASING.md` describes.

- The installer in `installer/` is for development and evaluation only. Install
  Rugix Ctrl on production systems from the Debian package of a verified release.

- The Nix packages build with nixpkgs 26.11, which links AWS-LC from nixpkgs
  instead of building the vendored copy.

### Signed Updates

- `signatures.policies` can require several signatures of a bundle, for example a
  classical and a post-quantum signature, or signatures of a vendor and a customer.
  A policy lists signers, each with its own roots and key algorithms, and is
  satisfied when each signer is matched by a signature. A bundle is accepted when
  its signatures satisfy one policy. `--root-cert` cannot replace configured policies.

- Set `signatures.crls` to the paths of complete certificate revocation lists
  (CRLs) in PEM or DER encoding. Each signer and intermediate certificate in
  an accepted chain must have a CRL signed by its issuer's key. Any matching
  CRL can revoke it, even after the CRL's next update time. Ship an empty
  CRL for a CA that has revoked no certificates. Omit `crls` to disable
  checking. An empty path list is invalid.
  The check also applies to replacement roots (`--root-cert`). Unreadable
  or malformed CRLs prevent signature verification. `--bundle-hash` remains
  available for recovery. Rugix Bundler accepts the same settings through
  `signatures verify --config` or repeated `--crl FILE` options.

  **Upgrade guidance:** Rugix Ctrl 1.5.1 and earlier ignore `signatures.crls`
  and can accept revoked certificates, including after a rollback.

- A bundle signature can be up to 64 KiB, so that post-quantum signatures with
  certificate chains fit, for example, ML-DSA-87 with three intermediate certificates.
  Previously, the limit was 16 KiB, which only fit ML-DSA-87 without intermediate
  certificates. CMS collections, such as the certificates of a signature, can have at
  most 256 elements, which bounds the work of checking a signature before it is
  verified.

- Rugix Ctrl and `rugix-bundler signatures verify` ignore a signature that exceeds the
  size limit and log a warning, instead of rejecting the bundle. The other signatures
  of the bundle decide whether it is accepted, so a later version can raise the limit
  without making bundles with larger signatures invalid for this version. Installing
  with `--bundle-hash` or without verification accepts such bundles as well.
  `rugix-ctrl bundle inspect` reports the signature as ignored. The limits of 16
  signatures and of 256 KiB for all signatures of a bundle still reject a bundle.
  `rugix-bundler signatures add` refuses signatures that exceed the size limit.

  **Upgrade guidance:** Rugix Ctrl 1.5.1 and earlier reject a bundle outright if one of
  its signatures exceeds 16 KiB, even if another signature is valid. Until all devices,
  including rollback images, run Rugix Ctrl 1.6.0 or later, keep each signature at most
  16 KiB.

- Rugix Ctrl checks the signature settings when it loads its configuration. It
  refuses invalid settings, such as a policy without signers, and unknown settings
  under `signatures`, as later versions may add settings that restrict policies.
  `algorithms` without `roots` is an error.

- `rugix-bundler signatures verify --config ctrl.toml` applies the signature
  settings of a Rugix Ctrl configuration file. On success, the command reports the
  satisfied policy and the signatures that satisfy it.

- `rugix-bundler signatures verify` applies the same check as Rugix Ctrl. It
  accepts several root certificates and restricts key algorithms with
  `--algorithm`, for example `--algorithm ml-dsa-65`. Previously, it ignored the
  algorithm restrictions that devices enforce, so it could accept bundles that a
  device configured with `signatures.algorithms` rejects.

- `rugix-bundler signatures sign` and `rugix-pki` signers refuse certificates that
  devices reject as signers, such as CA certificates. Previously, they created
  signatures that no device accepts.

- Verification finds a signer whose key has certificates from several CAs, as during
  a CA rotation, by its subject key identifier. It rejects signatures over content
  other than `id-data` and Ed25519 or ML-DSA keys with parameters, which Rugix never
  creates.

- Signatures made from 2050 encode their signing time as RFC 5652 requires.

- `rugix-bundler signatures add` checks that the signature signs the bundle with
  the same CMS parser as Rugix Ctrl. It no longer prints the CMS version and the
  number of embedded certificates.

### Logging

- Rugix Ctrl and Rugix Bundler set up logging the same way. Both read
  `RUGIX_LOG`, and `RUGIX_LOG_FORMAT=full` adds timestamps and span fields.
  Colors follow the `NO_COLOR` and `CLICOLOR` conventions.

- `rugix-bundler --log-level` takes precedence over `RUGIX_LOG`. Previously, it
  only applied while `RUGIX_LOG` was unset.

### Rugix Apps

- Apps declare services that they offer for access from outside the device, such as
  web interfaces, as `exports` in `app.toml`. `rugix-bundler apps pack` declares them
  with `--export`, for example `--export id=web,protocol=http,port=8080`, and
  `rugix-ctrl apps info` reports the exports of the active generation. Rugix Ctrl
  skips exports that it cannot fully interpret, such as exports with a protocol or a
  field of a later version, without failing the installation. Earlier versions of
  Rugix Ctrl ignore `exports`.

- `rugix-ctrl apps rollback` activates the generation that was active most recently,
  and `rugix-ctrl apps gc` keeps the most recently active complete generations.
  Previously, both went by generation number, so after a rollback from 2 to 1 and an
  update to 3, rollback selected 2 and garbage collection could delete 1. Rugix Ctrl
  records a sequence number with each activation, so that the order does not depend on
  the clock, and numbers activations by earlier versions after a downgrade by their
  time.

- Activating an app with an interrupted operation fails until `rugix-ctrl apps recover`
  completed it, and activating an app in the `error` state first deactivates both
  generations that the state records. Previously, activation forgot them, so their
  workloads could keep running unmanaged.

- Docker Compose deactivation fails if `docker compose down` fails, so that
  `rugix-ctrl apps remove` keeps the app installed while its containers may run.
  Previously, deactivation only logged a warning.

- The status of Docker Compose apps includes exited containers: a container that exited
  with a code other than 0 while others run means that the app failed, and output that
  Rugix Ctrl cannot read means that the status is unknown. Previously, such apps could
  report `running`.

- An update continues after a failed deactivation of the previous generation only if
  both generations use the same orchestrator, which takes over the app's workload.
  Otherwise, the app keeps recording the previous generation until it is deactivated.
  The `binary` orchestrator restarts the app's unit on activation for this reason.

- The `binary` orchestrator writes the unit that Rugix Ctrl restores at boot durably.
  Restoring copies the units of all apps before starting any, so that units can depend
  on units of other apps, and holds the lock of each app.

- Installing an app fails if the generation lacks the files its orchestrator requires:
  an executable `orchestrator` script, `systemd.service`, or `docker-compose.yml`.

- Garbage collection keeps generations whose state cannot be read, together with all
  configuration revisions, and stored files whose generation cannot be checked.
  Creating and removing generations and the first configuration revision are durable.

- `rugix-ctrl apps logs` keeps at most 16 MiB of recent records, and Docker Compose
  activation diagnostics capture at most 64 KiB per command, so that large log records
  cannot exhaust memory.

- The output of `docker`, `docker compose`, and `systemctl` goes to stderr, so that it
  no longer mixes with JSON events on stdout.

### HTTP Downloads

- Bundle downloads retry transient errors for `--http-retry-timeout` seconds after
  their first failure since they last made progress, 10 minutes by default, so that
  they survive network outages of that length. `--http-max-retries` optionally
  limits the consecutive attempts as well and no longer has a default. Retries wait
  at least 0.1 seconds. Previously, five retries gave up after about 30 seconds
  without network.

### Privileged Daemon

- `rugix-ctrl apps install --config` through the daemon requires the `app-lifecycle`
  feature, like setting the configuration directly. Previously, it bypassed that
  feature.

- The daemon refuses HTTP settings beyond its limits, at most 16 concurrent requests
  of 16 MiB, a stall timeout of 10 minutes, backoffs from 1 to 60 seconds, and a
  retry timeout of `max-http-retry-timeout` in `/etc/rugix/daemon.toml`, 1 hour by
  default, which bounds how long a system update can hold the update lock without
  progress. It expects a bundle to be verified within 30 minutes and a streamed
  bundle to arrive at a rate of at least 64 KiB per 5 minutes of waiting. The
  `verification-timeout` and `stream-idle-timeout` settings in
  `/etc/rugix/daemon.toml` change both times, for example for devices on unreliable
  networks. System updates take the update lock only once their bundle is verified,
  so that unverified bundles cannot hold it, and the daemon stops downloading a
  bundle once its client closes the connection. The daemon logs the credentials of
  each client with the operation it requests. Previously, clients could make it
  buffer large amounts of memory or hold the update lock.

- The `socket-group` setting in `/etc/rugix/daemon.toml` sets the group of the
  daemon's socket, so that the daemon can run as `root:root` and the files it creates
  do not belong to its clients' group. The NixOS module uses it. The daemon creates
  its socket without access for others and requires a socket directory that only its
  user can modify, below directories that only it or root can modify, or that have
  the sticky bit set.

- Large outputs, such as those of `rugix-ctrl apps logs` and `rugix-ctrl apps info`
  for apps with many generations, work through the daemon. Previously, they could
  exceed the frame size limit of 8 MiB. The daemon protocol changes, so the client and
  the daemon must run the same version.

- A client whose streamed bundle the daemon rejected exits right away, even while its
  input stays open.

- `/etc/rugix/daemon.toml` rejects a relative `socket-path` and a
  `max-control-frame-size` below 1024 bytes, so existing configurations with either
  no longer load. Clients only send requests to a daemon that runs as root or as
  their own user. Previously, a relative path could lead the daemon and its clients
  to different sockets.

### Fixes

- With `apps.dockerCompose.enable`, the NixOS module puts Docker on the path of the
  daemon and the app services, so that daemon clients such as Rugix Admin can manage
  Compose apps.

- Rugix Ctrl prints JSON on a terminal with the fields in the same order as when its
  output is piped, and without colors if the terminal does not support them or
  `NO_COLOR` is set.

- Rugix Ctrl syncs the directory of a cleared flag also when a previous attempt
  removed the flag, so that a cleared deferred reboot cannot return after a power cut.
  Bundle component paths must be in canonical form, so that distinct paths name
  distinct files. Errors reading `/etc/rugix/ctrl.toml` other than a missing file are
  reported instead of using the default configuration.

- Rugix Ctrl replaces a corrupted chunk in its store when it stores the same chunk
  again, instead of referencing the corrupted copy.

- Garbage collection of the store fails without deleting objects or chunks if a
  remaining ref names a missing object. Previously, it deleted the chunks of that
  ref.

- Rugix Bundler rejects deduplication for `execute` deliveries and delta-encoded
  payloads, which devices stream into a handler or a patch decoder. Rugix Ctrl refuses
  such a payload with repeated blocks before it starts the handler or the decoder.
  Previously, the update failed once the first repeated block arrived.

- Rugix Bundler refuses to create bundles whose payload metadata exceeds what Rugix
  Ctrl reads, and fails if a payload file changes while it is packed. Previously, it
  created bundles that devices reject.

- `rugix-bundler signatures add` keeps bundle metadata that it does not know.

- Rugix Ctrl reports a corrupt block index as an error instead of aborting, and
  rejects bundles with malformed length fields.

- Rugix Ctrl recognizes bind mounts within the same filesystem as mount points, for
  example, an existing `/run` during early boot.

- `rugix-bundler extract` refuses to overwrite its input bundle and replaces the output
  file only after decoding the payload. `rugix-bundler unpack` fails if the embedded
  manifest does not match the payloads, and keeps component declarations, so that
  `rugix-bundler delta` keeps them as well.

- `rugix-bundler delta` names the old payload by the hash algorithm of the old bundle,
  which devices record, and rejects payloads that are already delta-encoded.
  Previously, such deltas failed to install when the bundles used different hash
  algorithms, or installed a patch instead of the payload.

- `rugix-bundler apps pack docker-compose` passes the output of image builds on to
  stderr, so that stdout carries only the bundle hash. `--include` fails on a
  symbolic link to an ancestor directory instead of recursing forever.

- Rugix Ctrl reboots after a failed init unless the running boot group is known to be
  committed, so that the bootloader rolls back a failed trial, independent of the
  kernel's `panic=` setting. With
  `data-partition.fail-on-mount-error`, a failed data mount no longer starts the
  system without persistent state.

- Installing a system update cancels a trial boot or deferred reboot scheduled into the
  target boot group, so that a power cut cannot boot a partially written group, and
  refuses slots that share storage with an active slot. `rugix-ctrl system reboot
  --spare` fails while an update is in progress.

- The GRUB and Raspberry Pi boot flows point the updated boot partition at the
  partition of the configured system slot. Previously, they assumed the default
  partition layout.

- Rugix Ctrl creates persistent state from the system on first use beside its final
  location and moves it there once complete, so that an interrupted copy is repeated
  instead of used. An unreadable reset-state flag keeps the state.

- Mender GRUB boot flows use the redundant environment copy when the primary one is
  corrupt. Raspberry Pi commits replace `autoboot.txt` and `bootpart.default.env`
  durably, and `boot_partition=20` no longer reads as partition 2.

- `additional-options` of the data partition come before the device in `mkfs.ext4`,
  which musl-based systems require.

- Sizes in configuration files parse exactly. Previously, `1.05MiB` was read as
  1.5 MiB, and `0` and sizes below one unit, such as `0.5MiB`, were rejected.

- Rugix shows sizes in the largest unit that represents them exactly, such as
  `1.5GB` instead of `1.3969838619GiB`.

- The Rugix Ctrl daemon handles at most 16 connections at once and expects each
  client to send its complete request within 30 seconds. It closes connections
  on which a streamed bundle or the operation's output makes no progress for 5
  minutes. Previously, idle or excess clients could each occupy a thread
  indefinitely.

- Error responses of the Rugix Ctrl daemon no longer include source locations
  or backtraces.

- Rugix Ctrl keeps the lock files of apps in `/run/rugix/app-locks`, so that
  removing an app no longer deletes its lock while another Rugix Ctrl process
  waits for it. Earlier versions use a different lock file,
  so do not run them alongside this version.

- Rugix Bundler creates bundles with the usual permissions of new files again,
  0666 restricted by the umask. Since 1.3.0, only their owner could read them.

- Rugix Ctrl reads the default boot group of the GRUB boot flow like GRUB does:
  from the primary environment if its digest matches, and otherwise from the
  secondary one. When committing, it replaces a damaged copy first, so an
  interrupted commit always leaves a valid copy. Previously, it read only the
  primary copy and could disagree with GRUB after an interrupted commit.

- Rugix Bundler writes bundles to bare output file names, such as
  `rugix-bundler signatures sign BUNDLE CERT KEY out.rugixb`. Previously, it
  wrote the bundle but then failed with "unable to open bundle output directory".

- Rugix Ctrl kills the update handler of an `execute` delivery or custom slot when its
  payload fails, and closes its input only after the payload and the bundle are
  verified to be complete. Previously, a handler saw a clean end of input after a
  failed payload and could act on truncated data.

- Hooks and update handlers write their standard output to Rugix Ctrl's stderr, so
  that it no longer mixes with JSON events on stdout.

- App payloads can only write health nodes to `.rugix` in the generation directory,
  which Rugix Ctrl uses itself, and no longer write through symbolic links of earlier
  payloads. Rugix Ctrl stages app archives there. It checks component compatibility
  under a lock across all apps until the active generation changes, so that
  concurrent app operations cannot bypass the check. `rugix-ctrl apps recover` skips
  generations that would add component problems, such as a resource that another app
  claimed meanwhile.

- Rugix Ctrl rejects slot and boot group names that are not relative paths, such as
  `..`, or that lie within another name, such as `spare/active` next to `spare`. It
  fails on a `/etc/rugix/state.toml` it cannot read and on a `/etc/rugix/state/*.toml`
  it cannot read or parse, instead of ignoring it, which could discard a persistent
  overlay. Other files in `/etc/rugix/state` still apply if they hold a valid
  configuration, but are deprecated.

- Hooks and stage directories may be symbolic links, as documented. Previously, Rugix
  Ctrl skipped them.

- Rugix Ctrl rejects a `--reboot` mode other than `no` for an update without a target
  boot group before it installs the update. Previously, it installed the update and
  then failed.

- Removing payloads from the payload database and creating file slots are durable
  once Rugix Ctrl reports success.

- Local bundle paths starting with `http`, such as `httpd.rugixb`, are no longer
  taken for URLs. Large HTTP retry backoffs no longer abort Rugix Ctrl.

### Dependencies

- Update serde_json to 1.0.157 to address RUSTSEC-2026-0649, RUSTSEC-2026-0650, and
  RUSTSEC-2026-0659.

## Version 1.5.1

Rugix 1.5.1 adds post-quantum ML-DSA signatures for update bundles and a setting
that makes devices require them.

### Signed Updates

- Sign and verify update bundles with ML-DSA (ML-DSA-44, ML-DSA-65, and
  ML-DSA-87), the post-quantum signature algorithm standardized in FIPS 204.
- Require post-quantum signatures, or any other set of key algorithms, with
  `signatures.algorithms` in `/etc/rugix/ctrl.toml`.

**Upgrade guidance:** Rugix Ctrl 1.5.0 and earlier cannot verify ML-DSA
signatures and silently ignore `signatures.algorithms`. Until all devices,
including rollback images, run Rugix Ctrl 1.5.1 or later, also sign bundles with
a classical key.

<details>
<summary>Detailed changes and compatibility notes</summary>

- Support ML-DSA signers in CMS signatures following RFC 9882, and ML-DSA certificates following RFC 9881: pure ML-DSA with an empty context string and absent signature algorithm parameters. ML-DSA private keys must be PKCS#8-encoded, as written by OpenSSL 3.5 and later.
- Sign ML-DSA with SHA-512 as the CMS digest algorithm. Verification accepts SHA-256, SHA-384, and SHA-512 for ML-DSA-44, SHA-384 and SHA-512 for ML-DSA-65, and only SHA-512 for ML-DSA-87.
- With ML-DSA-87 throughout the chain, a signature with an intermediate certificate exceeds the 16 KiB limit per bundle CMS message.
- `signatures.algorithms` restricts the key algorithms of the CMS signer and of every certificate signature in its chain. It also applies to roots given with `--root-cert`. Without it, Rugix Ctrl accepts all supported algorithms as before. `rugix-pki` exposes the restriction as `CmsVerifier::with_allowed_key_algorithms`.

</details>

## Version 1.5.0

Rugix 1.5.0 declares Rugix Apps stable. Component compatibility checks remain
experimental.

### Rugix Apps

- Rugix Apps is stable: its commands and their JSON output, the app manifest,
  app bundles, and the orchestrator interfaces no longer change in breaking ways.
  The documentation lists what the stability covers.
- Keep the logs of a failed Docker Compose update, so that `rugix-ctrl apps logs`
  still shows why it failed after the rollback.
- `rugix-ctrl apps remove` deactivates an app whose last update was interrupted
  or failed before removing it.

**Upgrade guidance:** `rugix-ctrl apps remove` now fails for an app in the
`switching` or `error` state if its orchestrator cannot deactivate it, instead
of deleting the app while its workload may still run. Fix the cause and retry.

<details>
<summary>Detailed changes and compatibility notes</summary>

- Rugix Apps is stable. Its commands, app manifest, bundle payloads, and orchestrator interfaces no longer change in breaking ways, and Rugix Ctrl no longer warns that app management is experimental. Component compatibility checks and the `--components` option of `rugix-bundler apps pack` remain experimental.
- Deactivate both generations of an interrupted or failed switch in `rugix-ctrl apps remove`. Previously, removing an app in the `switching` or `error` state deleted its files without deactivating it, which could leave its workload running. Rugix Ctrl attempts to deactivate both generations even if one fails. If an orchestrator reports a failed deactivation, the app stays installed so that the removal can be retried.
- Deactivating a binary app whose systemd unit is not installed succeeds. Previously, it failed because `systemctl stop` did not find the unit, for example, after a reboot on a system without `rugix-apps-restore-units.service`.
- Keep the log records of the containers of a failed Docker Compose activation. Rugix Ctrl saves them to `.rugix/activation-logs.jsonl` in the generation directory before it removes the containers, and `rugix-ctrl apps logs` includes them until the generation is removed. Previously, the output of a failed update was gone from `rugix-ctrl apps logs` after the rollback.
- Print the generation of each record as `#N` in the text output of `rugix-ctrl apps logs`, so that records of several generations can be told apart.

</details>

## Version 1.4.1

Rugix 1.4.1 adds workload logs to Rugix Apps and improves app validation, format
compatibility, and version requirement matching.

### Rugix Apps

- Inspect Docker Compose and binary workload logs with `rugix-ctrl apps logs`.
  Generic orchestrators can provide logs through an optional `logs` operation.
- Read JSON workload logs as structured records using `logs.format` and
  `--log-format`.
- Catch invalid manifests and default configurations before an installed app
  generation is marked complete.
- Detect unsupported app format versions and warn about unknown manifest fields.

### Compatibility and Fixes

- Support additional OpenSSL RSA CMS signature encodings.
- Correct version-range matching around prereleases and support wildcard
  requirements such as `5.*`.
- Include follow-up fixes for CMS signature handling and a rustix security update.

**Upgrade guidance:** Update Rugix Ctrl on deployed devices, including rollback
images, before using the newly supported signature encodings. Older Rugix Ctrl
versions evaluate some version requirements differently and reject wildcards.

<details>
<summary>Detailed changes and compatibility notes</summary>

- Bound unauthenticated CMS parsing work to mitigate quadratic ASN.1 SET decoding: allow at most 32 KiB of CMS metadata excluding primitive encapsulated content and 16 signer entries. Bundle signature sections are limited to 256 KiB, at most 16 CMS messages, and 16 KiB per message. Bundles exceeding these limits are rejected outright, including hash-based and explicitly insecure installation paths. Rugix Bundler bounds external signature file reads before ASN.1 decoding. Rugix Ctrl decodes each CMS message once across configured roots.
- Reject CA signer certificates and signer certificates whose extended key usage excludes code signing in the exact-certificate verification API, matching device usage policy. Require absent ECDSA and Ed25519 signature parameters. Return a validation error instead of panicking if the device clock predates the Unix epoch.
- Omit the default RSA-PSS trailer field when signing to produce canonical DER.

- Update rustix to 1.1.6 to address RUSTSEC-2026-0486 in extended-attribute buffer handling.

- Accept OpenSSL RSA CMS signatures using generic `rsaEncryption` with a separately declared SHA-256, SHA-384, or SHA-512 digest, and RSA-PSS SHA-2 identifiers with absent optional NULL parameters. Continue requiring matching digest algorithms, matching PSS and MGF1 hashes, and digest-sized PSS salts. Update deployed devices with a compatible verifier before distributing signatures using these encodings, including rollback images that must install them.
- Add `rugix_pki::verify_cms_with_certificate` for checking external signer output with an expected signer certificate using the device's CMS and cryptographic checks. This API does not establish certificate-chain trust or certificate validity.

- Compatibility checks treat a requirement's version without a prerelease as a line of versions, including its prereleases. `>=5,<6` now matches `5.0.0-rc.1` and no longer matches `6.0.0-rc.1`. `>5` now starts after the whole line `5`, so it no longer matches `5.1.0`; use `>5.0` for that. `<=5` now includes the whole line `5`, such as `5.3.1`. `==` and `!=` stay exact. Requirements can match a whole line with a wildcard, such as `5.*`, or exclude one with `!=5.*`. Older Rugix Ctrl versions evaluate such requirements differently and reject wildcards.

- Version the Rugix Apps formats. `app.toml` accepts `format-version`, and `rugix-bundler apps pack` writes `format-version = 1`. Rugix Ctrl refuses app manifests, app directories, and Compose image metadata with format versions it does not support, so that a Rugix Ctrl version never misinterprets files written for a newer one. Files without a format version have version 1. Older Rugix Ctrl versions ignore `format-version`.
- Record the format version of each app directory in `.rugix/format.json` when Rugix Ctrl first changes the app.
- Validate `app.toml` before an installed app generation is marked complete: the manifest must have a supported format version and a known orchestrator, and a default configuration must match the configuration schema. Previously, `rugix-ctrl apps install --no-activate` staged such generations and the error surfaced only on activation.
- Warn about fields in `app.toml` that Rugix Ctrl does not know when installing an app.

- Add `rugix-ctrl apps logs` to print the most recent log records of an app's workload in one format for all orchestrators. Docker Compose apps provide the output of their containers, binary apps the journal entries of their service, and generic apps the output of the new optional `logs` operation of their orchestrator script. `--json` prints one JSON object per record, described by `schemas/rugix-ctrl-output-app-log-record.schema.json`. Through the privileged daemon, reading logs requires the `app-lifecycle` feature.
- Add `logs.format` to `app.toml` and `--log-format` to `rugix-bundler apps pack`. With `json`, Rugix Ctrl turns log lines that are JSON objects into structured records with a severity and fields. Older Rugix Ctrl versions ignore the field.
- The binary orchestrator tags the journal entries of a workload with its generation by appending `LogExtraFields=RUGIX_APP_GENERATION=N` to the rendered unit.

</details>

## Version 1.4.0

Behavior Changes:

- Verify HTTPS update servers against the operating system trust store. Install and maintain `ca-certificates` on target devices; Rugix Ctrl no longer embeds a separate public CA bundle. Keep bundle signing roots configured independently.
- Accept unknown fields in TOML and JSON component declarations, including nested fields, so older Rugix versions can read declarations extended by newer versions. Log a warning with the declaration path and unknown field paths.
- App bundles must carry payloads for a single app. Rugix Bundler rejects a manifest declaring app payloads for several apps, and Rugix Ctrl refuses to install such a bundle. No packing command could produce one, so this affects hand-written bundle manifests only. Pack one bundle per app.
- `rugix-ctrl apps info` reports the persisted lifecycle state as `lifecycle` instead of `state`, so that it is no longer mistaken for the live workload `status` next to it. Both remain objects whose discriminant is `state`.
- `rugix-ctrl apps info` omits `createdAt` for a generation whose metadata is missing instead of reporting an empty string.
- Deactivating a Docker Compose app generation removes its Rugix-owned image tags, so images of old generations no longer accumulate. Activation loads them again from the generation directory or the store. Images bundled with `--disable-pinning` keep their original references and are not removed.
- `rugix-bundler apps pack docker-compose` keeps the bundled container images in the device's content-addressed store. Rugix Ctrl no longer writes `images/*.tar` into the generation directory for such bundles; read them with `rugix-ctrl apps cat` instead. Older Rugix Ctrl versions still write the files when installing such bundles, but cannot read stored files. After a system rollback to an older version, Docker Compose generations installed with the store can only be activated while Docker still has their images, and orchestrator scripts calling `rugix-ctrl apps cat` fail. Pass `--image-location file` to keep writing the images into the generation directory while devices may roll back to such a version.

Nix Integration:

- Export `nixosModules.rugix` for Rugix Ctrl services, daemon configuration, and app recovery.
- Export `lib.mkBundle` for packaging caller-supplied payloads with a Rugix bundle manifest.

Rugix Ctrl:

- Retain the verified block indices supplied by regular system-slot payloads, so subsequent HTTP updates can reuse those slots by default. Add `install.auto-index` to opt into computing missing source-slot indices during full system updates. Do not retain an index after applying a static delta payload.
- Pipeline HTTP range requests, combine adjacent missing blocks, and reuse connections to reduce latency during dynamic delta updates. Fetching runs concurrently with payload verification, decompression, and writes, and works with existing block-encoded bundles.
- Resume interrupted HTTP transfers with bounded retries and configurable stall timeout, range sizes, and concurrency.
- Add `rugix-ctrl bundle inspect` for bundles from files, HTTP(S), and standard input, including their embedded manifest and payload metadata.
- Keep each app's `current` generation symlink synchronized after lifecycle transitions, including recovery, rollback, and deactivation.
- Include and enable the app restoration and recovery systemd services in the Debian packages.
- Preserve prepared boot partition contents in the `rpi-tryboot` and
  `rpi-uboot` post-install flows when `boot.img` is present, keeping authenticated
  boot images unchanged.
- Resume interrupted bootstrap partition creation and filesystem initialization
  from a durable journal. Preserve checkpointed filesystems and reject replay when
  the disk, configuration bytes, or planned partition geometry differ.
- Report the orchestrator of the active app generation in `rugix-ctrl apps list` and `rugix-ctrl apps info`, and the desired application configuration revision in `rugix-ctrl apps info`.
- Publish JSON Schemas for the application inspection output: `apps list` entries, `apps info`, `apps gc`, and `apps config set`.
- Execute `rugix-ctrl apps generations` through the operation layer, so that it works through the privileged daemon and reports generation metadata like `apps info` does.
- Fix selection of the most recently activated app generation. Timestamps were compared as strings, and they carry fractional seconds only when those are non-zero, so `rugix-ctrl apps activate APP` without a generation could pick an older generation.
- Fix the Docker Compose activation diagnostics heading, which contained a literal `{DIAGNOSTIC_LOG_TAIL}` instead of the log tail length.
- Add the `rugix.init.quiet` kernel command-line option to suppress routine early-boot output while retaining errors.
- Add versioned JSON configuration for Rugix Apps, including optional JSON Schema validation, crash-safe application, and rollback of generation/configuration pairs.
- Add `--origin` to `rugix-ctrl apps install` to record a JSON document describing where a bundle came from with the new generation. `rugix-ctrl apps info` and `rugix-ctrl apps generations` report it as `origin`, so that management tools can recognize the generations they installed.
- Add `--no-activate` to `rugix-ctrl apps install` to install a generation without activating it. Activate it later with `rugix-ctrl apps activate`. `rugix-ctrl apps gc` keeps such a generation until it or a newer generation is activated, and `apps info` and `apps generations` report it as `staged`.
- Accept `--config` on `rugix-ctrl apps install` and `rugix-ctrl apps activate` to supply an application configuration document validated against the incoming app generation's schema. Application configuration is resolved before the new generation is activated, and re-applying the document an app already runs with no longer restarts its workload.
- Add the `overwrite-init` option to the `rpi-tryboot`, `rpi-uboot`, and `grub` boot flows so installed boot artifacts can retain their existing `init` arguments.
- Add a content-addressed store for `app-file` payloads with `store = true`. The store splits files into chunks, keeps each distinct chunk once across generations and apps, and keeps the compressed blocks of the bundle as delivered. Garbage collection after `rugix-ctrl apps gc` and `rugix-ctrl apps remove` releases the stored files of generations that no longer exist and deletes data no longer in use.
- Add `rugix-ctrl apps files` and `rugix-ctrl apps cat` to list and read the files of a generation, wherever they are kept, and `rugix-ctrl store info`, `list`, `verify`, and `gc` to inspect and maintain the store.
- Use chunks in the store as local block sources when installing app and system bundles.
- Stream Docker Compose images into `docker image load`, from the generation directory or the store.
- Set `RUGIX_APP_GENERATION` to the generation number for the `generic` and `docker-compose` orchestrators.

Rugix Bundler:

- Add `docker-archive` Compose image sources for bundling prebuilt images without a registry or container daemon. Archive paths resolve relative to the Compose file, and normal content-based pinning applies.
- Export `lib.mkComposeBundle` from the Nix flake to package Nix-built container images, Compose configuration, and app metadata.
- Honor the caller's temporary directory when Skopeo stages container images, including inside Nix build sandboxes.
- Add the `store` option to `app-file` payload deliveries and show it in `rugix-bundler inspect`.
- Add `--image-location` to `rugix-bundler apps pack docker-compose` and `imageLocation` to `lib.mkComposeBundle` to select whether the device keeps bundled images in its content-addressed store (`store`, the default) or as files in the generation directory (`file`).
- Add optional JSON Schema and default configuration files to app bundles, plus explicit JSON Pointer-to-environment projection for Docker Compose apps.

## Version 1.3.2

- Apply the default block-index requirement to execute payloads before starting their handlers.
- Use supplied block encodings for block reuse in system and app installations even when `--insecure-allow-missing-block-index` is set. The option only permits missing indices.
- Update Tokio to 1.53.3.

## Version 1.3.1

Security:

- Remove `emSign ECC Root CA - G3` from the bundled HTTPS trust roots and reject certificate chains containing the compromised eMudhra intermediate keys (CVE-2026-111943). Update `webpki-roots` to 1.0.10 and `rustls-webpki` to 0.103.16. Upgrade Rugix Ctrl on deployed devices; updating the operating system's CA certificates alone does not update its bundled roots.
- Update Rustls to 0.23.46 to include its recent TLS security fixes.

HTTPS endpoints whose certificate chains depend on the removed `emSign ECC Root CA - G3` root or the compromised intermediate keys will fail verification after this update. Replace those server certificate chains with certificates from an unaffected CA.

## Version 1.3.0

Behavior Changes:

- Rugix Admin now has its own repository, installer, and release artifacts. It is no longer built or distributed from the Rugix Ctrl repository.
- Data partition mount failures now fall back to ephemeral state by default. Set `data-partition.fail-on-mount-error = true` when booting without persistent data must fail.

Security and Reliability:

- Harden bundle parsing with strict framing, bounded reads, compressed-block metadata validation, and error propagation for malformed or truncated input.
- Accept bundle signatures from any configured certificate root, broaden CMS signature interoperability, and continue checking other signatures and roots when one candidate is invalid.
- Confine bundle, application, and persistent-state paths; validate application archives before extraction; and reject unsafe names, traversal paths, and symlinked application-file destinations.
- Write bundles atomically, preserve update state across synchronization failures, synchronize payloads before completion, and retain deferred reboot targets.
- Make multi-application activation transactional, recover interrupted application updates, and report rolled-back or failed activations as failures.
- Validate generic, Mender, RAUC, and systemd boot-flow state mappings and preserve GPT and partition metadata when modifying disks.
- Replace remaining panic paths in bundle decoding, update installation, simulation, boot-flow handling, and application service management with reported errors.

Rugix Ctrl:

- Add an internal Unix-socket daemon mode that lets unprivileged Rugix Ctrl clients execute typed status, installation, system, and application operations through a privileged process. Destructive system and application lifecycle operation families require explicit daemon feature flags, and `rugix-ctrl daemon info` reports the daemon's effective policy.
- Detect the active boot group through transitive backing devices for device-mapper system roots.
- Log Rugix init errors that were previously ignored or only printed to stderr.
- Add opt-in `rugix.init.shell_on_error[=<seconds>]` kernel cmdline option for opening a debug shell after init errors. This is intentionally disabled by default to avoid exposing a root shell to someone with console access.
- Add `overlay-fallback: in-memory` state configuration to retry root overlay setup with an in-memory overlay when the configured overlay fails.
- Add boot flow capability reporting for userspace failure recovery and fall back to starting the underlying init on committed systems when Rugix init fails and the boot flow cannot recover userspace failures.
- Write Docker Compose activation diagnostics, including service status and recent logs, when bringing up a Rugix App generation fails.
- Add experimental component compatibility metadata discovery and `rugix-ctrl components` inspection commands for checking installed system, local, runtime, app, and synthetic host components.
- Check component compatibility before installing system updates, installing apps, or removing apps. Pass `--skip-compatibility-check` to bypass these checks.

Rugix Bundler:

- Rework Docker Compose image bundling to copy images with Skopeo, infer Compose `build:` entries, default local builds to Podman, and rewrite packaged Compose files to Rugix-owned bundle-local image tags. `--disable-pinning` now keeps the original Compose image references while still bundling the images.
- Allow update bundles to carry declared component metadata for compatibility checks.

Libraries:

- Add `rugix-component-set` for evaluating component capabilities, requirements, and conflicts, and use the published `anyver`, `byte-calc`, and `reportify` crates.
- Refresh dependencies to resolve the `crossbeam-epoch` security advisory.

## Version 1.2.0

Behavior changes:

- Bundle installation now rejects bundles without a block index by default. Pass `--insecure-allow-missing-block-index` to install such bundles.

Rugix Ctrl:

- Add data partition drivers.
- Support for optional slots.
- Override active boot group detection via `rugix.boot_group=<name>` on the kernel cmdline.
- Add `reboot` operation to boot flow interface.
- Allow the bootstrap marker to be placed in `rugix` instead of `.rugix`.
- Resolve parents of virtual block devices.
- Acquire a write guard on the config partition for file slots that live there.
- Gracefully handle boot flow errors during init.
- Fix infinite loop when scanning for the parent of a block device.

Rugix Bundler:

- Annotate opaque types in the published bundle manifest JSON Schemas with their JSON representation.
- Honor `--disable-pinning` when saving container images.
- Leave locally-built container images unpinned instead of failing.

## Version 1.1.2

- Fix PARTUUID issue when using an initramfs and the `tryboot` mechanism.

## Version 1.1.1

- Allow Rugix App bundles to be installed via HTTP.

## Version 1.1.0

- Introduction of Rugix Apps to manage application workloads.
- Prevent concurrent updates using a lock file.
- Support for systemd-boot.
- Fix panic when extracting payload file.

## Version 1.0.0

- Remove functionality for installing images.
- Make signatures mandatory unless opted out.
- Consolidate split of Rugix Ctrl and Rugix Bakery.

## Version 0.8.17

- Re-release of v0.8.16 due to immutable release preventing CI from publishing assets.

## Version 0.8.16

- Use `/usr/bin/env` instead of hard-coded paths.
- Improved progress reporting for delta updates.

**Note:** This release migrates to the Rugix GitHub organization.

## Version 0.8.15

- Parallel compression of Rugix update bundles.
- Project templates now default to Debian Trixie.

## Version 0.8.14

- Cryptographic integrity verification through embedded signatures.
- Compatibility with Mender and RAUC.
- State resets with backups of the old state.
- Data partition mount scripts.

## Version 0.8.13

- Fix build issues caused by layout changes in Raspberry Pi's firmware repository.

## Version 0.8.12

- Static delta updates using Xdelta.
- Update simulator as part of Rugix Bundler.

## Version 0.8.11

- Fix `fsck` invocation on data partition.

## Version 0.8.10

- Automated, built-in generation of SPDX SBOMs through Syft.

## Version 0.8.7

- Fix issue determining block device size on 32-bit platforms.

## Version 0.8.6

New features:

- Support GPT-based partition layouts on Raspberry Pi.

Bug fixes:

- Fix spurious boot errors after `fsck` repaired the data partition.
- Fix incompatibility issues with Raspberry Pi OS's initial ramdisk.

## Version 0.8.5

New features:

- Allow `auto_initramfs=1` on Raspberry Pi (required for SquashFS).
- Add new `update-install/progress` hook to report installation progress.

Bug fixes:

- Allow the default image path to be passed to `bake image`.
- Resolve compatibility issues when updating from older Rugix (Rugpi) versions.

## Version 0.8.4

- Fix broken reading of `system-build-info.json` on builds with a hot cache.

## Version 0.8.3

New features:

- Write release information to `/etc/rugix/system-build-info.json`.
- Support for SquashFS root filesystems (#6).

Bug fixes:

- Persist `machine-id` from state after updating rootfs.
- Check whether stdout is piped instead of stderr (#51).
- Change slot db directory to `/var/lib/rugix` (was `/var/rugix` before).
- Only copy image when output path differs from system image path (#53).

## Version 0.8.2

- Prevent error during update installation when using multiple block indices.

## Version 0.8.1

- Fix caching issue where cache is always cleared regardless of whether Docker image changed.

## Version 0.8.0

Rename to Rugix.

Rugix Ctrl:

- New format for update bundles.
- Adaptive delta updates with HTTP range queries.
- Support for any update scenario, including non-A/B updates and incremental updates.
- Support for any bootloader and boot process through custom boot flows.
- New JSON-based system information format.

Rugix Bakery:

- Ability to run VMs.
- Integrated system testing framework.

## Version 0.7.5

- Fixes off-by-one error in partition table sanity check affecting GPT layouts.

## Version 0.7.4

- Add support for verifying the hash of updates via `--check-hash`.

## Version 0.7.3

- Fixes issues with incompatible partition layouts when upgrading from v0.6 (see #29).

**Additional Notes:** Flashing a device with a v0.7.3 image and then installing an update based on an older 0.7 version will fail for the `rpi-` targets.

## Version 0.7.2

- Fixes bootstrapping of foreign architectures with `binfmt_misc`.

## Version 0.7.1

- Add `unknown` target.
- Limit size of MBR partitions (fix).

## Version 0.7.0

New features:

- Official support for Alpine Linux and Debian.
- Support for EFI systems and integration with Grub.
- Configurable image layouts.

Breaking changes to the image building pipeline:

- The `boot_flow` option has been superseded by `target`.
- The `include_firmware` option has been removed. To include a firmware update for Raspberry Pi, use the `core/rpi-include-firmware` recipe.
- The following recipes have been renamed:
  - `core/raspberrypi` => `core/rpi-raspios-setup`
  - `core/pi-cleanup` => `core/rpi-raspios-cleanup`
  - `core/apt-cleanup` => `core/pkg-cleanup` (also supports `apk` now)
  - `core/apt-update` => `core/pkg-cleanup` (also supports `apk` now)
  - `core/apt-upgrade` => `core/pkg-upgrade` (also supports `apk` now)
- The following recipes have been removed:
  - `core/disable-swap` (now part of `rpi-raspios-cleanup` via parameter)

## Version 0.6.6

- Allow for deferred reboots into the spare partition set.
- Make streaming updates the default.

## Version 0.6.5

- Allow booting from external USB devices.
- Fix issues with Docker due to the usage of `chroot`.

## Version 0.6.4

- Allow `gz` compressed tarballs as base layer.
- Check root filesystem size when building an image.
- Ignore any files in the `layers` directory not ending with `.toml`.

## Version 0.6.3

- Allow local `.tar` files to be used as a layer.
- Patch `/etc/fstab` instead of overwriting it.

## Version 0.6.2

- Create directories when baking images.
- Ignore `.DS_Store` directories/files.

## Version 0.6.1

- Transparent decompression of XZ-compressed images.
- Switch to streaming updates in Rugpi Admin.

## Version 0.6.0

- Introduction of layers.
- Introduction of repositories.
- Backwards-incompatible changes to image building pipeline:
  - Layers instead of recipes in `rugpi-bakery.toml`.
  - Removal of default recipes. Recipes must be explicitly enabled.
  - Separate `images` sections in `rugpi-bakery.toml`.

## Version 0.5.0

- Support for all models of Raspberry Pi via U-Boot.
- Support for persisting the overlay by default.
- Experimental support for streaming updates.

## Pre-Releases (0.1 to 0.4)

- Initial experimental version.
