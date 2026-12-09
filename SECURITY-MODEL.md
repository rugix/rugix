# Rugix Security Model

This document describes what Rugix Ctrl, Rugix Bundler, and the Rugix bundle
format protect, against whom, and under which assumptions. It also contains the
cybersecurity risk assessment of these components. It is written for three
audiences:

- **Contributors and reviewers**, who judge every change against it.
- **Integrators**, who build products with Rugix and must know which protections
  Rugix provides and which ones their product provides.
- **Security researchers**, who can use it to tell a vulnerability from intended
  behavior before
  [reporting an issue](https://github.com/rugix/.github/blob/main/SECURITY.md).
  [What Is Not a Vulnerability](#what-is-not-a-vulnerability) summarizes the
  limits.

The model covers the code in this repository. Rugix Bakery and Rugix Admin have
their own trust boundaries and are covered separately.

## Security Context

Rugix Ctrl is a component of embedded Linux systems. It installs system and app
updates from update bundles, switches between redundant system partitions,
manages persistent state, and can run as the system's init process. It runs as
root. Rugix Ctrl is not an operating system: the operating system, its
hardening, and its other services come from the integrator. Rugix Bundler
builds, signs, inspects, and unpacks bundles on build hosts and in CI.

Three parties are involved in the use of Rugix:

- **Silitics** develops and releases Rugix.
- An **integrator** builds a product that contains Rugix, configures it, and
  signs the update bundles for its devices. Integrators hold their own signing
  keys; Silitics holds none of them.
- An **operator** runs the devices in the field and delivers bundles to them,
  for example through a fleet management service, an HTTP server, or a USB
  drive. The integrator and the operator are often the same company.

Rugix Ctrl delivers no bundles itself and does not talk to a backend. It
installs a bundle it is given if the bundle passes verification.

### Deployment Environments

**Embedded devices** run a system image that contains Rugix Ctrl, built for
example with Rugix Bakery or Yocto. Rugix Ctrl updates the whole system through
redundant slots and, optionally, manages state with a read-only system. This
model is written for this environment.

**Existing Linux systems** can run Rugix Ctrl from its Debian package to manage
apps, for example after installation with `installer/install-rugix-apps.sh`.
There, Rugix Ctrl neither updates the system, nor runs as init, nor manages
state. The protections for app bundles apply, but assumptions AS2 and AS6 depend
on how the host's administrator maintains the system, and threats T13 to T17 are
the host's responsibility.

### Assumptions

The protections in this document hold only if the product that contains Rugix
meets these assumptions.
[Requirements for Integrators](#requirements-for-integrators) turns them into
concrete steps.

| ID  | Assumption                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| AS1 | Root on the device is fully trusted. An attacker with root privileges can change any configuration and replace Rugix Ctrl itself; Rugix does not defend against such an attacker.                                                                                                                                                                                                                                                                                                                                            |
| AS2 | The device's Rugix configuration comes from the integrator: `/etc/rugix/ctrl.toml` with its trusted roots and signature policies, `/etc/rugix/daemon.toml`, the hooks in `/etc/rugix/hooks`, and the component declarations in `/etc/rugix/components` and `/usr/lib/rugix/components`. On embedded devices, these files are part of the system image. Components that boot scripts write to `/run/rugix/components` are trusted code of the image as well. Components declared by an app come from its verified app bundle. |
| AS3 | The integrator keeps its bundle signing keys secret and controls who can sign bundles.                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| AS4 | The device clock is approximately correct. Certificate validity is checked against it.                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| AS5 | Hooks, `execute` payload handlers, app orchestrator configurations, and the workloads in signed app bundles are the integrator's own code and are trusted like the system image.                                                                                                                                                                                                                                                                                                                                             |
| AS6 | Where attackers can gain physical access to devices, the product provides boot integrity, for example secure boot with a verified root filesystem and a bootloader that does not allow changes to the kernel command line, so that offline changes to the system partitions are detected.                                                                                                                                                                                                                                    |

## Design

### Components

| Component             | Role                                                                                                                                                   |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `rugix-ctrl`          | Device-side command line tool, init process, and privileged daemon. Installs bundles, manages boot slots and state, runs app workloads.                |
| `rugix-bundler`       | Build-side tool. Creates bundles from payloads, signs them or attaches external CMS signatures, verifies signatures, and inspects and unpacks bundles. |
| `rugix-bundle`        | Bundle format: reading, writing, block encoding, and signature handling.                                                                               |
| `rugix-pki`           | CMS signing and verification with X.509 certificate chain validation, including ML-DSA.                                                                |
| `rugix-boot`          | Readers and writers for bootloader environments (GRUB, U-Boot, Raspberry Pi tryboot).                                                                  |
| `rugix-store`         | Content-addressed store for app files and reusable bundle blocks; detects corrupted chunks.                                                            |
| `rugix-fs`            | File system helpers, including validation of relative paths that rejects traversal and symlinked components.                                           |
| `rugix-component-set` | Evaluation of component requirements and conflicts for compatibility checks and downgrade protection.                                                  |
| `rugix-disk`          | Partitioning and block device operations for bootstrapping, run as root on trusted input.                                                              |
| Other libraries       | The chunker for delta updates and shared command line helpers. They process only trusted input.                                                        |

### Interfaces

Each interface lists who can use it and the controls that apply. Untrusted
interfaces accept input from parties that may be attackers.

| Interface                            | Used by                                                    | Trust     | Controls                                                                                                                                                                                                                               |
| ------------------------------------ | ---------------------------------------------------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Bundle input of Rugix Ctrl           | Anyone who can deliver a file, a stream, or an HTTP(S) URL | Untrusted | Header verification before installation, per-block hash checks while streaming, and limits on metadata size, count, and nesting. See [Bundle Integrity](#bundle-integrity).                                                            |
| HTTP(S) transport                    | Update servers and anything on the network path            | Untrusted | TLS server certificates are verified against the operating system's trust store. Bundle integrity never depends on the transport. Range responses are validated, and retries and stalls are bounded.                                   |
| Command line                         | Root                                                       | Trusted   | None beyond root. Options can replace or skip the configured verification and checks: `--insecure-skip-bundle-verification`, `--insecure-allow-missing-block-index`, `--skip-compatibility-check`, `--root-cert`, and `--bundle-hash`. |
| Privileged daemon socket             | Members of the configured socket group                     | Partially | Socket permissions, peer credentials, and a policy with feature flags. See [Privileged Daemon](#privileged-daemon).                                                                                                                    |
| Configuration and components         | Integrator                                                 | Trusted   | Parsed against schemas. Unknown signature settings are rejected so that newer settings cannot be silently ignored.                                                                                                                     |
| Hooks and `execute` payload handlers | Integrator                                                 | Trusted   | Run as root. A failing pre-commit hook prevents a commit.                                                                                                                                                                              |
| Kernel command line                  | Bootloader                                                 | Trusted   | The init error shell is off unless `rugix.init.shell_on_error` is set.                                                                                                                                                                 |
| Bootloader environment               | Bootloader and Rugix Ctrl                                  | Trusted   | Parsers are fuzzed. Rugix Ctrl writes the environment to switch slots.                                                                                                                                                                 |
| Data partition                       | Rugix Ctrl, app workloads, and services that persist state | Partially | Rugix Ctrl validates relative paths and refuses symlinked path components where workloads could plant them. The store detects corrupted chunks.                                                                                        |
| App exports                          | Tools that make app services reachable                     | Untrusted | Exports carry no authentication. The tool that makes an export reachable decides who may reach it, and the workload authenticates its users.                                                                                           |
| Bundle input of Rugix Bundler        | Users who inspect, verify, or unpack bundles               | Untrusted | The same bundle reader and limits as Rugix Ctrl. `unpack` validates output paths and refuses symlinked components. `signatures verify` applies the device's checks.                                                                    |
| Signing input of Rugix Bundler       | Integrator's build environment                             | Trusted   | Rugix Bundler refuses signer certificates that devices would reject, and it refuses external signatures whose signed metadata does not belong to the bundle.                                                                           |

### Privileged Daemon

The daemon lets unprivileged clients ask Rugix Ctrl for privileged operations.
Its socket has mode `0660` and belongs to the configured group, in a directory
that only root or the daemon's user can change. The daemon identifies and logs
clients by their peer credentials, and clients refuse daemons that are neither
root nor themselves.

By default, a client can query the system and install bundles that pass
verification, from a stream or from a URL of its choice. Installing has effects
beyond writing data: an app installation activates the app, and a full system
installation reboots into the update unless the client chooses otherwise.
Requests for an immediate or deferred reboot, commits, resets, and other app
lifecycle operations each require a feature flag in `/etc/rugix/daemon.toml`.
Every option that replaces or skips verification or compatibility checks,
including a client-supplied bundle hash, requires `dangerously-insecure = true`.
Requests have size limits, HTTP settings are bounded, and a bundle must be
verified within `verification-timeout`.

### Update Flow

```mermaid
flowchart LR
    B["Build and sign<br/>(integrator, Rugix Bundler)"] -->|bundle| D["Delivery<br/>(fleet manager, HTTP, USB)"]
    D -->|untrusted bytes| V["Verify header<br/>(signatures or bundle hash)"]
    V -->|verified header| S["Stream payloads<br/>(per-block hash check)"]
    S -->|full system update| I["Write spare slot"]
    I --> R["Trial boot"]
    R -->|pre-commit hooks pass| C["Commit"]
    R -->|reboot without commit| O["Roll back"]
    S -->|incremental update| N["Install payloads in place<br/>(no trial boot)"]
    S -->|app update| G["Write app generation"]
    G --> A["Activate<br/>(try to restore previous on failure)"]
```

The trust boundary lies between delivery and verification. Everything before it,
including the fleet manager and the network, can be under an attacker's control
without affecting the integrity of what Rugix Ctrl installs, provided that
verification relies on signatures or on a bundle hash from a trusted source.

Only full system updates get the protection of redundant slots. Incremental
updates change the running system in place, without a trial boot or a commit.
App updates write a new generation and activate it; if activation fails, Rugix
Ctrl tries to restore the previous generation.

### Bundle Integrity

A bundle has a header, payload headers, and payloads. The header contains the
hashes of the payload headers and payloads, which in turn cover every block of
the payload data. These hashes form a hash tree whose root is the hash of the
header, the bundle hash. Component metadata for compatibility checks is part of
the header.

Rugix Ctrl verifies the header before it installs anything, in one of two ways:

- **Signatures.** The bundle's CMS signatures must satisfy one of the signature
  policies in `/etc/rugix/ctrl.toml`. Without signature settings, Rugix Ctrl
  refuses to install. Root can replace the configured roots with `--root-cert`,
  unless the configuration defines explicit policies.
- **Bundle hash.** The header must match a bundle hash given with
  `--bundle-hash`. An expected hash replaces the signature policies, including
  policies that require several signatures, so the hash must come from a source
  that an attacker cannot influence, such as a backend that authenticates itself
  to the device independently of bundle delivery.

After the header is verified, Rugix Ctrl checks every block against the hash
tree as it reads it, from the network, from a stream, or from local data reused
for delta updates. A block that fails its check is never used; Rugix Ctrl
fetches it again from another source or aborts. Payloads without a block index
could only be checked after they are written, so Rugix Ctrl refuses them unless
`--insecure-allow-missing-block-index` is given.

Static delta payloads are an exception to block-wise checking of what is
written. Rugix Ctrl reads the delta's source from a slot whose recorded content
matches the delta's input hash, applies the verified patch data, and streams the
reconstructed output to the target slot. It checks the output's hash at the end,
and a mismatch fails the installation before the slot is selected for booting.

A system bundle can contain `execute` payloads. Rugix Ctrl passes their verified
data to a handler command that the bundle names, which runs as root during
installation. Changes such a handler makes outside the target slot are not
covered by slot rollback. A signing key that a device trusts can therefore run
any code as root on it.

Signature verification works as follows:

- A signature is a CMS `SignedData` structure over the bundle's signed metadata,
  which contains the header hash. Rugix Ctrl considers at most 16 signatures of
  at most 64 KiB each.
- The signer certificate must chain to a configured root certificate and be
  valid at the device's current time, which is the time of installation, not of
  signing. It must not be a CA certificate, it must permit digital signatures if
  it declares key usage, and it must permit code signing if it declares extended
  key usage.
- The configuration can restrict the accepted key algorithms, for example to
  ML-DSA, and can define several signature policies. A bundle is accepted if it
  satisfies one policy, which means that a signature matches each of the
  policy's signer requirements. One signature can match several requirements, so
  a policy demands signatures from independent keys only if no single key can
  match all of its requirements, for example because each requirement has its
  own root.
- System and app bundles are verified with the same settings.
- Rugix Ctrl does not check certificate revocation.

## Threat Model

### Assets

| ID  | Asset                                                                                                      |
| --- | ---------------------------------------------------------------------------------------------------------- |
| AT1 | Integrity of the software that runs on the device: the system, apps, and their configuration.              |
| AT2 | The device's trust configuration: trusted roots, signature policies, components, and daemon policy.        |
| AT3 | The integrator's bundle signing keys. Rugix does not hold them, but the security of devices rests on them. |
| AT4 | Availability of the device: it boots a working system and stays updatable.                                 |
| AT5 | Confidentiality and integrity of persistent data on the device.                                            |
| AT6 | Integrity of Rugix release artifacts that integrators build into their products.                           |

### Threat Actors

| ID  | Actor                                                                                                                                    |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| TA1 | Network attacker: controls the network path, an update server, or a fleet management service.                                            |
| TA2 | Local unprivileged user or process on the device, including members of the daemon socket group and compromised services.                 |
| TA3 | Physical attacker with access to the device, its console, or its storage.                                                                |
| TA4 | Attacker who targets the integrator's signing process, for example to steal a signing key or to obtain a certificate that devices trust. |
| TA5 | Supply-chain attacker who targets Rugix's dependencies, build, or releases.                                                              |

Root on the device is out of scope (AS1).

### Trust Boundaries

| ID  | Boundary                                                                                                 |
| --- | -------------------------------------------------------------------------------------------------------- |
| TB1 | Bundle delivery to bundle verification. Crossed by every bundle, whatever its source.                    |
| TB2 | Unprivileged clients to the privileged daemon, across the daemon socket.                                 |
| TB3 | Build environment to device: the signing key and the trusted roots on the device decide what crosses it. |
| TB4 | Physical access to the device: console, kernel command line, and storage.                                |
| TB5 | App services to the networks of the device, through exports.                                             |
| TB6 | Silitics' releases and third-party dependencies to the integrator's build.                               |
| TB7 | Files that workloads and services can write to the root process that manages them.                       |

### Threats and Mitigations

Each threat starts from the stated actor's position. Likelihood rates how likely
such an attacker succeeds with the mitigations in place: low, medium, or high.
Impact rates the worst credible consequence for a device: low (degraded function
or exposure of non-sensitive data), medium (one device unavailable or a security
property weakened), or high (attacker code runs as root, a fleet can no longer
be updated, or sensitive data is exposed). Both ratings describe the residual
risk and assume that the integrator meets the
[requirements for integrators](#requirements-for-integrators) that a threat
names. [Risk Assessment](#risk-assessment) applies acceptance criteria to them.

Tests are named by their function. Unit tests live next to the code in
`crates/`; system tests that run Rugix Ctrl in a virtual machine live in
[`tests/`](tests); fuzz targets live in [`fuzz/`](fuzz).

| ID  | Threat                                                                                                                                                                      | Actor    | Assets        | Boundary | Likelihood | Impact | Mitigations                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Verification                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------------- | -------- | ---------- | ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T1  | Install a forged or modified bundle.                                                                                                                                        | TA1      | AT1, AT4      | TB1      | Low        | High   | The header is verified before anything is installed, by signatures that chain to a configured root or by a bundle hash from a trusted source. The header hash covers all payloads and component metadata.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | System: `test_rejected_bundles_leave_system_unchanged`. Unit: `tampering_is_reported_as_an_integrity_error`, `signatures_are_checked_against_policies`, `test_verify_wrong_root`, `signature_settings_decide_accepted_signatures`.                                                                                                                                                                                                                |
| T2  | Inject modified blocks while a bundle streams, for example through crafted HTTP range responses or corrupted local blocks used for delta updates.                           | TA1, TA2 | AT1           | TB1, TB7 | Low        | High   | Every block is checked against the verified hash tree before it is used. Rejected blocks are fetched again or the installation aborts. Invalid range responses end the download. Corrupted chunks in the store are detected.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Unit: `rejected_downloaded_block_is_retried`, `rejected_local_block_uses_a_priority_fallback`, `invalid_range_responses_are_terminal`, `corrupted_chunks_are_detected`.                                                                                                                                                                                                                                                                           |
| T3  | Exploit the parsers of bundles, signatures, or bootloader environments with malformed input, for example to corrupt memory or exhaust resources.                            | TA1, TA2 | AT1, AT4      | TB1      | Low        | High   | Rugix is written in Rust; the few `unsafe` blocks are confined to ioctls, process handling, and the environment, and do not parse bundle or signature input. Metadata has size, count, and nesting limits that apply before allocation. Decompression has a memory limit.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | Fuzz: `bundle_reader`, `cms_signature`, `boot_env`; CI runs each for 30 seconds on every pull request, which catches regressions but is not exhaustive. Unit: `malformed_and_truncated_bundle_corpus_returns_errors`, `decompressed_metadata_has_a_hard_size_limit`, `skip_rejects_unbalanced_and_excessively_nested_segments`, `oversized_signatures_are_ignored`, `reject_oversized_metadata_before_set_sorting`, `reject_excess_signer_infos`. |
| T4  | Make Rugix Ctrl or Rugix Bundler read, write, or delete files outside their directories through path traversal in bundle paths or symlinks planted in writable directories. | TA1, TA2 | AT1, AT5      | TB1, TB7 | Low        | High   | Paths from bundles and app configurations are validated as normal relative paths. Rugix refuses existing symlinked components where untrusted parties could plant them, and replaces symlinked parent directories of component files.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Unit: `rejects_unsafe_and_nonportable_paths`, `rejects_nested_existing_symlink_components`, `unpack_rejects_symlinked_payload_output_components`, `bundle_component_writer_replaces_symlinked_parent_directory`.                                                                                                                                                                                                                                  |
| T5  | Sign bundles with a certificate that should not sign updates, such as a CA certificate or a certificate issued for another purpose.                                         | TA4      | AT1           | TB3      | Low        | High   | Signer certificates must not be CAs, must allow digital signatures if they declare key usage, and must allow code signing if they declare extended key usage. Certificates without extended key usage are accepted, so a general-purpose CA can authorize more signers than intended; integrators use a dedicated update CA (R2).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Unit: `ineligible_signer_certificates_are_rejected`, `signer_certificate_usage_matches_device`.                                                                                                                                                                                                                                                                                                                                                   |
| T6  | Exploit a weak or broken signature algorithm, including a future attack by quantum computers.                                                                               | TA4      | AT1           | TB3      | Low        | High   | The configuration can restrict accepted key algorithms and require signatures with different algorithms from independent keys, for example ECDSA and ML-DSA, each under its own root. Unsafe parameters are rejected, and RSA PKCS #1 v1.5 requires an explicit opt-in.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Unit: `allowed_key_algorithms_apply_to_signer_and_chain`, `reject_ecdsa_and_ed25519_signature_parameters`, `test_rsa_pkcs1v15_opt_in`, `ml_dsa_87_signature_with_intermediates_verifies`, `signature_settings_decide_accepted_signatures`.                                                                                                                                                                                                        |
| T7  | Steal a signing key and sign malicious bundles, which can run code as root during installation.                                                                             | TA4      | AT1, AT3      | TB3      | Low        | High   | The likelihood rates the theft of a key that the integrator protects as R2 requires. Once an attacker holds a key that satisfies a policy on its own, its bundles verify like genuine ones. Rugix limits the damage: short-lived signer certificates expire, policies can require signatures from independent keys, and trusted roots can be replaced with an update (see [Signing Keys](#signing-keys)). Keys can stay in an HSM through external signing. Rugix Ctrl does not check revocation, so a stolen signer stays usable until its certificate expires or its root is removed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Key custody cannot be tested by Rugix. Unit: `test_verification_accepts_rotated_roots_in_either_order` shows that a device can trust an old and a new root at once; `signature_settings_decide_accepted_signatures` shows that a policy demands a matching signature for each signer requirement.                                                                                                                                                 |
| T8  | Install a validly signed bundle that does not belong to the device, for example an older version with known vulnerabilities, or an update for another product.              | TA1, TA2 | AT1, AT4      | TB1, TB2 | Medium     | High   | Rugix Ctrl rejects a bundle if the component set that would result from installing it is inconsistent with the policy components on the device (R3). A full system update replaces the system's components, so a required minimum version and product reject full system updates below the minimum or for another product. An app update replaces the components of the app it touches, and an incremental update replaces installed components with the same IDs; both are checked against all other installed components. A policy that conflicts with old versions of an app or an incremental component therefore rejects bundles that declare such a version, while the system's minimum and product requirement stay satisfied by the installed system. `require-bundle-components` only requires that a bundle carries component metadata, not a declaration for every payload. Separate roots per product keep bundles for other products out entirely (R2). Even with these measures, a vulnerable version stays installable until the integrator raises the minimum. Skipping the check requires root or `dangerously-insecure`, and the check does not govern the bootloader's fallback to the previous slot. | Unit: `replace_check_detects_os_downgrade_breaking_an_app`, `requirement_selectors_can_match_hardware_capabilities`, `system_update_candidate_replaces_system_components`, `incremental_update_candidate_replaces_declared_component_ids`, `component_metadata_policy_is_explicit_and_defaults_to_compatible`. No system test covers a configured minimum version end to end.                                                                     |
| T9  | Manipulate the device clock: set it back to make an expired signer certificate valid, or forward to make all certificates invalid and block updates.                        | TA1, TA2 | AT1, AT4      | TB1      | Low        | Medium | Certificate validity uses the device clock, so the integrator keeps it correct (AS4, R5). Changing the clock requires root or control over time synchronization. Expiry is a defense-in-depth measure; signatures still require a trusted root.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | No test checks that expired signer certificates are rejected; the check relies on the chain validation of `rustls-webpki`. The device's time source cannot be tested by Rugix.                                                                                                                                                                                                                                                                    |
| T10 | Prevent updates by withholding them or by serving outdated bundles.                                                                                                         | TA1      | AT4           | TB1      | Medium     | Medium | Outside Rugix's control: Rugix Ctrl installs what it receives and cannot know which version is current. A configured minimum version (T8) rejects updates below it that declare the constrained component; detecting withheld updates is the fleet manager's task.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Not testable in Rugix.                                                                                                                                                                                                                                                                                                                                                                                                                            |
| T11 | Use the privileged daemon to perform operations a local client should not perform.                                                                                          | TA2      | AT1, AT4      | TB2      | Medium     | Medium | Only members of the socket group can connect. Their default permissions are limited to queries and verified installations, with the effects described in [Privileged Daemon](#privileged-daemon). Every security override requires `dangerously-insecure`, and all other privileged operations require their own feature flag. The daemon refuses socket directories that others can change. A client can make the device fetch a URL of its choice, within bounded HTTP settings.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | System: `test_daemon_enforces_policy`. Unit: `default_policy_allows_queries_and_secure_installs`, `privileged_operation_families_require_their_own_feature`, `explicit_update_reboots_require_the_reboot_feature_but_defaults_do_not`, `every_install_security_override_requires_dangerously_insecure_mode`, `http_settings_are_bounded`, `socket_directories_must_be_trusted`, `only_root_and_the_caller_may_act_as_the_daemon`.                 |
| T12 | Block updates by holding the daemon or the update lock, for example with slow or oversized requests.                                                                        | TA2      | AT4           | TB2      | Medium     | Low    | Requests have size limits checked before allocation and deadlines for reading. A bundle must be verified within `verification-timeout`; only a client with a verified bundle holds the update lock, and it keeps the lock while its installation progresses. Closed connections cancel their operation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Unit: `request_reader_rejects_payloads_before_allocating_beyond_the_limit`, `requests_trickled_byte_by_byte_hit_the_deadline`, `stream_reads_end_at_the_verification_deadline`, `closed_connections_cancel_their_operation`.                                                                                                                                                                                                                      |
| T13 | Make a device unbootable through a faulty update or an interrupted installation.                                                                                            | TA1      | AT4           | TB1      | Medium     | Medium | A full system update writes the spare slot. The device boots it once on trial and returns to the previous slot unless the update is committed; pre-commit hooks can block a commit. An interrupted installation leaves the active slot untouched. Incremental updates and `execute` handlers change the system without this protection; making them safe is the integrator's task (R10).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | System: `test_update_rolls_back_unless_committed`, `test_forced_reboot_during_update_keeps_active_system`, `test_interrupted_switch_recovery_at_boot`.                                                                                                                                                                                                                                                                                            |
| T14 | Change the device's software, trust configuration, or data offline by modifying its storage.                                                                                | TA3      | AT1, AT2, AT5 | TB4      | Medium     | High   | Outside Rugix Ctrl's control. The product's boot integrity (AS6) covers the system partitions but not the data partition, which holds installed apps and persisted state. `luks2-tpm2` encryption bound to PCRs that reflect secure boot keeps data confidential, but LUKS2 does not detect modification of ciphertext. Integrators who need integrity of the data partition add it themselves, for example with dm-integrity through a custom driver.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | System: `test_tpm_unlocks_data_across_update`. Boot integrity and storage integrity are the product's and cannot be tested here.                                                                                                                                                                                                                                                                                                                  |
| T15 | Get a root shell through the console when initialization fails.                                                                                                             | TA3      | AT1           | TB4      | Low        | High   | The init error shell is off by default and requires `rugix.init.shell_on_error` on the kernel command line. Attackers who can edit the kernel command line are excluded by AS6.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | System: `test_init_error_without_shell_prints_opt_in_hint`, `test_init_error_shell_starts_after_keypress`.                                                                                                                                                                                                                                                                                                                                        |
| T16 | Keep unwanted changes on a device, for example after a service was compromised.                                                                                             | TA2      | AT1           | TB7      | Medium     | Medium | With state management in its default configuration, the root filesystem is read-only and a writable overlay is discarded on every boot. Only paths that the integrator declares persist. The `persist` overlay mode and the `force-persist-overlay` flag keep the overlay, so integrators do not use them in production (R4). A factory reset returns all state to defaults.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | System: `test_state_persists_across_updates_until_reset`.                                                                                                                                                                                                                                                                                                                                                                                         |
| T17 | Recover data from a decommissioned or transferred device.                                                                                                                   | TA3      | AT5           | TB4      | Medium     | High   | `rugix-ctrl data wipe` wipes and reformats the data partition. For LUKS2 partitions, it destroys the key, which makes the ciphertext unrecoverable. For plain partitions, it discards blocks where the storage supports it and reformats; flash storage may still hold old data. Custom drivers define their own wipe. Data outside the data partition is not covered. `rugix-ctrl state reset` resets state but keeps the volume.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | System: `test_data_wipe_recreates_volume`, `test_data_wipe_enrolls_new_key`, `test_state_reset_keeps_volume`. These tests show that a wipe creates a new volume and key; whether old data is unrecoverable depends on the storage and cannot be tested here.                                                                                                                                                                                      |
| T18 | Install a system update with a key that should only sign apps.                                                                                                              | TA4      | AT1, AT3      | TB3      | Medium     | High   | Rugix Ctrl applies the same signature settings to system and app bundles, so every trusted signer can sign both. Integrators protect app signing keys like system signing keys (R2).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Design limitation without a test.                                                                                                                                                                                                                                                                                                                                                                                                                 |
| T19 | Reach app services without authorization through exports.                                                                                                                   | TA1      | AT1, AT5      | TB5      | Medium     | Medium | Exports carry no authentication. Integrators bind services to `127.0.0.1` and expose them only through tools that authenticate users (R8).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Not testable in Rugix: access control belongs to the exposing tool and the workload.                                                                                                                                                                                                                                                                                                                                                              |
| T20 | Read bundle contents in transit, for example proprietary software.                                                                                                          | TA1      | AT1           | TB1      | Medium     | Low    | Bundles are not encrypted. HTTPS protects them in transit; integrators who need confidentiality protect the delivery channel themselves. The impact is low for Rugix's assets; integrators whose bundles contain secrets rate it for their product.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Not applicable: confidentiality of bundles is not a goal of the bundle format.                                                                                                                                                                                                                                                                                                                                                                    |
| T21 | Ship malicious code through a compromised dependency or a manipulated Rugix release.                                                                                        | TA5      | AT1, AT6      | TB6      | Low        | High   | Lockfiles pin all dependencies. CI checks advisories and licenses with `cargo-deny` and `osv-scanner` on every pull request and every night. Releases are built by CI from tags and published with SHA-256 checksums and CycloneDX SBOMs. Releases are not yet signed and carry no build provenance, so their integrity rests on the security of the GitHub organization and CI. The installer for existing Linux systems downloads the Rugix Ctrl package from GitHub without checking its checksum and installs Docker with Docker's installation script from its test channel, `test.docker.com`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | CI: the `Check and Lint` workflow.                                                                                                                                                                                                                                                                                                                                                                                                                |

### Layers of Protection

| Asset | Layers                                                                                                                                                                                                                |
| ----- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| AT1   | Header verification, per-block hash checks, path validation, compatibility and downgrade checks, daemon feature flags, trial boot with commit, read-only system with discarded overlay, the product's boot integrity. |
| AT2   | Configuration in the system image, read-only system, rejection of unknown signature settings, a daemon that cannot change trust configuration.                                                                        |
| AT3   | Integrator key custody, dedicated update CA, short-lived signer certificates, policies that require independent keys.                                                                                                 |
| AT4   | A/B slots with trial boot and rollback, pre-commit hooks, bounded network and daemon resources.                                                                                                                       |
| AT5   | Data partition encryption bound to secure boot, data wipe, path validation for files that workloads can write.                                                                                                        |
| AT6   | Pinned dependencies, advisory and license checks, CI-built releases with checksums and SBOMs.                                                                                                                         |

### What Is Not a Vulnerability

These behaviors are intended or outside Rugix's scope. If you are unsure whether
a finding falls under one of them, or if Rugix behaves differently than
described here, please report it privately anyway.

- Anything that requires root on the device (AS1), including changing the
  configuration or the trusted roots.
- Anything that the command line options for replacing or skipping verification,
  or `dangerously-insecure`, enable.
- Code that a validly signed bundle runs, including `execute` payload handlers
  and app workloads.
- Installing an older or foreign validly signed bundle that no configured
  component requirement forbids (T8).
- Accepting a signer whose certificate was compromised but has not expired (T7).
- Accepting a bundle that satisfies any one of several configured signature
  policies, for example a recovery policy (see [Signing Keys](#signing-keys)).
- Effects of an incorrect device clock (T9).
- Unencrypted bundle contents (T20) and unauthenticated exports (T19).
- Offline attacks on devices without boot integrity (T14).

## Security Requirements

### Security Capabilities

Rugix provides these capabilities to the products that contain it:

- **Authenticated updates:** every bundle is verified before installation, by
  signatures or by bundle hash. Only an explicit command line option or an
  explicitly enabled daemon setting can skip verification.
- **Integrity during installation:** every block is verified before it is used,
  including blocks reused from local data for delta updates.
- **Crypto agility:** configurable key algorithms, post-quantum signatures with
  ML-DSA, and policies that require signatures from independent keys.
- **Downgrade and compatibility protection:** minimum versions and hardware or
  product requirements through components, for all kinds of bundles that declare
  the relevant components.
- **Recovery:** full system updates with trial boot, commit, and automatic
  rollback; app activation that tries to restore the previous generation on
  failure.
- **Least privilege for local clients:** an unprivileged client can query the
  system and install verified bundles through the daemon, and nothing more
  unless the integrator enables it.
- **Known-good state:** a read-only system with a resettable overlay, declared
  persistence, factory reset, and data wipe.
- **Data at rest:** LUKS2 encryption of the data partition with a key sealed by
  a TPM 2.0.

### Requirements for Integrators

A product is protected as described here only if the integrator meets these
requirements. The [Rugix Ctrl documentation](https://rugix.org/docs/ctrl)
explains each setting.

| ID  | Requirement                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R1  | Configure trusted roots or signature policies in `/etc/rugix/ctrl.toml` ([Signed Updates](https://rugix.org/docs/ctrl/updates/signed-updates)). Never use the options that skip verification or `dangerously-insecure = true` on production devices. Pass `--bundle-hash` only with a hash from an authenticated source.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| R2  | Use a dedicated CA for update signing and a separate root per product or product line. Keep signing keys in an HSM or a protected CI environment, protect app signing keys like system signing keys, and issue short-lived signer certificates whose validity covers the time a bundle must stay installable. Consider policies that require signatures from independent keys, with a separate root for each requirement, and plan key recovery as described in [Signing Keys](#signing-keys).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| R3  | Declare the system version and the product as components in every full system update, and the versions of apps and incremental payloads in their bundles. On the device, add a policy component in `/etc/rugix/components` that requires the minimum system version and the product, and set `require-bundle-components = true`. Express minimums for apps and incremental components as conflicts with older versions, for example a conflict with `app.example` in versions `<2`, because a requirement on a component that a device does not have makes every update of that device fail until an update supplies the component. Bring installed components into compliance before raising several minimums at once, because each update is checked against all installed components ([Compatibility Checks](https://rugix.org/docs/ctrl/updates/compatibility)). Raise the minimums explicitly when a release fixes a vulnerability; committing an update does not raise them. Do not reuse the IDs of policy components in incremental bundles, because they replace installed components with the same ID. |
| R4  | Ship Rugix configuration, components, and hooks as part of the system image, and do not persist the paths that contain them. Keep the overlay in its default `discard` mode in production ([State Management](https://rugix.org/docs/ctrl/state-management)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| R5  | Keep the device clock correct, for example with authenticated time synchronization or a real-time clock.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| R6  | Install and maintain `ca-certificates` and any private CA certificates needed for HTTPS update servers.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| R7  | Add only trusted users and services to the daemon socket group; they can install verified bundles, which activates verified apps and reboots into full system updates. Enable daemon features only where the device's workflow needs them ([Privileged Operation Daemon](https://rugix.org/docs/ctrl/reference/privileged-daemon)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| R8  | Bind exported services to `127.0.0.1` and make them reachable only through tools that authenticate users ([Exports](https://rugix.org/docs/ctrl/next/application-management/exports)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| R9  | Where physical access is a threat, enable secure boot with a verified root filesystem and a locked kernel command line, encrypt the data partition with `luks2-tpm2` bound to PCRs that reflect secure boot, such as PCR 7, add integrity protection for the data partition where needed, and leave `rugix.init.shell_on_error` unset ([Kernel Command Line](https://rugix.org/docs/ctrl/reference/kernel-command-line)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| R10 | Add pre-commit hooks that check the device's essential functions, including its ability to receive further updates ([Hooks](https://rugix.org/docs/ctrl/reference/hooks)). Make incremental updates and `execute` payload handlers safe to repeat and their side effects recoverable, because they bypass trial boot.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| R11 | Before decommissioning or transferring a device, run `rugix-ctrl data wipe`. Use an encrypted data partition if old data must be unrecoverable, and erase data outside the data partition with platform-specific means.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| R12 | Ship fixed versions of Rugix in the product's updates, keep devices on a supported Rugix release line, and monitor Rugix's security advisories and SBOMs.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| R13 | Harden the operating system of the product. Do not ship example or development images, such as unhardened images built with Rugix Bakery's defaults, as products.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |

## Risk Assessment

This section is the cybersecurity risk assessment of Rugix Ctrl, Rugix Bundler,
and the bundle format as components. It builds on the threat model above. The
classification of these components under the EU Cyber Resilience Act and
Silitics' role, as manufacturer or as open-source software steward, are decided
outside this document. The expected time in use has not been determined yet, so
the assessment is incomplete for the purposes of Article 13 until it is.

### Intended Purpose and Use

Rugix Ctrl's intended purpose is to install authenticated system and app updates
on embedded Linux devices robustly, and to manage their state, as a component of
the integrator's product. Rugix Bundler's intended purpose is to build and sign
the bundles for these updates. Reasonably foreseeable uses include delivery
through fleet management services, HTTP servers, and removable media, manual
installation by service technicians, and app management on existing Linux
systems.

Reasonably foreseeable misuse includes:

- skipping verification or enabling `dangerously-insecure` in production (T1,
  T11; R1),
- signing with a general-purpose CA or with keys that are not protected (T5, T7;
  R2),
- deploying without configured minimum versions (T8; R3),
- adding untrusted users to the daemon socket group (T11; R7),
- leaving `rugix.init.shell_on_error` or a persistent overlay enabled in
  production (T15, T16; R4, R9),
- exposing exported services without authentication (T19; R8), and
- shipping development or example images as products (R13).

### Operational Environment and Time in Use

Devices that contain Rugix Ctrl are typically networked, physically accessible
to their users, often unattended, and in service for many years. Silitics has
not yet determined the expected time in use that this assessment assumes, nor
the support period that follows from it.

### Method and Acceptance

The threat model identifies assets, threat actors, trust boundaries, and
threats, and rates the residual risk of each threat by likelihood and impact,
with the integrator requirements that it names in place. A residual risk is
acceptable if its likelihood is low, if its impact is low, or if its likelihood
is medium, its impact at most medium, and an integrator requirement addresses
it. Residual risks outside these criteria are accepted only as listed below,
with their reason. The list also records known limitations that the criteria
would accept, so that they are decided explicitly.

The Product Owner accepts residual risks and reviews this assessment before each
minor or major release.

### Accepted Residual Risks

| Threat | Residual risk                                                                                                                                                                                            | Reason for acceptance                                                                                                                                                                                   |
| ------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T5     | Certificates without extended key usage can sign.                                                                                                                                                        | Requiring the code-signing extended key usage would break existing deployments that sign without it; R2 requires a dedicated update CA, which limits the certificates that can chain to a trusted root. |
| T8     | A vulnerable version stays installable until the integrator raises the minimum, and a version-based conflict cannot match a component that an app or incremental bundle does not declare with a version. | Rugix cannot know which versions are vulnerable for a product; the minimum and the declared components are the integrator's decisions under R3.                                                         |
| T10    | Withheld updates are not detected.                                                                                                                                                                       | Rugix Ctrl cannot know which version is current; detecting withheld updates is the task of the fleet manager that delivers them.                                                                        |
| T14    | Offline modification of storage, including the data partition.                                                                                                                                           | Boot and storage integrity are properties of the product's platform; R9 addresses them.                                                                                                                 |
| T17    | Plain data partitions may retain data after a wipe.                                                                                                                                                      | Unrecoverable erasure of flash storage requires encryption or hardware support; R11 requires encryption where it matters.                                                                               |
| T18    | App signers can sign system updates.                                                                                                                                                                     | Separate trust domains for apps are not implemented; R2 requires equal protection of all signing keys.                                                                                                  |
| T21    | Releases are unsigned and without provenance, and the installer for existing Linux systems does not check checksums and uses Docker's test channel.                                                      | Signing and provenance are planned for the release pipeline; the installer fixes are pending. Until then, release integrity rests on the GitHub organization and CI.                                    |

### Essential Requirements

The table assesses, for each essential requirement of Annex I, Part I, of the
Cyber Resilience Act, whether it applies to Rugix's technical functions, how
Rugix addresses it, which part of this document supports the assessment, and
what remains with the product that contains Rugix. It records technical
applicability and implementation; it is not a declaration of conformity.

| Requirement                                       | Applies to Rugix | How Rugix addresses it                                                                                                                                                                                                                                 | Evidence                                    | Left to the product                                                                                                                              |
| ------------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| (1) Cybersecurity appropriate to the risks        | Yes              | Security by design as described in this model.                                                                                                                                                                                                         | This model, its tests, and this assessment. | The product's own risk assessment, which can build on this one.                                                                                  |
| (2)(a) No known exploitable vulnerabilities       | Yes              | Checks dependencies against advisory databases on every pull request and every night. A release is published only after these checks pass, with exceptions recorded in `deny.toml` and `osv-scanner.toml`, together with SBOMs for further monitoring. | T21, `.github/workflows/build.yml`.         | Keeping Rugix up to date (R12).                                                                                                                  |
| (2)(b) Secure by default, reset to original state | Yes              | Verification is mandatory, daemon features are off by default, and factory reset returns state to defaults.                                                                                                                                            | T1, T11, T16.                               | Configuring roots and downgrade protection (R1, R3).                                                                                             |
| (2)(c) Security updates                           | Yes              | Provides authenticated updates for the product. Fixes for Rugix itself reach devices in the integrator's next system image or through the Debian package.                                                                                              | T1, T2, T13.                                | Delivering updates, enabling automatic security updates by default with an easy opt-out, notifying users, and letting them postpone updates.     |
| (2)(d) Protection from unauthorized access        | Yes              | Enforces bundle signatures and daemon access control, and logs installations, verification failures, and the identity of daemon clients.                                                                                                               | T1, T11.                                    | Device accounts, the daemon group (R7), exports (R8), and reporting of unauthorized access.                                                      |
| (2)(e) Confidentiality                            | Partly           | Encrypts the data partition. Bundles are not encrypted, because their confidentiality is not a goal of the bundle format.                                                                                                                              | T14, T20.                                   | Enabling encryption (R9) and confidential delivery where needed.                                                                                 |
| (2)(f) Integrity                                  | Yes              | Verifies bundles through signatures and the hash tree, provides a read-only system with a resettable overlay, and logs failed verification.                                                                                                            | T1, T2, T4, T16.                            | Boot integrity (R9) and reporting of detected corruption.                                                                                        |
| (2)(g) Data minimization                          | Yes              | Processes only bundles, its configuration, and the state it manages. Its logs contain installation events and the user and process IDs of daemon clients. Sends no data to Silitics.                                                                   | Design.                                     | Retention of logs and app data.                                                                                                                  |
| (2)(h) Availability of essential functions        | Yes              | Provides full system updates with trial boot and rollback and bounds network and daemon resources.                                                                                                                                                     | T12, T13.                                   | Pre-commit health checks and safe incremental updates (R10).                                                                                     |
| (2)(i) Impact on other devices and networks       | Yes              | Makes outgoing requests only for bundles it is asked to install, with bounded retries and concurrency.                                                                                                                                                 | T11.                                        | Choosing which clients may request downloads (R7).                                                                                               |
| (2)(j) Limited attack surface                     | Yes              | Has no network listener; the daemon socket is local and optional, and options that weaken verification are explicit.                                                                                                                                   | Interfaces.                                 | Disabling unneeded daemon features and exports.                                                                                                  |
| (2)(k) Exploitation mitigation                    | Yes              | Memory-safe implementation, input limits, fuzzing, and a read-only system.                                                                                                                                                                             | T3, T16.                                    | Hardening the operating system (R13).                                                                                                            |
| (2)(l) Recording of security-relevant activity    | Yes              | Logs installations, verification results, and daemon client identities.                                                                                                                                                                                | Design; not covered by tests.               | Collecting and monitoring logs, and the user's option to opt out.                                                                                |
| (2)(m) Secure removal of data and settings        | Partly           | Wipes the data partition, with cryptographic erasure for encrypted partitions.                                                                                                                                                                         | T17.                                        | Removing data outside the data partition, using encryption where data must be unrecoverable, and secure transfer of data where applicable (R11). |

The vulnerability handling requirements of Annex I, Part II, concern Silitics'
processes rather than the components. The
[security policy](https://github.com/rugix/.github/blob/main/SECURITY.md)
describes how Silitics receives, fixes, and discloses vulnerabilities.

## Critical Paths

Changes to these paths need a person's review because they implement the
protections above:

- `crates/libs/rugix-bundle/`: the bundle format, reader, block encoding, and
  signature handling.
- `crates/libs/rugix-pki/`: signing and verification.
- `crates/libs/rugix-boot/`: bootloader environment parsers.
- `crates/libs/rugix-fs/`, `crates/libs/rugix-store/`: path validation and the
  store.
- `crates/libs/rugix-component-set/`: compatibility and downgrade decisions,
  together with the version comparison of the `anyver` crate it uses.
- `crates/libs/rugix-disk/`: partitioning and block device operations.
- `crates/apps/rugix-ctrl/`: all of Rugix Ctrl, which runs as root.
- `crates/apps/rugix-bundler/src/signatures.rs`,
  `crates/apps/rugix-bundler/src/unpack.rs`: signing and unpacking.
- `installer/` and `packaging/`.
- `fuzz/`, `deny.toml`, `osv-scanner.toml`, `Cargo.lock`, and
  `.github/workflows/`.
- This document.

## Signing Keys

Silitics holds no keys that devices trust. Bundle signing keys and trusted roots
belong to integrators.

Rugix releases are published as GitHub releases with a `SHA256SUMS` file and
CycloneDX SBOMs. Release artifacts are not yet signed, so their integrity rests
on the security of the GitHub organization and CI. Test certificates and keys in
this repository are for tests only.

Integrators rotate and revoke their keys as follows:

- **Signer certificates:** issue them with short validity and replace them
  before they expire. Because devices check validity at installation, a bundle
  that depends on an expired signer certificate can no longer be installed,
  unless another set of its signatures satisfies a policy or an authenticated
  bundle hash authorizes it. Choose a validity that covers how long bundles stay
  in distribution, for example on removable media, or sign bundles again.
- **Roots:** ship a full system update that trusts the old and the new root,
  sign later bundles under the new root, and remove the old root once all
  devices have the update. Raise the minimum version (R3) in the update that
  removes the old root, so that the earlier update, which still trusts the old
  root, cannot be installed again.
- **Compromise:** Rugix Ctrl does not check revocation. Remove the compromised
  root with an update that satisfies the signature policy already on the
  devices, raise the minimum version in the same update, and let compromised
  signer certificates expire. Provision a recovery route in advance that stays
  satisfiable after the losses you plan for. Policies whose requirements no
  single key can match limit what one stolen key can authorize, but they block
  recovery if a required key is lost. A second policy for offline recovery keys
  keeps recovery possible, but it is an additional way to authorize any bundle,
  so it needs the strongest custody, ideally several offline keys under separate
  roots. If no trusted update path remains, devices must be reprovisioned.

## Support Period

Silitics releases security fixes for the newest minor release line of Rugix Ctrl
and Rugix Bundler, as the
[security policy](https://github.com/rugix/.github/blob/main/SECURITY.md)
states. A support period with an end date has not been published yet.

## Maintaining This Model

A change that adds or modifies a trust boundary, an authentication mechanism, a
cryptographic protocol, or the update mechanism must update this document in the
same pull request. Before each minor or major release, the Product Owner reviews
the document and the risk assessment against the changes since the previous
release, checks that every new interface has an entry and every mitigation a
test or a reason why none is possible, and confirms in the release approval that
the document is current.
