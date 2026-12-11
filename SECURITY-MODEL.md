# Rugix Security Model

This document describes what Rugix Ctrl, Rugix Bundler, and the Rugix bundle
format protect, against whom, and under which assumptions. It is written for
three groups of readers:

- **Contributors and reviewers** judge every change against it. The code that
  implements its protections is listed in [`CODEOWNERS`](.github/CODEOWNERS).
- **Integrators** who build products with Rugix learn which protections Rugix
  provides and which ones their product must provide. The
  [security guide](https://rugix.org/docs/ctrl/next/integration/security)
  explains how to configure a product accordingly.
- **Security researchers** can tell a vulnerability from intended behavior.
  [What Is Not a Vulnerability](#what-is-not-a-vulnerability) summarizes the
  limits. Report vulnerabilities privately, as the
  [security policy](https://github.com/rugix/.github/blob/main/SECURITY.md#reporting-a-vulnerability)
  describes.

The model covers the code in this repository as of the next release: Rugix
Ctrl, Rugix Bundler, the bundle format, and the libraries they share. Rugix
Bakery and Rugix Admin are covered separately. The installer in
[`installer/`](installer) sets up development and evaluation systems and is not
covered. The main part covers updates and apps, which every product that uses
Rugix relies on. [State Management](#state-management) covers optional
functions and applies only to products that use them.

## Security Context

Rugix Ctrl installs authenticated system and app updates on embedded Linux
devices and recovers from failed updates. It runs as root and is a component of
the integrator's product: the operating system, its hardening, and its other
services come from the integrator. Rugix Ctrl has no backend of its own. It
installs bundles from files, streams, or HTTP(S) URLs that it is given, but it
does not choose update servers, poll for updates, or report to a service.
Rugix Bundler builds, signs, encrypts, and inspects bundles on build hosts and
in CI.

**Silitics** develops Rugix. An **integrator** builds a product with it,
configures it, and holds the keys that sign and encrypt the product's bundles;
Silitics holds none of them. An **operator** delivers bundles to devices, for
example through a fleet management service, an HTTP server, or a USB drive.

On **embedded devices**, Rugix Ctrl is part of the system image and can use all
of its functions. On **existing Linux systems**, it runs from its Debian package
and only manages apps; the State Management part does not apply there. Devices
are often networked, physically accessible, unattended, and in service for ten
years or longer. Rugix is designed for this: signature algorithms and trusted
roots can be replaced with an update, and rollback protection keeps fixed
vulnerabilities from returning.

### Assumptions

The protections hold only if the product meets these assumptions.
[Requirements for Integrators](#requirements-for-integrators) turns them into
concrete steps.

- **AS1:** Root on the device is fully trusted. Rugix does not defend against
  an attacker with root privileges.
- **AS2:** Rugix's configuration comes from the integrator, as part of the
  system image on embedded devices: `/etc/rugix/ctrl.toml`,
  `/etc/rugix/daemon.toml`, the hooks, the system and state configuration, and
  the scripts of custom boot flows and data partition drivers.
- **AS3:** The integrator keeps its signing keys and pre-shared keys secret and
  controls who can sign bundles.
- **AS4:** The device clock is approximately correct.
- **AS5:** Hooks, update handlers, app orchestrator configurations, and the
  workloads in signed app bundles are the integrator's own code.
- **AS6:** Where attackers can gain physical access, the product provides boot
  integrity, for example secure boot with a verified root filesystem and a
  locked kernel command line.
- **AS7:** Only root can write Rugix's management state, such as app
  generations, the payload database, and the flags that control resets, wipes,
  and reboots.

### Threat Actors

- **TA1:** Network attacker: controls the network path, an update server, a
  fleet management service, or removable media.
- **TA2:** Local unprivileged user or process, including members of the
  daemon's socket group and compromised services.
- **TA3:** Physical attacker with access to the device, its console, or its
  storage.
- **TA4:** Attacker who targets the integrator's signing process.
- **TA5:** Supply-chain attacker who targets Rugix's dependencies, build, or
  releases.

## Security Objectives

These are the guarantees that Rugix makes under the assumptions above.
[`tests/README.md`](tests/README.md) lists, for the first four, the tests that
try to defeat them.

- **O1: Authenticity.** Nothing from a bundle takes effect on a device unless
  the bundle's header is authentic: its signatures satisfy a configured
  signature policy, it matches a bundle hash given by root or by an admitted
  daemon request, or root explicitly skips verification of an unencrypted
  bundle.
- **O2: Integrity.** A payload block reaches its target only after it matches
  its hash in the authentic header. The output of a delta payload is recorded
  and selected for booting only after it matches its declared hash.
- **O3: Confidentiality.** The content of an encrypted bundle is readable only
  with its content key, which devices obtain from a key envelope for one of
  their pre-shared keys. Rugix Ctrl decrypts a bundle only after its header is
  authentic.
- **O4: Rollback protection.** With a configured product and minimum versions,
  Rugix Ctrl refuses bundles for other products and below the minimum, before
  it reads any payload. It checks app generations again when they are
  explicitly activated or rolled back to.
- **O5: Recoverable system updates.** A failed or interrupted full system
  update leaves the device booting its previously committed system. Changes
  that update handlers make outside the target slot are not undone.
- **O6: Least privilege for local clients.** By default, a client of the
  privileged daemon can query the system and install bundles that pass O1 to
  O4, and nothing more. No client can replace or skip a check that decides
  what the device trusts.
- **O7: Bounded input handling.** Malformed input from untrusted sources
  causes an error. Rugix limits the size, count, and nesting of metadata before
  it allocates for it, and the daemon limits requests, downloads, and waits.

Rugix does not aim to protect against root, detect withheld updates, hide the
size or structure of bundles, check certificate revocation, provide boot
integrity, or authenticate the users of app services.

## Design

### Trust Boundaries

```mermaid
flowchart LR
    subgraph build["Build environment (integrator)"]
        K["Signing and content keys"]
        B["Rugix Bundler"]
    end
    subgraph delivery["Delivery (untrusted)"]
        D["Fleet manager, HTTP, USB"]
    end
    H["Console, storage"]
    subgraph device["Device"]
        subgraph root["Root"]
            C["Trusted core"]
            R["Rugix Ctrl"]
        end
        L["Local clients"]
        W["App workloads, services"]
        P["Data partition"]
    end
    X["Networks"]
    U["Releases and dependencies"]
    K -- "TB3: signatures" --> B --> D
    D -- "TB1" --> C --> R
    H -- "TB4" --> root
    L -- "TB2: daemon socket" --> R
    W --> P -- "TB7" --> R
    X -- "TB5: tools acting on exports" --> W
    U -- "TB6" --> B
    U -- "TB6" --> R
```

- **TB1:** Bundle delivery to the trusted core, crossed by every bundle and key
  envelope.
- **TB2:** Unprivileged clients to the privileged daemon.
- **TB3:** Build environment to device. The signing keys and the device's
  trusted roots decide what crosses it.
- **TB4:** Physical access: console, kernel command line, and storage.
- **TB5:** Networks to app services, through tools that make the services
  declared as exports reachable.
- **TB6:** Releases and third-party dependencies to the integrator's build.
- **TB7:** Data that workloads can write to root processes that read the same
  storage, such as blocks reused for delta updates and persistent state.

### Entry Points

- **Bundles and key envelopes** (untrusted): files, streams, and HTTP(S)
  downloads. The trusted core parses them within limits, authenticates the
  header before it decrypts or interprets anything else, and verifies every
  block. TLS server certificates are checked, but bundle integrity never
  depends on the transport.
- **Privileged daemon socket** (partially trusted): members of the configured
  socket group. See [Privileged Daemon](#privileged-daemon).
- **Command line** (trusted): root. Options can replace or skip checks.
- **Configuration, hooks, and update handlers** (trusted): the integrator.
  Unknown signature and version settings are rejected, so that restrictions
  added by later versions are never silently ignored.
- **Bootloader environment** (trusted): written by Rugix Ctrl to switch slots.
  Its parsers are fuzzed.
- **Local data for delta updates** (partially trusted): reused blocks are
  verified like downloaded ones.
- **App exports** (metadata): Rugix Ctrl only reports the services that an app
  declares and exposes nothing itself. The integrator is responsible for the
  tools that act on exports (R8).
- **Bundle input of Rugix Bundler** (untrusted): the same trusted core and
  limits as Rugix Ctrl.

### Update Flow

```mermaid
flowchart LR
    D["Delivery"] -->|untrusted bytes| P["Parse metadata<br/>(within limits)"]
    P --> A["Authenticate header"]
    A --> E["Decrypt<br/>(if encrypted)"]
    E --> M["Check product and<br/>minimum versions"]
    M --> S["Stream payloads<br/>(per-block hash check)"]
    S -->|full system update| I["Write spare slot,<br/>trial boot, commit"]
    S -->|incremental update| N["Install in place"]
    S -->|app update| G["Write and activate<br/>app generation"]
```

Delivery can be under an attacker's control without affecting the integrity of
what Rugix Ctrl installs. An attacker there can still withhold bundles (T7) or
choose among authentic bundles that pass rollback protection (T4). Only full
system updates get the protection of redundant slots: incremental updates
change the running system in place, and app updates fall back to the previous
generation on a best-effort basis.

### Enforcement in Code

The trusted core (`rugix-bundle-core`) performs no I/O, forbids `unsafe` code,
and enforces TB1 with types. A parsed bundle is opaque.
`ParsedBundle::authenticate` returns an `AuthenticBundle`, which alone can be
decrypted and whose payload verifiers alone yield blocks that installers
accept. `ParsedBundle::inspect` returns an `InspectedBundle` for tools; its
blocks carry a different trust marker and cannot reach an installer. Before
Rugix Ctrl selects a boot slot or completes an app generation, the authentic
bundle checks that every payload was verified.

Only `src/trust.rs`, which loads the trust configuration and reads the clock,
and `src/operations/install/overrides.rs`, which converts the overrides of
root or of an admitted daemon request, create values that widen trust. A
Clippy lint in [`clippy.toml`](clippy.toml) denies these constructors
elsewhere, and compile-fail tests check the type boundary.

### Bundle Authentication and Encryption

A bundle's header contains the hashes of its payloads, which cover every block,
together with its version, products, and, if encrypted, a commitment to its
content key. The hash of the header, the bundle hash, therefore covers the
whole bundle.

A signature is a CMS signature over the header hash. It counts only if its
signer certificate chains to a configured root, is valid according to the
device clock, is not a CA certificate, and permits digital signatures and code
signing where it declares key usages. Certificates without extended key usage
are accepted: the root decides what a certificate may sign. A bundle is
accepted if its signatures satisfy one of the configured policies, which can
restrict key algorithms and require signatures from independent keys.
Revocation is not checked.

Root can instead pass a bundle hash, which replaces the signature policies and
must therefore come from a trusted source, or skip verification of an
unencrypted bundle.

An encrypted bundle hides its header, payload headers, and blocks under a
random content key. Key envelopes wrap the content key for holders of
pre-shared keys. Rugix Ctrl decrypts only after the header is authentic and
accepts a content key only if it matches the signed commitment, so a forged
envelope can only make an installation fail.

### Payload Integrity

Rugix Ctrl checks every block against the authentic header as it reads it,
from the network, a stream, or local data reused for deltas, and never uses a
block that fails. Static delta output is checked as a whole before the slot is
recorded or selected for booting.

Update handlers of `execute` payloads run as root, and app workloads run with
the privileges their orchestrator configuration grants. A signing key that a
device trusts can therefore run any code as root on it, whatever type of
bundle it signs.

### Rollback Protection

If `/etc/rugix/ctrl.toml` sets a product, system bundles must list it and app
bundles must list it or no product. Minimum versions apply to full and
incremental system bundles and per app. Rugix Ctrl records each app
generation's version and checks it again on explicit activation and rollback;
an active generation keeps running after its minimum is raised. Minimums live
in the system image, so installing a higher version does not raise them, and
the bootloader's fallback after a failed trial boot is not checked.

### Privileged Daemon

The daemon serves clients in a configured socket group and identifies them by
their peer credentials. By default, a client can query the system and install
bundles that pass O1 to O4, from a stream or a URL. Installing an app activates
it, and installing a system update reboots into it, unless the client chooses
otherwise. A URL can name any destination the device can reach. Other
operations need a feature flag, and every option that replaces or skips a check
needs `dangerously-insecure = true`.

### Secure Defaults

| Setting | Default | To weaken or enable |
| --- | --- | --- |
| Bundle authentication | Required | Root option, or `dangerously-insecure` for daemon clients |
| Optional daemon operations | Disabled | Feature flag in `daemon.toml` |
| Signature settings | None, so only root-authorized bundles install | Configure roots or policies (R1) |
| Product and minimum versions | None | Configure in `ctrl.toml` (R3) |
| Bundle encryption | Off | Encrypt when building, configure keys on devices (R14) |

The last three depend on the product, so Rugix cannot choose them.

## Threats

Each threat names the actor, the mitigation, what remains for the integrator,
and how the mitigation is verified. For O1 to O4,
[`tests/README.md`](tests/README.md) lists the tests.

### Bundle Delivery (TB1)

- **T1: Install a forged or modified bundle** (TA1). Mitigated by O1.
  Verification: [Authenticity](tests/README.md#authenticity).
- **T2: Inject modified blocks while a bundle streams,** through range
  responses or reused local blocks (TA1, TA2). Mitigated by O2. Verification:
  [Integrity](tests/README.md#integrity).
- **T3: Exploit parsers with malformed input** (TA1, TA2). Mitigated by O7,
  Rust, and a trusted core without `unsafe` code. Verification: unit tests and
  the fuzz targets in [`fuzz/`](fuzz), which CI runs briefly on every pull
  request.
- **T4: Install an authentic bundle that does not belong to the device,** such
  as an older vulnerable version or one for another product (TA1, TA2).
  Mitigated by O4 with R3, and by separate roots per product (R2). A
  vulnerable version stays installable until the integrator raises the
  minimum. Verification: [Rollback Protection](tests/README.md#rollback-protection).
- **T5: Read the content of an encrypted bundle** (TA1). Mitigated by O3 with
  R14. Verification: [Confidentiality](tests/README.md#confidentiality).
- **T6: Make a device decrypt before authentication or into other content**
  with a forged envelope (TA1, TA2). Mitigated by O3. Verification:
  [Confidentiality](tests/README.md#confidentiality).
- **T7: Withhold updates or serve outdated ones** (TA1). Outside Rugix's
  function; minimum versions refuse bundles below them, and detecting withheld
  updates is the fleet manager's task.
- **T8: Learn which parts of an encrypted release changed** from sizes or delta
  download ranges (TA1). Not mitigated; this is a non-goal.

### Signing (TB3)

- **T9: Sign with a certificate that should not sign updates** (TA4). The
  trusted root is the control (R2); key usage checks add defense in depth.
  Verification: unit tests of `rugix-pki`.
- **T10: Exploit a weak signature algorithm,** including future quantum
  attacks (TA4). Policies can restrict algorithms and require independent
  signatures, for example ECDSA and ML-DSA. Verification: unit tests of
  `rugix-pki` and the trusted core.
- **T11: Steal a signing key** (TA4). A key that satisfies a policy can run any
  code as root, whatever bundles it is meant for. Key custody is the
  integrator's (R2); short-lived certificates, independent signatures, and
  root rotation limit the damage, as the
  [security guide](https://rugix.org/docs/ctrl/next/integration/security#recovering-from-a-key-compromise)
  describes.
- **T12: Manipulate the device clock** to revive an expired certificate or
  block updates (TA1, TA2). Requires root or control over time synchronization
  (R5). Verification: [Authenticity](tests/README.md#authenticity).

### Local Clients (TB2)

- **T13: Use the daemon for operations a client should not perform,** or to
  send requests from the device's network position (TA2). Mitigated by O6 with
  R7. Verification: `test_ctrl_daemon.py` and unit tests of the daemon.
- **T14: Block updates by holding the daemon or the update lock** (TA2).
  Requests are bounded, only authenticated bundles take the lock, and closed
  connections cancel their operation; R7 limits who can delay updates.
  Verification: unit tests of the daemon.

### Availability, Exports, and Supply Chain

- **T15: Make a device unbootable through a faulty or interrupted update.**
  Mitigated by O5 with R10. Incremental updates and update handlers are not
  protected by slots. Verification: `test_update_bundle.py` and
  `test_update_interruption.py`.
- **T16: Reach app services that a tool exposes based on their exports**
  (TA1). Rugix exposes nothing; R8 makes the integrator responsible for the
  exposing tools.
- **T17: Ship malicious code through a dependency or a manipulated release**
  (TA5). See [Development and Release](#development-and-release); integrators
  verify releases (R12).

## State Management

With state management, Rugix Ctrl runs as the system's init process. It mounts
the system read-only with an overlay that is discarded on every boot by
default, keeps only paths that the integrator declares as persistent, and
manages the data partition. The data partition can be plain or encrypted with
LUKS2, with a key that a TPM 2.0 seals, or handled by a custom driver.
`rugix-ctrl state reset` returns state to its defaults; `rugix-ctrl data wipe`
wipes and recreates the data partition on the next boot, destroying the key of
an encrypted one. Init does not start a system whose initialization failed and
offers an error shell only if the kernel command line enables it.

It adds two objectives:

- **O8: Known-good state.** The system is read-only, changes outside declared
  persistent paths are discarded on every boot, and a reset or a wipe returns
  the device to a defined state.
- **O9: Data at rest.** The data partition can be encrypted with a key sealed by
  a TPM 2.0, so that its content is unreadable when the storage is removed.

Its entry points are the kernel command line, the configuration partition with
the markers that init reads, and the data partition, which workloads can write
(TB7) and which holds Rugix's management state (AS7). Detecting offline
modification of the data partition is a non-goal.

| Setting | Default | To weaken or enable |
| --- | --- | --- |
| Init error shell | Off | `rugix.init.shell_on_error` on the kernel command line |
| Root overlay | Discarded on each boot | `persist` overlay mode or `force-persist-overlay` flag |
| Data partition encryption | Off | Configure the `luks2-tpm2` driver (R9) |

- **T18: Keep unwanted changes after a service was compromised** (TA2).
  Mitigated by O8 with R4; files in declared persistent paths survive until a
  reset. Verification: `test_state.py`.
- **T19: Modify storage offline** (TA3). The product's boot integrity covers
  the system partitions (AS6, R9). Encryption does not detect modification of
  the data partition; integrators who need that add it with a custom driver.
- **T20: Get a root shell when initialization fails** (TA3). The error shell is
  off by default, and AS6 excludes changes to the kernel command line.
  Verification: `test_init.py`.
- **T21: Extract data or pre-shared keys from storage, or from a
  decommissioned device** (TA3). Mitigated by O9 with R9, R11, R13, and R14.
  On plain partitions, flash may keep old data after a wipe. Verification:
  `test_data_encryption.py` and `test_data_encryption_tpm.py`.

## Requirements for Integrators

A product is protected as described here only if the integrator meets these
requirements. R4, R9, R11, and R13 concern state management where the product
uses it. The
[security guide](https://rugix.org/docs/ctrl/next/integration/security)
explains how to meet each of them.

- **R1:** Configure signature settings in `/etc/rugix/ctrl.toml`. Never use the
  options that skip checks or `dangerously-insecure = true` on production
  devices. Pass `--bundle-hash` only with a hash from an authenticated source.
- **R2:** Use a dedicated CA for update signing and a separate root per product
  or product line. Keep signing keys in an HSM or a protected CI environment,
  protect every key that satisfies a policy alike, and issue short-lived signer
  certificates. Plan root rotation and recovery from key compromise before
  devices ship.
- **R3:** Declare the version and products of every bundle, configure the
  device's product and minimum versions, and raise the minimums in the update
  that fixes a vulnerability.
- **R4:** Ship Rugix's configuration and hooks in the system image, and do not
  persist their paths. Keep the overlay in `discard` mode in production, and
  treat files in persistent paths as written by the services that can write
  them.
- **R5:** Keep the device clock correct.
- **R6:** Maintain the CA certificates needed for HTTPS update servers.
- **R7:** Add only trusted users and services to the daemon's socket group, and
  enable daemon features only where needed.
- **R8:** Make sure that the tools used with Rugix that act on exports expose
  app services only to authenticated users, and bind the services to
  `127.0.0.1`.
- **R9:** Where physical access is a threat, enable secure boot with a verified
  root filesystem and a locked kernel command line, encrypt the data partition
  with `luks2-tpm2`, add integrity protection for it where needed, and leave
  the init error shell off.
- **R10:** Add pre-commit hooks that check the device's essential functions,
  and make incremental updates and update handlers safe to repeat.
- **R11:** Wipe the data partition before decommissioning or transferring a
  device, confirm that the wipe completed, and erase other data with
  platform-specific means.
- **R12:** Build products from verified Rugix releases, ship fixed versions in
  the product's updates, monitor Rugix's advisories and SBOMs, harden the
  operating system, and do not ship example images or the development
  installer.
- **R13:** Keep pre-shared keys readable by root only, on the data partition.
- **R14:** Encrypt bundles whose content must stay confidential, with separate
  pre-shared keys per product line or customer.

## Development and Release

Changes to the code that implements these protections need a person's review;
[`CODEOWNERS`](.github/CODEOWNERS) lists the paths. Lockfiles pin the
dependencies of every release build, new direct dependencies need a code
owner's review, and CI checks licenses and advisories with `cargo-deny` and
`osv-scanner` on every pull request and every night.

Every pull request runs the unit tests, Clippy with the trust lint, the
compile-fail tests, and a short run of each fuzz target. The system tests run
Rugix Ctrl in virtual machines. They check O1 to O4 end to end, as
[`tests/README.md`](tests/README.md) describes, and the daemon, update recovery,
state management, and init in the tests named above.

CI builds releases from release tags and publishes them with `SHA256SUMS`,
CycloneDX SBOMs, and, from Rugix 1.6.0 on, build provenance signed through
Sigstore. [`RELEASING.md`](RELEASING.md#verify-a-release) explains how to verify
a release. Silitics holds no keys that devices trust. The
[security policy](https://github.com/rugix/.github/blob/main/SECURITY.md#supported-versions)
states which releases receive security fixes.

## What Is Not a Vulnerability

These behaviors are intended or outside Rugix's scope. If you are unsure, or if
Rugix behaves differently than described here, please report privately anyway.

- Anything that requires root on the device (AS1), including changing the
  configuration, trusted roots, or pre-shared keys.
- Anything that the options for replacing or skipping checks, or
  `dangerously-insecure`, enable.
- Code that an authentic bundle runs, including update handlers and app
  workloads, also when the bundle was signed with a key meant for another type
  of bundle (T11).
- Installing an older or foreign authentic bundle that no configured product
  or minimum version forbids (T4).
- Accepting a compromised signer certificate before it expires (T11), or a
  certificate without extended key usage that chains to a trusted root (T9).
- Accepting a bundle that satisfies any one of several configured policies.
- Effects of an incorrect device clock (T12).
- Sizes and delta download ranges of encrypted bundles (T8).
- App services that tools expose without authentication (T16).
- Offline attacks on devices without boot integrity or storage encryption
  (T19, T21).
- The development installer in [`installer/`](installer).

## Maintaining This Model

A change that adds or modifies an entry point, a trust boundary, an
authentication or encryption mechanism, a check that admits bundles, or the
update mechanism updates this document in the same pull request.
