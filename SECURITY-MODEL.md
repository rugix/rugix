# Rugix Security Model

This document describes what Rugix Ctrl, Rugix Bundler, and the Rugix bundle
format protect, against whom, and under which assumptions, and it assesses the
cybersecurity risks that remain. It is written for three groups of readers:

- **Contributors and reviewers** judge every change against it. The code that
  implements its protections is listed in [`CODEOWNERS`](.github/CODEOWNERS).
- **Integrators** who build products with Rugix learn which protections Rugix
  provides and which ones their product must provide. They can use the
  [risk assessment](#risk-assessment) for their own. The
  [security guide](https://rugix.org/docs/ctrl/next/integration/security) explains how to
  configure a product accordingly.
- **Security researchers** can tell a vulnerability from intended behavior.
  [What Is Not a Vulnerability](#what-is-not-a-vulnerability) summarizes the
  limits. Report vulnerabilities privately, as the
  [security policy](https://github.com/rugix/.github/blob/main/SECURITY.md#reporting-a-vulnerability)
  describes.

The model covers the code in this repository as of the next release: Rugix
Ctrl, Rugix Bundler, the bundle format, and the libraries they share. Rugix
Bakery and Rugix Admin have their own trust boundaries and are covered
separately. The installer in [`installer/`](installer) sets up development and
evaluation systems and is not covered.

## Security Context

### Intended Purpose

Rugix Ctrl installs authenticated system and app updates on embedded Linux
devices, recovers from failed updates, and manages the device's state. It is a
component of the integrator's product and runs as root, optionally as the
system's init process. The operating system, its hardening, and its other
services come from the integrator. Rugix Ctrl has no backend of its own: it
installs bundles from files, streams, or HTTP(S) URLs that it is given, but it
does not choose update servers, poll for updates, or report to a service.
Update servers and fleet management services belong to the integrator or the
operator, and Rugix treats them as untrusted.

Rugix Bundler builds, signs, encrypts, and inspects bundles on build hosts and
in CI.

Three parties are involved in the use of Rugix:

- **Silitics** develops and releases Rugix.
- An **integrator** builds a product that contains Rugix, configures it, and
  signs the update bundles for its devices. Integrators hold their own signing
  and encryption keys; Silitics holds none of them.
- An **operator** runs the devices in the field and delivers bundles to them,
  for example through a fleet management service, an HTTP server, or a USB
  drive. The integrator and the operator are often the same company.

### Deployment Environments

**Embedded devices** run a system image that contains Rugix Ctrl, built for
example with Rugix Bakery or Yocto. There, Rugix Ctrl can use all of its
functions: it updates the whole system through redundant boot slots, installs
incremental updates in place, installs and runs apps, and manages state on top
of a read-only system. Products use the functions they need. This model is
written for this environment.

**Existing Linux systems** can run Rugix Ctrl from its Debian package to manage
apps. There, Rugix Ctrl neither updates the system, nor runs as init, nor
manages state. The protections for app bundles apply, assumptions AS2 and AS6
depend on how the system's administrator maintains it, and the threats to boot
and state management are the system's responsibility.

**Build environments** run Rugix Bundler. They hold the integrator's signing and
content keys or reach them through an HSM or an external signing service.

### Reasonably Foreseeable Use and Misuse

Reasonably foreseeable uses include delivery through fleet management services,
HTTP servers, and removable media, manual installation by service technicians,
streamed and delta updates over unreliable networks, and app management on
existing Linux systems.

Reasonably foreseeable misuse, each addressed by a
[requirement for integrators](#requirements-for-integrators), includes:

- skipping verification or enabling `dangerously-insecure` in production (R1),
- signing with a general-purpose CA or with keys that are not protected (R2),
- deploying without a product or minimum versions (R3),
- keeping Rugix configuration or keys where workloads can change them (R4, R13),
- adding untrusted users to the daemon's socket group (R7),
- exposing app services without authentication (R8),
- leaving the init error shell or a persistent overlay enabled in production
  (R4, R9), and
- shipping development or example images, or the development installer, as
  products (R12).

### Expected Time in Use

Devices that contain Rugix are typically networked, physically accessible to
their users, and often unattended. This assessment assumes that they stay in
service for ten years or longer, as industrial and infrastructure devices
commonly do. Rugix is designed for this time: signature algorithms and trusted roots can be replaced
with an update, policies can require post-quantum signatures, and rollback
protection keeps fixed vulnerabilities from returning. Over this time, devices
need several Rugix releases through the integrator's updates;
[Support](#support) describes which releases receive security fixes.

### Assumptions

The protections in this document hold only if the product that contains Rugix
meets these assumptions.
[Requirements for Integrators](#requirements-for-integrators) turns them into
concrete steps.

- **AS1:** Root on the device is fully trusted. An attacker with root
  privileges can change any configuration and replace Rugix Ctrl itself; Rugix
  does not defend against such an attacker.
- **AS2:** The device's Rugix configuration comes from the integrator:
  `/etc/rugix/ctrl.toml` with its signature settings, decryption keys, product,
  and minimum versions, `/etc/rugix/daemon.toml`, the hooks in
  `/etc/rugix/hooks`, the system and state configuration in
  `/etc/rugix/system.toml`, `/etc/rugix/state.toml`, and `/etc/rugix/state`,
  the scripts of custom boot flows and data partition drivers, and the
  component declarations in `/etc/rugix/components` and
  `/usr/lib/rugix/components`. On embedded devices, these files are part of the
  system image. Components that boot scripts write to `/run/rugix/components`
  are trusted code of the image as well. Components declared by an app come
  from its authenticated app bundle.
- **AS3:** The integrator keeps its signing keys and pre-shared keys secret and
  controls who can sign bundles.
- **AS4:** The device clock is approximately correct. Certificate validity is
  checked against it.
- **AS5:** Hooks, update handlers of `execute` payloads, app orchestrator
  configurations, and the workloads in signed app bundles are the integrator's
  own code and are trusted like the system image.
- **AS6:** Where attackers can gain physical access to devices, the product
  provides boot integrity, for example secure boot with a verified root
  filesystem and a bootloader that does not allow changes to the kernel command
  line, so that offline changes to the system partitions are detected.
- **AS7:** Only root can write Rugix's management state: the app generations
  and their recorded versions, the units that Rugix restores for apps, the
  payload database, and the flags and markers on the data and configuration
  partitions that control resets, wipes, overlays, and reboots. Workloads and
  services write only their own data.

## Security Objectives

These are the guarantees that Rugix makes under the assumptions above. The
threat model and the risk assessment refer to them, and
[`tests/README.md`](tests/README.md) lists, for the first five, the tests that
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
- **O4: Admission.** Rugix Ctrl installs an update only if the device's
  installed components stay consistent with the components that the bundle
  declares, unless root explicitly skips the check. With
  `require-bundle-components`, it also refuses bundles that declare none.
- **O5: Rollback protection.** With a configured product, Rugix Ctrl refuses
  system bundles that do not list it and app bundles whose product list
  excludes it. With a configured minimum, it refuses system bundles, full or
  incremental, below the system minimum, and app bundles below their app's
  minimum. It checks both before it reads any payload, and checks an app
  generation again when it is explicitly activated or rolled back to.
- **O6: Recoverable system updates.** A failed or interrupted full system
  update leaves the device booting its previously committed system. Changes
  that update handlers make outside the target slot are not undone.
- **O7: Least privilege for local clients.** By default, an unprivileged client
  of the privileged daemon can query the system and install bundles that pass
  O1 to O5, and nothing more. No client can replace or skip a check that
  decides what the device trusts. Installing an authentic system update that
  changes the trust configuration is intended.
- **O8: Known-good state.** With state management, the system is read-only,
  changes outside declared persistent paths are discarded on every boot, and a
  factory reset or a data wipe returns the device to a defined state.
- **O9: Data at rest.** The data partition can be encrypted with a key sealed by
  a TPM 2.0, so that its content is unreadable when the storage is removed.
- **O10: Bounded input handling.** Malformed input from untrusted sources
  causes an error. The size, count, and nesting of bundle metadata,
  signatures, and key envelopes are limited before Rugix allocates for them,
  decompressed blocks are limited by the payload's largest block, and daemon
  requests, concurrent downloads, and idle waits have limits.

Rugix does not aim to:

- protect against root on the device,
- detect that updates are withheld or that a newer release exists,
- hide the size of a bundle, its number of payloads, or which blocks a delta
  update downloads,
- check whether a signer certificate was revoked,
- detect offline modification of the data partition,
- provide boot integrity itself, or
- authenticate the users of app services.

## Design

### Components

- **Rugix Ctrl:** Device-side command line tool, init process, and privileged
  daemon. Installs bundles, manages boot slots, state, and the store for app
  files, and runs app workloads.
- **Rugix Bundler:** Build-side tool. Creates, signs, and encrypts bundles,
  attaches external signatures and key envelopes, verifies signatures, and
  inspects and unpacks bundles.
- **Trusted core (`rugix-bundle-core`):** Parses bundle metadata, authenticates
  the header, decrypts, and verifies payload blocks. It performs no I/O and
  forbids `unsafe` code. Rugix Ctrl and Rugix Bundler use it for every bundle.
- **Signature verification (`rugix-pki`):** CMS signing and verification with
  X.509 certificate chain validation, including ML-DSA.
- **Supporting libraries:** Bundle reading and building with I/O
  (`rugix-bundle`), bootloader environments (`rugix-boot`), the store
  (`rugix-store`), components (`rugix-component-set`), and versions
  (`rugix-version`).

### Entry Points

Each entry point lists who can use it and the controls that apply. Untrusted
entry points accept input from parties that may be attackers.

- **Bundle input of Rugix Ctrl** (untrusted)
  - Used by: Anyone who can deliver a file, a stream, or an HTTP(S) URL.
  - Controls: The trusted core parses the framing, the stored header, the
    signatures, and the key envelopes within fixed limits (O10). It
    authenticates the stored header before it decrypts or interprets the
    manifest (O1) and verifies every block (O2).
- **Key envelopes** (untrusted)
  - Used by: Anyone who can pass a `.rugixk` file or embed an envelope in a
    bundle.
  - Controls: A content key is used only if it matches the commitment in the
    authentic header, so an envelope can only make an installation fail (O3).
- **HTTP(S) transport** (untrusted)
  - Used by: Update servers and anything on the network path.
  - Controls: TLS server certificates are verified against the operating
    system's trust store. Bundle integrity never depends on the transport.
    Range responses are validated, and retries and stalls are bounded.
- **Command line** (trusted)
  - Used by: Root.
  - Controls: None beyond root. Options can replace or skip checks:
    `--insecure-skip-bundle-verification` (unencrypted bundles only),
    `--root-cert` (only without configured policies), `--bundle-hash`,
    `--skip-compatibility-check`, and `--insecure-allow-downgrade`.
- **Privileged daemon socket** (partially trusted)
  - Used by: Members of the configured socket group.
  - Controls: Socket permissions, peer credentials, and a policy with feature
    flags. A client can make the device download from any HTTP(S) URL that the
    device can reach. See [Privileged Daemon](#privileged-daemon).
- **Configuration and components** (trusted)
  - Used by: Integrator.
  - Controls: Parsed against schemas and validated when loaded. Unknown
    signature and version settings are rejected so that newer restrictions are
    never silently ignored.
- **Pre-shared keys** (secret)
  - Used by: Rugix Ctrl, from the files that `ctrl.toml` names.
  - Controls: Read for each operation and kept in memory only while it runs.
    Rugix Ctrl warns if others can access a key file, but protecting the file
    is the integrator's task (R13).
- **Hooks and update handlers** (trusted)
  - Used by: Integrator.
  - Controls: Run as root. A failing pre-commit hook prevents a commit. An
    update handler receives only verified blocks and is killed if its payload
    fails verification.
- **Kernel command line** (trusted)
  - Used by: Bootloader.
  - Controls: The init error shell is off unless `rugix.init.shell_on_error`
    is set.
- **Bootloader environment** (trusted)
  - Used by: Bootloader and Rugix Ctrl.
  - Controls: Parsers reject malformed environments and are fuzzed. Rugix Ctrl
    writes the environment to switch slots.
- **Configuration partition** (trusted)
  - Used by: Bootloader and Rugix Ctrl.
  - Controls: Holds the bootloader environment and the bootstrap and wipe
    markers that early init reads. Rugix Ctrl makes it writable only while it
    changes it. Protected by AS6 and AS7.
- **Data partition** (partially trusted)
  - Used by: Rugix Ctrl, app workloads, and services that persist state.
  - Controls: Rugix's management state on it is writable only by root (AS7).
    Blocks reused from it for delta updates pass O2, and the store detects
    corrupted chunks.
- **App exports** (untrusted)
  - Used by: Tools that make app services reachable.
  - Controls: Exports carry no authentication. The tool that makes an export
    reachable decides who may reach it, and the workload authenticates its
    users.
- **Bundle input of Rugix Bundler** (untrusted)
  - Used by: Users who inspect, verify, unpack, or create deltas from bundles.
  - Controls: The same trusted core and limits as Rugix Ctrl.
    `signatures verify` applies the device's signature settings.
- **Signing and encryption input of Rugix Bundler** (trusted)
  - Used by: Integrator's build environment.
  - Controls: Rugix Bundler refuses signer certificates that devices would
    reject and external signatures that do not sign the bundle. It refuses to
    write plaintext deltas from encrypted inputs and keeps its staging
    directories private.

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
            S["System slots, boot selection"]
        end
        L["Local clients"]
        W["App workloads, services"]
        P["Data partition"]
    end
    X["Networks"]
    U["Releases and dependencies"]
    K -- "TB3: signatures" --> B --> D
    D -- "TB1" --> C
    H -- "TB4" --> root
    C --> R --> S
    L -- "TB2: daemon socket" --> R
    W --> P -- "TB7" --> R
    X -- "TB5: exports" --> W
    U -- "TB6" --> B
    U -- "TB6" --> R
```

- **TB1:** Bundle delivery to the trusted core. Crossed by every bundle and key
  envelope, whatever its source.
- **TB2:** Unprivileged clients to the privileged daemon, across its socket.
- **TB3:** Build environment to device. The signing keys and the trusted roots
  on the device decide what crosses it.
- **TB4:** Physical access to the device: console, kernel command line, and
  storage.
- **TB5:** Networks to app services, through exports.
- **TB6:** Silitics' releases and third-party dependencies to the integrator's
  build.
- **TB7:** Data that workloads and services can write to the root processes
  that read the same storage, such as blocks reused for delta updates and
  files in persistent state. Rugix's own management state lies behind this
  boundary (AS7).

### Update Flow

```mermaid
flowchart LR
    B["Build and sign<br/>(integrator, Rugix Bundler)"] -->|bundle| D["Delivery<br/>(fleet manager, HTTP, USB)"]
    D -->|untrusted bytes| P["Parse metadata<br/>(within limits)"]
    P --> A["Authenticate header<br/>(signatures or bundle hash)"]
    A -->|authentic header| E["Decrypt<br/>(if encrypted)"]
    E --> M["Admit<br/>(compatibility, product,<br/>minimum versions)"]
    M --> S["Stream payloads<br/>(per-block hash check)"]
    S -->|full system update| I["Write spare slot"]
    I --> R["Trial boot"]
    R -->|pre-commit hooks pass| C["Commit"]
    R -->|reboot without commit| O["Roll back"]
    S -->|incremental update| N["Install payloads in place<br/>(no trial boot)"]
    S -->|app update| G["Write app generation"]
    G --> V["Activate<br/>(try to restore previous on failure)"]
```

Delivery, including the fleet manager and the network, can be under an
attacker's control without affecting the integrity of what Rugix Ctrl
installs, provided that authentication relies on signatures or on a bundle
hash from a trusted source. An attacker there can still withhold bundles (T7)
or choose which authentic and admissible bundle a device receives (T4).

Only full system updates get the protection of redundant slots. Incremental
updates change the running system in place, without a trial boot or a commit.
App updates write a new generation and activate it; if activation fails, Rugix
Ctrl tries to restore the previous generation.

### Enforcement in Code

The boundary at TB1 is enforced by types in the trusted core rather than by
convention. A parsed bundle is opaque. Its content becomes readable in one of
two ways:

- `ParsedBundle::authenticate` checks the header against the trust
  configuration and returns an `AuthenticBundle`. Only an authentic bundle can
  be decrypted, and only its payload verifiers yield blocks that installers
  accept.
- `ParsedBundle::inspect` returns an `InspectedBundle` for tools that show
  unauthenticated metadata. Its blocks carry a different trust marker, so they
  cannot reach an installer.

A payload verifier decrypts, decompresses, and hashes each block in one step
and hands out only verified blocks. Before Rugix Ctrl prepares a boot group,
selects a trial boot, records a deferred reboot, or marks an app generation
complete, the authentic bundle checks that every payload was verified in the
order of its index.

Only two modules of Rugix Ctrl create values that widen trust:
`src/trust.rs` builds the trust configuration from `/etc/rugix/ctrl.toml` and
reads the clock, and `src/operations/install/overrides.rs` converts the
overrides of root or of an admitted daemon request. A workspace Clippy lint in
[`clippy.toml`](clippy.toml) denies these constructors elsewhere. Any other
call needs an `#[expect(clippy::disallowed_methods)]` attribute with a reason,
which makes it visible in review; outside these modules, only tests use one.
Compile-fail tests check that the decoder stays private and that inspected
blocks cannot reach installers.

### Bundle Authentication

A bundle has a header, payload headers, and payloads. The header contains the
hashes of the payload headers and payloads, which in turn cover every block of
the payload data. These hashes form a hash tree whose root is the hash of the
header, the bundle hash. Component metadata, the bundle's version and products,
and, for encrypted bundles, the commitment to the content key are part of the
header.

Rugix Ctrl authenticates the header before it installs anything, in one of
three ways:

- **Signatures.** The bundle's CMS signatures must satisfy one of the signature
  policies in `/etc/rugix/ctrl.toml`. Without signature settings, signatures
  authenticate nothing, so only the two overrides below remain. Root can
  replace the configured roots with `--root-cert`, unless the configuration
  defines explicit policies.
- **Bundle hash.** The header must match a bundle hash given with
  `--bundle-hash`. An expected hash replaces the signature policies, including
  policies that require several signatures, so the hash must come from a source
  that an attacker cannot influence, such as a backend that authenticates
  itself to the device independently of bundle delivery.
- **Skipped verification.** Root can override authentication of an
  unencrypted bundle with `--insecure-skip-bundle-verification`. The override
  does not apply to encrypted bundles.

Signature verification works as follows:

- A signature is a CMS `SignedData` structure over the bundle's signed
  metadata, which contains the header hash. A bundle can carry at most 16
  signatures in at most 256 KiB. Rugix Ctrl ignores a signature larger than
  64 KiB with a warning, so that a later version can raise this limit.
- The signer certificate must chain to a configured root and be valid at the
  time of installation, which Rugix Ctrl reads from the device clock just
  before it authenticates the header. The signer certificate must not be a CA
  certificate, it must permit digital signatures if it declares key usage, and
  it must permit code signing if it declares extended key usage. Certificates
  without extended key usage are accepted: the root that a certificate chains
  to decides what it may sign, and every certificate of a dedicated update CA
  is meant for signing updates.
- The configuration can restrict the accepted key algorithms, for example to
  ML-DSA, and can define several signature policies. A bundle is accepted if
  it satisfies one policy, which means that a signature matches each of the
  policy's signer requirements. One signature can match several requirements,
  so a policy demands signatures from independent keys only if no single key
  can match all of its requirements, for example because each requirement has
  its own root.
- System and app bundles are verified with the same settings.
- Rugix Ctrl does not check certificate revocation.

### Encryption

An encrypted bundle is encrypted with a random content key, with AES-256-GCM or
ChaCha20-Poly1305. Encryption covers the header with its manifest, the payload
headers with their block hashes, and every payload block. Without the content
key, a bundle reveals its signatures, its encryption parameters, and the number
and sizes of its payloads.

A key envelope wraps the content key for the holders of a pre-shared key.
Envelopes travel separately or embedded in the bundle's unsigned metadata, so
one signed bundle serves any number of audiences. The signed header contains a
commitment to the content key. Rugix Ctrl decrypts a bundle only after its
header is authentic and accepts a content key only if it matches the
commitment. A forged or corrupted envelope can therefore only make an
installation fail. Rugix Bundler can also decrypt a bundle for inspection or
unpacking when it is given the content key itself, so the content key is as
sensitive as the content.

### Payload Integrity

After the header is authentic, Rugix Ctrl checks every block against the hash
tree as it reads it, from the network, from a stream, or from local data reused
for delta updates. A block that fails its check is never used; Rugix Ctrl
fetches it again from another source or aborts. Every payload must have a block
encoding, so that no byte reaches a target before it is verified.

Static delta payloads are an exception to block-wise checking of what is
written. Rugix Ctrl reads the delta's source from a slot whose recorded content
matches the delta's input hash, applies the verified patch, and streams the
output to the target slot. It checks the output's hash at the end, and a
mismatch fails the installation before the slot's state is recorded or the slot
is selected for booting.

Full system and incremental bundles can contain `execute` payloads. Rugix Ctrl
passes their verified data to an update handler that the bundle names, which
runs as root during installation. Changes such a handler makes outside the
target slot are not covered by slot rollback. App bundles cannot contain
`execute` payloads, but their workloads run with the privileges that their
orchestrator configuration grants, which can include root. A signing key that a
device trusts can therefore run any code as root on it, whatever type of
bundle it signs.

### Admission and Rollback Protection

After authentication and before reading any payload, Rugix Ctrl decides
whether the bundle may be installed:

- **Compatibility.** It checks the component set that would result from the
  installation against the device's installed components. A full system update
  replaces the system's components, an incremental update replaces the
  components with the same IDs, and an app update replaces the components of
  its app. A bundle that declares no components is admitted unless
  `require-bundle-components = true` is set under `[compatibility]`. Without
  it, a component requirement protects only against bundles that declare
  their components.
- **Product and minimum versions.** If `/etc/rugix/ctrl.toml` sets a product,
  system bundles must list it, and app bundles must either list it or list no
  products. `minimum-system` applies to full and incremental system bundles,
  and `minimum-apps` sets a minimum per app. A bundle under a minimum must
  declare a version at or above it. `--insecure-allow-downgrade` waives the
  minimums but not the product check.

Rugix Ctrl records the version and products of each app generation and checks
them against the current configuration when a generation is explicitly
activated or rolled back to. An active generation keeps running after a
minimum is raised above its version, and Rugix Ctrl can restore it after a
failed switch, so that a failed update does not leave the app stopped. A
device's minimum versions are part of its system image; installing a higher
version does not raise them. The checks do not govern the bootloader's fallback
to the previous slot after a failed trial boot, which boots the previous system
with its own configuration.

### Privileged Daemon

The daemon lets unprivileged clients ask Rugix Ctrl for privileged operations.
Its socket has mode `0660` and belongs to the configured group, in a directory
that only root or the daemon's user can change. The daemon identifies and logs
clients by their peer credentials, and clients refuse daemons that are neither
root nor themselves. It reads `ctrl.toml` for each request and loads root
certificates and pre-shared keys for each operation.

By default, a client can query the system, its apps, and its components, and
install bundles that pass authentication, admission, and rollback protection,
from a stream or from a URL of its choice, with key envelopes. Installing has
effects beyond writing data: an app installation activates the app unless the
client stages it, and a full system installation reboots into the update
unless the client chooses otherwise, even without the `system-reboot` feature.
A URL can name any destination that the device can reach, so clients can make
requests from the device's network position. Explicit reboots, commits,
factory resets, and other app lifecycle operations each require a feature flag
in `/etc/rugix/daemon.toml`. Every option that replaces or skips a check,
including a client-supplied bundle hash or root certificate, requires
`dangerously-insecure = true`. Requests have size limits, HTTP settings are
bounded, a bundle must be authenticated within `verification-timeout`, and only
a client with an authenticated bundle holds the update lock.

### Secure Defaults

Rugix's defaults are the secure choice wherever a choice does not depend on the
product. The table lists the settings that weaken a protection and the
protections that require configuration.

| Setting | Default | To weaken or enable |
| --- | --- | --- |
| Bundle authentication | Required | Root option, or `dangerously-insecure` for daemon clients |
| Compatibility and version checks | Enforced | Root option, or `dangerously-insecure` for daemon clients |
| Optional daemon operations | Disabled | Feature flag in `daemon.toml` |
| Init error shell | Off | `rugix.init.shell_on_error` on the kernel command line |
| Root overlay, with state management | Discarded on each boot | `persist` overlay mode or `force-persist-overlay` flag |
| Component declarations in bundles | Optional | `require-bundle-components = true` |
| Signature settings | None, so only root-authorized bundles install | Configure roots or policies |
| Product and minimum versions | None | Configure in `ctrl.toml` |
| Bundle encryption | Off | Encrypt when building, configure keys on devices |
| Data partition encryption | Off | Configure the `luks2-tpm2` driver |

Rugix cannot choose values for the last five rows on the product's behalf.
Whether bundles declare components depends on whether the product uses
compatibility checks at all; roots, versions, products, and keys are specific
to each product; and data partition encryption needs a TPM. Without signature
settings, Rugix Ctrl installs only bundles that root explicitly authorizes.
The integrator configures the rest (R1, R3, R9, R14).

## Threat Model

### Assets

- **AT1:** Integrity of the software that runs on the device: the system, apps,
  and their configuration.
- **AT2:** The device's trust configuration: signature settings, product,
  minimum versions, components, and daemon policy.
- **AT3:** The integrator's signing keys. Rugix does not hold them, but the
  security of devices rests on them.
- **AT4:** Availability of the device: it boots a working system and stays
  updatable.
- **AT5:** Confidentiality and integrity of persistent data on the device.
- **AT6:** Integrity of Rugix releases that integrators build into their
  products.
- **AT7:** Confidentiality of encrypted bundle content and of the pre-shared
  keys that decrypt it.

### Threat Actors

- **TA1:** Network attacker: controls the network path, an update server, a
  fleet management service, or removable media.
- **TA2:** Local unprivileged user or process on the device, including members
  of the daemon's socket group and compromised services.
- **TA3:** Physical attacker with access to the device, its console, or its
  storage.
- **TA4:** Attacker who targets the integrator's signing process, for example
  to steal a signing key or to obtain a certificate that devices trust.
- **TA5:** Supply-chain attacker who targets Rugix's dependencies, build, or
  releases.

Root on the device is out of scope (AS1).

### Method

For each trust boundary, the threats below were identified by asking which
STRIDE categories (spoofing, tampering, repudiation, information disclosure,
denial of service, and elevation of privilege) an actor at that boundary can
achieve against the assets behind it. Each threat names its categories.

Each threat starts from the stated actor's position and is rated for its
residual risk, with the mitigations in place and the integrator requirements
that it names met. Likelihood rates how likely such an attacker succeeds: low,
medium, or high. Impact rates the worst credible consequence for a device: low
(degraded function or exposure of non-sensitive data), medium (one device
unavailable or a protection weakened), or high (attacker code runs as root, a
fleet can no longer be updated, or confidential data is exposed).

Verification names the tests that try to defeat the mitigation, or the reason
why no test is possible. For the security objectives O1 to O5,
[`tests/README.md`](tests/README.md) lists the system tests, unit tests, and
fuzz targets per objective. Other system tests are named by file in
[`tests/`](tests).

### Bundle Delivery (TB1)

- **T1: Install a forged or modified bundle.**
  - STRIDE: Spoofing, tampering. Actors: TA1. Assets: AT1, AT4.
  - Likelihood: Low. Impact: High.
  - Mitigations: O1. The header is authenticated before anything is decoded or
    installed, and the header hash covers all payloads and metadata.
  - Verification: [Authenticity](tests/README.md#authenticity).
- **T2: Inject modified blocks while a bundle streams, for example through
  crafted HTTP range responses or through local blocks reused for delta
  updates.**
  - STRIDE: Tampering. Actors: TA1, TA2. Assets: AT1. Boundaries: also TB7.
  - Likelihood: Low. Impact: High.
  - Mitigations: O2. Rejected blocks are fetched again or the installation
    aborts, update handlers receive only verified blocks, and invalid range
    responses end the download.
  - Verification: [Integrity](tests/README.md#integrity), and the unit tests
    `rejected_downloaded_block_is_retried`,
    `rejected_local_block_uses_a_priority_fallback`,
    `invalid_range_responses_are_terminal`, and
    `corrupted_chunks_are_detected`.
- **T3: Exploit the parsers of bundles, signatures, envelopes, or bootloader
  environments with malformed input, for example to corrupt memory or exhaust
  resources.**
  - STRIDE: Elevation of privilege, denial of service. Actors: TA1, TA2.
    Assets: AT1, AT4.
  - Likelihood: Low. Impact: High.
  - Mitigations: O10. Rugix is written in Rust, and the trusted core forbids
    `unsafe` code; the few `unsafe` blocks elsewhere are confined to ioctls,
    process handling, and the environment and do not parse untrusted input.
    Metadata has size, count, and nesting limits that apply before allocation,
    and decompression output is bounded by the payload's largest block.
  - Verification: Fuzz targets `bundle_metadata`, `bundle_reader`,
    `payload_blocks`, `cms_signature`, `key_envelope`, and `boot_env`. CI runs
    each for 30 seconds on every pull request, which catches regressions but is
    not exhaustive. Unit tests of the trusted core and `rugix-pki` cover
    malformed and oversized input.
- **T4: Install a validly signed bundle that does not belong to the device, for
  example an older version with known vulnerabilities, an update for another
  product, or an update that is incompatible with installed components.**
  - STRIDE: Tampering, elevation of privilege. Actors: TA1, TA2. Assets: AT1,
    AT4. Boundaries: also TB2.
  - Likelihood: Low. Impact: High.
  - Mitigations: O4 and O5 with R3. The checks run on the authentic header
    before any payload is read, and app generations are checked again when
    they are explicitly activated or rolled back to. Skipping them requires
    root or `dangerously-insecure`. Separate roots per product keep bundles for
    other products out entirely (R2). Some exposure remains by design: a
    vulnerable version stays installable until the integrator raises the
    minimum, an active app keeps running below a raised minimum until it is
    updated, bundles without component declarations pass the compatibility
    check unless the device requires them, and the bootloader's fallback after
    a failed trial boot is not governed by the checks.
  - Verification: [Admission](tests/README.md#admission) and
    [Rollback Protection](tests/README.md#rollback-protection).
- **T5: Read the content of an encrypted bundle, for example proprietary
  software, while it is stored or transferred.**
  - STRIDE: Information disclosure. Actors: TA1. Assets: AT7.
  - Likelihood: Low. Impact: High.
  - Mitigations: O3. Content keys are random, and envelopes wrap them only for
    the pre-shared keys the integrator chooses (R14).
  - Verification: [Confidentiality](tests/README.md#confidentiality).
- **T6: Make a device decrypt a bundle into other content, or decrypt before
  the bundle is authentic, with a forged envelope or an unauthenticated
  encrypted bundle.**
  - STRIDE: Tampering, information disclosure. Actors: TA1, TA2. Assets: AT1,
    AT7.
  - Likelihood: Low. Impact: High.
  - Mitigations: O3. Decryption requires an authentic header, the content key
    must match the signed commitment, and skipping verification does not apply
    to encrypted bundles. Envelopes have size and count limits.
  - Verification: [Confidentiality](tests/README.md#confidentiality).
- **T7: Prevent updates by withholding them or by serving outdated bundles.**
  - STRIDE: Denial of service. Actors: TA1. Assets: AT4.
  - Likelihood: Medium. Impact: Medium.
  - Mitigations: Outside Rugix's function: Rugix Ctrl installs what it receives
    and cannot know which release is current. Minimum versions (T4) refuse
    outdated bundles below them; detecting withheld updates is the task of the
    fleet manager that delivers them.
  - Verification: Not testable in Rugix.
- **T8: Learn which parts of an encrypted release changed from bundle sizes or
  from the byte ranges a delta update requests.**
  - STRIDE: Information disclosure. Actors: TA1. Assets: AT7.
  - Likelihood: High. Impact: Low.
  - Mitigations: None; hiding sizes and access patterns is a non-goal. HTTPS
    hides the requested ranges from observers on the network path, but not
    from the server that delivers the bundle. The content of the blocks stays
    encrypted either way.
  - Verification: Not applicable.

### Signing (TB3)

- **T9: Sign bundles with a certificate that should not sign updates, such as a
  CA certificate or a certificate issued for another purpose.**
  - STRIDE: Spoofing. Actors: TA4. Assets: AT1.
  - Likelihood: Low. Impact: High.
  - Mitigations: The control is the trusted root: with a dedicated update CA
    (R2), only certificates issued for update signing chain to a root that
    devices trust. Key usage checks add defense in depth: signer certificates
    must not be CAs, must allow digital signatures if they declare key usage,
    and must allow code signing if they declare extended key usage. Rugix
    Bundler refuses to sign with other certificates. Certificates without
    extended key usage are accepted, so a general-purpose CA as a trusted root
    would authorize every valid end-entity certificate it issues that permits
    digital signatures and does not restrict its extended key usage to other
    purposes.
  - Verification: Unit tests in `crates/libs/rugix-pki/tests/security.rs`.
- **T10: Exploit a weak or broken signature algorithm, including a future
  attack by quantum computers.**
  - STRIDE: Spoofing. Actors: TA4. Assets: AT1.
  - Likelihood: Low. Impact: High.
  - Mitigations: The configuration can restrict accepted key algorithms and
    require signatures with different algorithms from independent keys, for
    example ECDSA and ML-DSA, each under its own root. Algorithms and roots can
    be replaced with an update.
  - Verification: Unit tests in `rugix-pki` and the trusted core for algorithm
    restrictions, ML-DSA chains, and policies.
- **T11: Steal a signing key and sign malicious bundles, which run code as root
  during installation or as app workloads.**
  - STRIDE: Spoofing, elevation of privilege. Actors: TA4. Assets: AT1, AT3.
  - Likelihood: Low. Impact: High.
  - Mitigations: The likelihood rates the theft of a key that the integrator
    keeps in an HSM or a protected CI environment, as R2 requires. A key that
    satisfies a policy on its own makes its bundles verify like genuine ones,
    for every type of bundle, so a key meant only for apps is as powerful as
    any other. Rugix limits the damage: short-lived signer certificates
    expire, policies can require signatures from independent keys, keys can
    stay in an HSM through external signing, and trusted roots can be replaced
    with an update. Without revocation checks, a stolen signer stays usable
    until its certificate expires or its root is removed. Requiring
    independent keys limits what one stolen key can sign but blocks recovery
    if a required key is lost; the
    [security guide](https://rugix.org/docs/ctrl/next/integration/security#recovering-from-a-key-compromise)
    describes how integrators plan for both. Devices that installed a
    malicious bundle ran the attacker's code as root and need recovery
    beyond removing the root.
  - Verification: Key custody cannot be tested by Rugix. Unit tests show that a
    device can trust an old and a new root at once and that a policy demands a
    matching signature for each signer requirement.
- **T12: Manipulate the device clock: set it back to make an expired signer
  certificate valid, or forward to make all certificates invalid and block
  updates.**
  - STRIDE: Spoofing, denial of service. Actors: TA1, TA2. Assets: AT1, AT4.
  - Likelihood: Low. Impact: Medium.
  - Mitigations: Changing the clock requires root or control over time
    synchronization, which the integrator protects (AS4, R5). Expiry is a
    defense-in-depth measure; signatures still require a trusted root.
  - Verification: [Authenticity](tests/README.md#authenticity) refuses signer
    certificates that are not yet or no longer valid. The device's time source
    cannot be tested by Rugix.

### Local Clients (TB2) and Writable State (TB7)

- **T13: Use the privileged daemon for operations that a local client should
  not perform, such as weakening checks, rebooting, or resetting the device,
  or to send requests from the device's network position.**
  - STRIDE: Elevation of privilege. Actors: TA2. Assets: AT1, AT2, AT4.
  - Likelihood: Low. Impact: Medium.
  - Mitigations: O7 with R7. Only members of the socket group can connect, and
    the daemon refuses socket directories that others can change. A client can
    make the device send HTTP(S) requests to a destination of its choice,
    including destinations that only the device can reach, within bounded
    HTTP settings; the responses are used only as bundles. Products that
    separate networks restrict the group accordingly (R7).
  - Verification: `test_ctrl_daemon.py` and unit tests of the daemon policy,
    the socket, and peer checks.
- **T14: Block updates by holding the daemon or the update lock, for example
  with slow or oversized requests.**
  - STRIDE: Denial of service. Actors: TA2. Assets: AT4.
  - Likelihood: Low. Impact: Medium.
  - Mitigations: Requests have size limits checked before allocation and
    deadlines for reading. Only a client with an authenticated bundle holds the
    update lock, streams must send at least 64 KiB per `stream-idle-timeout`,
    and closed connections cancel their operation. A client with an authentic
    bundle that keeps making slow progress can still delay other updates,
    because a verified download has no overall deadline; R7 limits who can do
    so.
  - Verification: Unit tests of the daemon's request reader, deadlines, and
    cancellation.
- **T15: Keep unwanted changes on a device, for example after a service was
  compromised.**
  - STRIDE: Tampering. Actors: TA2. Assets: AT1. Boundaries: TB7.
  - Likelihood: Medium. Impact: Medium.
  - Mitigations: O8 with R4. Only paths that the integrator declares persist,
    and a factory reset returns all state to defaults. A compromised service
    can still change files in the persistent paths it can write; services
    that read them treat them as written by that service (R4).
  - Verification: `test_state.py`.

### Physical Access (TB4)

- **T16: Change the device's software, trust configuration, or data offline by
  modifying its storage.**
  - STRIDE: Tampering. Actors: TA3. Assets: AT1, AT2, AT5.
  - Likelihood: Medium. Impact: High.
  - Mitigations: The product's boot integrity (AS6, R9) covers the system
    partitions. It does not cover the data partition, which holds installed
    apps and persisted state. LUKS2 encryption keeps it confidential but does
    not detect modified ciphertext. Integrators who need integrity of the data
    partition against deliberate modification add it with a custom driver, for
    example with dm-integrity in a keyed mode.
  - Verification: Boot and storage integrity belong to the product and cannot
    be tested here.
- **T17: Get a root shell through the console when initialization fails.**
  - STRIDE: Elevation of privilege. Actors: TA3. Assets: AT1.
  - Likelihood: Low. Impact: High.
  - Mitigations: The init error shell is off by default. Attackers who can edit
    the kernel command line are excluded by AS6.
  - Verification: `test_init.py`.
- **T18: Extract pre-shared keys or data from a device's storage, or from a
  decommissioned or transferred device.**
  - STRIDE: Information disclosure. Actors: TA3. Assets: AT5, AT7.
  - Likelihood: Medium. Impact: High.
  - Mitigations: O9 with R9, R11, R13, and R14. Encryption with `luks2-tpm2`
    bound to PCRs that reflect secure boot keeps the data partition, including
    pre-shared keys stored there, unreadable when the storage is removed.
    `rugix-ctrl data wipe --yes` schedules a wipe for the next boot, which
    destroys the key of a partition encrypted by a built-in LUKS2 driver,
    assuming that LUKS2 erases its key slots from the storage. A custom driver
    wipes with its own script. On plain partitions, flash storage may still
    hold old data after a wipe. A key extracted from one device decrypts every
    bundle wrapped for it, so separate keys per product line or customer limit
    the exposure.
  - Verification: `test_data_encryption.py` and `test_data_encryption_tpm.py`
    show that a wipe creates a new volume whose old state is gone and that a
    TPM-sealed key survives updates. Whether old data is unrecoverable depends
    on the storage and cannot be tested here.

### Device Availability

- **T19: Make a device unbootable through a faulty update or an interrupted
  installation.**
  - STRIDE: Denial of service. Actors: TA1, as well as faulty updates and
    power loss. Assets: AT4.
  - Likelihood: Low. Impact: High.
  - Mitigations: O6 with R10. A full system update writes the spare slot, boots
    it once on trial, and returns to the previous slot unless the update is
    committed; pre-commit hooks block a commit when their checks fail.
    Incremental updates and update handlers change the system without this
    protection.
  - Verification: `test_update_bundle.py` and `test_update_interruption.py`.

### App Exports (TB5)

- **T20: Reach app services without authorization through exports.**
  - STRIDE: Spoofing, elevation of privilege. Actors: TA1. Assets: AT1, AT5.
  - Likelihood: Low. Impact: Medium.
  - Mitigations: Exports carry no authentication. With R8, services are bound
    to `127.0.0.1` and reachable only through tools that authenticate users.
  - Verification: Not testable in Rugix: access control belongs to the
    exposing tool and the workload.

### Supply Chain (TB6)

- **T21: Ship malicious code through a compromised dependency or a manipulated
  Rugix release.**
  - STRIDE: Tampering. Actors: TA5. Assets: AT1, AT6.
  - Likelihood: Low. Impact: High.
  - Mitigations: See [Development and Release](#development-and-release).
    Lockfiles pin the dependencies of every build, new direct dependencies are
    reviewed by a code owner, and CI checks advisories on every pull request
    and every night. From Rugix 1.6.0 on, releases carry build provenance that
    integrators verify before they build Rugix into their products (R12).
    Without it, a release's integrity rests on the security of Rugix's GitHub
    organization and CI.
  - Verification: The `Check and Lint` workflow and the release workflow.

### Layers of Protection

- **AT1:** Header authentication, per-block verification, admission and
  rollback protection, daemon feature flags, trial boot with commit, read-only
  system with discarded overlay, the product's boot integrity.
- **AT2:** Configuration in the system image, read-only system, rejection of
  unknown settings, trust widening confined to two audited modules, a daemon
  that cannot change trust.
- **AT3:** Integrator key custody, dedicated update CA, key usage checks,
  short-lived signer certificates, policies that require
  independent keys.
- **AT4:** A/B slots with trial boot and rollback, pre-commit hooks, bounded
  network and daemon resources.
- **AT5:** Data partition encryption bound to secure boot, data wipe.
- **AT6:** Pinned and reviewed dependencies, advisory checks, CI-built releases
  with build provenance and SBOMs.
- **AT7:** Random content keys, authentication before decryption, key
  commitment, separate pre-shared keys per audience, data partition encryption.

## Risk Assessment

This section assesses the cybersecurity risks of Rugix as a component, in the
structure of Article 13(3) of the EU Cyber Resilience Act (CRA): it builds on
the intended purpose, foreseeable use, conditions of use, assets, and expected
time in use described above, decides which residual risks are acceptable, and
states how Rugix addresses the essential requirements of Annex I. Integrators
can use it as documentation of a component for their due diligence
(Article 13(5)) and as input to the risk assessment of their product. It is not
a declaration of conformity. Silitics determines its own role for Rugix under
the CRA separately; the assessment does not depend on it.

### Acceptance Criteria

The criteria judge whether Rugix provides an appropriate level of security for
its intended purpose. Cost, compatibility with existing deployments, and
planned work are not reasons to accept a risk.

1. **No exceptions** apply to O1 (authenticity), O2 (integrity), the rule of O3
   that decryption follows authentication, O6 (recoverable system updates),
   and O7 (least privilege for local clients). These must hold by design under
   the assumptions and be verified by tests that try to defeat them: the tests
   that `tests/README.md` names for O1 to O3, and those named under T13 and
   T19. A release requires them to pass. A way to violate one of these
   objectives is a vulnerability.
2. **Other residual risks** are acceptable if:
   - their likelihood or their impact is low,
   - their treatment depends on the product's environment or configuration,
     Rugix provides the means, and a
     [requirement for integrators](#requirements-for-integrators) tells the
     integrator how to use them, or
   - they lie outside the function of an update component, are listed as a
     non-goal, and the product's other components can address them.
3. **Other risks** need a change of Rugix or of its intended purpose before the
   next release.

The Product Owner reviews this assessment before each minor or major release.

### Residual Risks

The ratings in the threat model assume that integrators meet the requirements
that each threat names. Under this assumption, all threats except T7, T15,
T16, and T18 have a low likelihood or a low impact. The table states, for these
four and for the other risks that rest on integrator requirements, what
remains and why it is acceptable.

| Threat | What remains | Acceptance |
| --- | --- | --- |
| T4 | A vulnerable version stays installable until its minimum is raised, and fallback after a failed trial boot is not checked. | Criterion 2: which versions are vulnerable is the product's knowledge. Rugix provides the checks, and R3 tells integrators to raise minimums with fixes. |
| T7 | An attacker who controls delivery can withhold updates from a device. | Criterion 2: a device cannot know which release exists. The fleet manager detects stale devices from the versions they report. |
| T9 | A trusted general-purpose CA would authorize its other certificates. | Criterion 2: the trusted root is the control, and R2 requires a dedicated update CA. |
| T11 | A stolen key signs bundles that devices accept until its certificate expires or its root is removed. | Criterion 2: low likelihood with keys in an HSM or protected CI (R2). Rugix provides short-lived certificates, multi-signature policies, and root rotation to limit the damage. |
| T13, T14 | Members of the socket group can install authentic bundles, which reboots or activates them, can delay other updates, and can make the device send requests. | Criterion 2: low likelihood when only trusted users and services are members (R7). |
| T15 | A compromised service changes files in persistent paths it can write, which survive until a factory reset. | Criterion 2: Rugix discards all other changes on boot, its own state is protected (AS7), and R4 keeps its configuration out of persistent paths. |
| T16 | An attacker with physical access modifies the data partition offline. | Criterion 2: boot integrity is the platform's, and R9 requires it where physical access is a threat. Data partition integrity is added where the product needs it. |
| T18 | An attacker with physical access reads unencrypted storage, or old data after a wipe on plain flash. | Criterion 2: Rugix provides TPM-bound encryption and data wipe, and R9, R11, R13, and R14 tell integrators where to use them. |
| T20 | Exports have no authentication of their own. | Criterion 2: R8 requires an authenticating tool. |

All residual risks meet the acceptance criteria.

### Essential Requirements

This list assesses, for each essential requirement of Annex I, Part I, of the
CRA, whether it applies to Rugix's functions, how Rugix addresses it, where
this document supports the assessment, and what remains with the product that
contains Rugix.

- **(1) Cybersecurity appropriate to the risks.** Applies: Yes.
  - Rugix: Security by design as described in this model, with the acceptance
    criteria above.
  - Evidence: This model, its tests, and this assessment.
  - Product: Its own risk assessment, which can build on this one.
- **(2)(a) No known exploitable vulnerabilities.** Applies: Yes.
  - Rugix: Dependencies are checked against advisory databases on every pull
    request and every night, and a release is published only after these
    checks pass. A known vulnerability is either fixed or assessed as not
    exploitable in Rugix, and the assessment is recorded with its exception in
    `deny.toml` or `osv-scanner.toml`. Releases include SBOMs for further
    monitoring.
  - Evidence: T21, [Development and Release](#development-and-release).
  - Product: Keeping Rugix up to date (R12).
- **(2)(b) Secure by default, reset to original state.** Applies: Yes.
  - Rugix: Authentication and admission are mandatory, optional daemon
    operations are off, insecure options are explicit, and factory reset
    returns state to defaults.
  - Evidence: [Secure Defaults](#secure-defaults), T13, T15.
  - Product: The settings that are specific to it (R1, R3, R9, R14).
- **(2)(c) Security updates.** Applies: Yes.
  - Rugix: Provides authenticated, recoverable updates of the product,
    including Rugix itself, and can install security updates separately from
    other changes as incremental or app updates.
  - Evidence: T1, T2, T4, T19.
  - Product: Delivering updates, installing security updates automatically by
    default with an opt-out, notifying users, and letting them postpone
    updates. Rugix Ctrl installs only when asked to.
- **(2)(d) Protection from unauthorized access.** Applies: Yes.
  - Rugix: Enforces bundle authentication and daemon access control, and logs
    installations, verification failures, skipped checks, and the identity of
    daemon clients.
  - Evidence: T1, T13.
  - Product: Device accounts, the socket group (R7), exports (R8), and
    reporting of unauthorized access.
- **(2)(e) Confidentiality.** Applies: Yes.
  - Rugix: Encrypts bundles end to end and the data partition at rest.
  - Evidence: T5, T6, T18.
  - Product: Using encryption where content or data is confidential (R9,
    R14).
- **(2)(f) Integrity.** Applies: Yes.
  - Rugix: Authenticates bundles and verifies every block, provides a
    read-only system with a resettable overlay, and logs failed verification.
  - Evidence: T1, T2, T15.
  - Product: Boot integrity (R9) and reporting of detected corruption.
- **(2)(g) Data minimization.** Applies: Yes.
  - Rugix: Processes only bundles, its configuration, and the state it
    manages. Its logs contain installation events and the user and process IDs
    of daemon clients. It sends no data to Silitics.
  - Evidence: [Intended Purpose](#intended-purpose).
  - Product: Retention of logs and app data.
- **(2)(h) Availability of essential functions.** Applies: Yes.
  - Rugix: Full system updates with trial boot and rollback, bounded network
    and daemon resources, and HTTP downloads that survive network outages.
  - Evidence: T14, T19.
  - Product: Pre-commit health checks and safe incremental updates (R10).
- **(2)(i) Impact on other devices and networks.** Applies: Yes.
  - Rugix: Makes outgoing requests only for bundles it is asked to install,
    with bounded retries and concurrency.
  - Evidence: T13.
  - Product: Choosing which clients may request downloads (R7).
- **(2)(j) Limited attack surface.** Applies: Yes.
  - Rugix: Has no network listener; the daemon socket is local and optional,
    and options that weaken checks are explicit.
  - Evidence: [Entry Points](#entry-points).
  - Product: Disabling unneeded daemon features and exports.
- **(2)(k) Exploitation mitigation.** Applies: Yes.
  - Rugix: Memory-safe implementation, a trusted core without `unsafe` code,
    input limits, fuzzing, and a read-only system.
  - Evidence: T3, T15.
  - Product: Hardening the operating system (R12).
- **(2)(l) Recording of security-relevant activity.** Applies: Yes.
  - Rugix: Logs installations, verification results, skipped compatibility
    and version checks, and daemon client identities.
  - Evidence: [Privileged Daemon](#privileged-daemon).
  - Product: Collecting and monitoring logs, and the user's option to opt out.
- **(2)(m) Secure removal of data and settings.** Applies: Yes.
  - Rugix: `rugix-ctrl data wipe` replaces the data partition, with
    cryptographic erasure for partitions of the built-in LUKS2 drivers.
    `rugix-ctrl state reset` returns state to defaults but keeps the
    partition and its key.
  - Evidence: T18.
  - Product: Removing data outside the data partition, using encryption where
    data must be unrecoverable, and transferring data securely where
    applicable (R11).

### Vulnerability Handling

The vulnerability handling requirements of Annex I, Part II, concern how
Silitics maintains Rugix rather than its functions:

- **Reports and disclosure:** The
  [security policy](https://github.com/rugix/.github/blob/main/SECURITY.md)
  describes private reporting, response times, coordinated disclosure, and
  GitHub security advisories for fixed vulnerabilities.
- **Components:** Every release includes CycloneDX SBOMs, and CI monitors
  dependencies against advisory databases (T21).
- **Fixes:** Security fixes are released as described in
  [Support](#support), with release notes and advisories that name them.
- **Distribution:** Releases carry build provenance that integrators can
  verify (T21). Products distribute updates that contain Rugix through their
  own authenticated channels, typically Rugix itself.
- **Tests:** The tests named in this model run on every pull request, and the
  Product Owner reviews this model before each minor or major release.

## Requirements for Integrators

A product is protected as described here only if the integrator meets these
requirements. The [security guide](https://rugix.org/docs/ctrl/next/integration/security)
explains how to meet each of them.

- **R1:** Configure signature settings in `/etc/rugix/ctrl.toml`. Never use the
  options that skip checks or `dangerously-insecure = true` on production
  devices. Pass `--bundle-hash` only with a hash from an authenticated source.
- **R2:** Use a dedicated CA for update signing and a separate root per product
  or product line. Keep signing keys in an HSM or a protected CI environment,
  protect every key that satisfies a policy alike, whatever bundles it is meant
  for, and issue short-lived signer certificates, preferably with code-signing
  extended key usage. Consider policies that require signatures from
  independent keys, and plan root rotation and recovery from key compromise
  before devices ship.
- **R3:** Declare the version and products of every bundle, configure the
  device's product and minimum versions, and raise the minimums in the update
  that fixes a vulnerability.
- **R4:** Ship Rugix's configuration, components, and hooks as part of the
  system image, and do not persist the paths that contain them. Keep the
  overlay in its default `discard` mode in production, without the
  `force-persist-overlay` flag. Treat files in persistent paths as written by
  the services that can write them.
- **R5:** Keep the device clock correct, for example with authenticated time
  synchronization or a real-time clock.
- **R6:** Install and maintain the CA certificates needed for HTTPS update
  servers.
- **R7:** Add only trusted users and services to the daemon's socket group, and
  enable daemon features only where the device's workflow needs them.
- **R8:** Bind exported services to `127.0.0.1` and make them reachable only
  through tools that authenticate users.
- **R9:** Where physical access is a threat, enable secure boot with a verified
  root filesystem and a locked kernel command line, encrypt the data partition
  with `luks2-tpm2` bound to PCRs that reflect secure boot, add integrity
  protection for the data partition where needed, and leave
  `rugix.init.shell_on_error` unset.
- **R10:** Add pre-commit hooks that check the device's essential functions,
  including its ability to receive further updates. Make incremental updates
  and update handlers safe to repeat and their side effects recoverable,
  because they bypass the trial boot.
- **R11:** Before decommissioning or transferring a device, run
  `rugix-ctrl data wipe --yes`, let the device complete the wipe on its next
  boot, and erase data outside the data partition with platform-specific
  means. Use a built-in LUKS2 driver, or a custom driver with a wipe script,
  where old data must be unrecoverable.
- **R12:** Build products from verified Rugix releases, ship fixed versions of
  Rugix in the product's updates, and monitor Rugix's security advisories and
  SBOMs. Harden the operating system, and do not ship development or example
  images, or systems set up with the development installer, as products.
- **R13:** Keep the files of pre-shared keys readable by root only, on the data
  partition rather than in the system image.
- **R14:** Encrypt bundles whose content must stay confidential, and use
  separate pre-shared keys per product line or customer.

## Development and Release

This section describes the development practices that the threat model relies
on. Silitics' secure development process, which applies to all of its
products, defines the rest.

### Critical Paths

Changes to the code that implements the protections above need a person's
review: the trusted core and signature verification, parsers of untrusted
input, the modules that may widen trust, compatibility and version checks, the
privileged daemon, init, boot flows, state management, packaging, dependency
declarations, advisory exceptions, the release workflow, and this document.
[`CODEOWNERS`](.github/CODEOWNERS) lists the exact paths and requests the
review of their owners.

### Dependencies

Lockfiles pin the dependencies of every build, and builds use them unchanged.
The system tests are the exception: they build their virtual machines with
the current Rugix Bakery image, which does not enter release artifacts. New
direct dependencies change a `Cargo.toml` and thus need a code owner's review,
while updates of existing ones change only `Cargo.lock`. CI checks licenses,
sources, and advisories with `cargo-deny` and `osv-scanner` on every pull
request and every night. Each advisory exception in `deny.toml` or
`osv-scanner.toml` states its reason.

### Verification

Every pull request runs the unit tests, Clippy with the trust lint, the
compile-fail tests of the trusted core, the dependency checks, and each fuzz
target for 30 seconds. The system tests run Rugix Ctrl in virtual machines.
They check O1 to O5 end to end, as [`tests/README.md`](tests/README.md)
describes, and the daemon, update recovery, state management, and init in
the tests named in the threat model.

### Releases

CI builds every release from a release tag after all checks and system tests
pass. It publishes the release with `SHA256SUMS`, CycloneDX SBOMs, and, from
Rugix 1.6.0 on, build provenance, which shows that each asset was built by the
release workflow from the tag. The provenance is signed through Sigstore with a certificate for the
workflow's identity, so Silitics holds no long-lived release signing key.
[`RELEASING.md`](RELEASING.md#verify-a-release) explains how to verify a
release.

Silitics holds no keys that devices trust. The test certificates and keys in
this repository are for tests only.

### Support

The [security policy](https://github.com/rugix/.github/blob/main/SECURITY.md#supported-versions)
states which releases receive security fixes: the newest minor release line.
Upgrading to it is the way to receive fixes, and the changelog states any
action that an upgrade requires. This model makes no further commitment about
how long releases are supported.

## What Is Not a Vulnerability

These behaviors are intended or outside Rugix's scope. If you are unsure
whether a finding falls under one of them, or if Rugix behaves differently than
described here, please report it privately anyway.

- Anything that requires root on the device (AS1), including changing the
  configuration, the trusted roots, or the pre-shared keys.
- Anything that the command line options for replacing or skipping checks, or
  `dangerously-insecure`, enable.
- Code that an authentic bundle runs, including update handlers and app
  workloads.
- Signing any type of bundle with a key meant for one type, for example a full
  system update with a key meant for apps (T11).
- Installing an older or foreign authentic bundle that no configured product,
  minimum version, or component requirement forbids (T4).
- Accepting a signer whose certificate was compromised but has not expired
  (T11).
- Accepting a signer certificate without extended key usage that chains to a
  trusted root (T9).
- Accepting a bundle that satisfies any one of several configured signature
  policies.
- Effects of an incorrect device clock (T12).
- Bundle sizes, payload counts, and delta download ranges of encrypted bundles
  (T8), and unauthenticated exports (T20).
- Offline attacks on devices without boot integrity or storage encryption
  (T16, T18).
- The development installer in [`installer/`](installer).

## Maintaining This Model

A change that adds or modifies an entry point, a trust boundary, an
authentication or encryption mechanism, a check that admits bundles, or the
update mechanism must update this document in the same pull request. So must a
change that adds a critical dependency or weakens a default.

Before each minor or major release, the Product Owner reviews the document and
the risk assessment against the changes since the previous release, checks that
every entry point is covered by the threat model and every mitigation has a
test or a reason why none is possible, and confirms in the release approval
that the document is current. Vulnerabilities reported against Rugix and
changes in the threat landscape, such as attacks on an algorithm Rugix uses,
trigger a review as well.
