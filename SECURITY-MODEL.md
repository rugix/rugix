# Rugix Security Model

This document explains what Rugix protects, against whom, and where its
protection ends. It is written for three groups of readers:

- **Contributors and reviewers** judge changes against it. The code that
  implements its protections is listed in [`CODEOWNERS`](.github/CODEOWNERS).
- **Integrators** who build products with Rugix learn which protections Rugix
  provides and what their product must do. The
  [security guide](https://rugix.org/docs/ctrl/next/integration/security)
  explains how to configure a product accordingly.
- **Security researchers** can tell a vulnerability from intended behavior.
  Please report vulnerabilities privately, as the
  [security policy](https://github.com/rugix/.github/blob/main/SECURITY.md#reporting-a-vulnerability)
  describes.

The model covers the code in this repository at the same commit: Rugix Ctrl,
Rugix Bundler, the bundle format, and the libraries they share. Rugix Bakery
and Rugix Admin are covered separately, and the installer in
[`installer/`](installer), which sets up development systems, is not covered.

The model has two parts. [Updates and Apps](#updates-and-apps) covers how
Rugix installs bundles, which every product that uses Rugix relies on.
[State Management](#state-management) covers the optional functions with which
Rugix Ctrl manages a device's state and data, and applies only to products that
use them.

## What Rugix Does

Rugix Ctrl installs system and app updates on embedded Linux devices. It runs
as root and receives updates as bundles: from a file, from a stream, or from an
HTTP(S) URL. Rugix Ctrl has no backend of its own. It does not choose update
servers, poll for updates, or report to a service; something else, such as a
fleet management service, a technician, or a script, tells it what to install.
Rugix Bundler creates, signs, encrypts, and inspects bundles on build machines.

Rugix is a component of a product. The **integrator** who builds the product
chooses which functions of Rugix Ctrl to use: system updates through redundant
boot slots, incremental updates, apps, and state management. The integrator
also provides the operating system and its hardening, configures Rugix, and
holds the keys that sign and encrypt the product's bundles. The Rugix project
holds none of these keys. An **operator**, often the integrator itself,
delivers bundles to the devices in the field.

## Updates and Apps

### Trust Model

```mermaid
flowchart LR
    subgraph outside["Outside the device"]
        direction TB
        U["Releases and<br/>dependencies"]
        B["Build environment<br/>(keys, Rugix Bundler)"]
        D["Delivery<br/>(fleet manager, HTTP, USB)"]
        X["Networks"]
    end
    subgraph device["Device"]
        direction TB
        R["Rugix Ctrl<br/>(root)"]
        L["Local users"]
        W["App services"]
    end
    U -- "releases" --> B
    B -- "signed bundles" --> D
    D -- "bundles" --> R
    L -- "daemon socket" --> R
    X -- "exposed services" --> W
```

Rugix **trusts**:

- **Root.** Anyone with root privileges can change Rugix's configuration or
  replace Rugix Ctrl. Rugix does not defend against root.
- **The configuration.** `/etc/rugix/ctrl.toml`, `/etc/rugix/daemon.toml`, the
  hooks, and the system configuration come from the integrator. The product
  must protect them like the rest of its system, typically by shipping them in
  the system image. This includes `/etc/rugix/apps.toml`, which selects the
  container runtime for Compose apps; neither bundles nor daemon clients make
  that selection.
- **The integrator's keys.** Whoever holds a signing key that satisfies a
  device's signature policy decides what the device runs. The integrator
  keeps these keys secret.
- **The code that Rugix runs.** Hooks and the update handlers that bundles name
  run as root, and app workloads run with the privileges that their
  orchestrator configuration grants. Rugix does not isolate this code.
- **The container runtime.** In Podman mode the Docker CLI and Compose plugin
  connect to the rootful Podman API at `/run/podman/podman.sock`. The integrator
  must protect that socket and its parent directory from untrusted processes;
  access to the API grants control over the rootful runtime.
- **The device clock,** which Rugix uses to check whether certificates are
  valid. The product keeps it approximately correct.

Rugix does **not trust**:

- **Bundle delivery.** Networks, update servers, fleet management services,
  and removable media may be under an attacker's control.
- **Local users and processes,** including compromised services. Users other
  than root reach privileged operations only through the privileged daemon,
  and only as far as its policy allows.
- **The networks that app services are exposed to.** Rugix does not expose app
  services itself, but other tools on the device may.
- **Its own supply chain.** Dependencies and the build of Rugix releases are
  protected as described in [Development and Release](#development-and-release).

### Threats

Each untrusted party has its own ways to attack a device. The guarantees below
refer to these threats by number.

**Attackers who control delivery.** Networks, update servers, fleet management
services, and USB drives may all be under an attacker's control. The most
direct attack is to give a device a bundle that the integrator did not create,
or to modify an authentic one, so that the device runs the attacker's code as
root (**T1**<a id="t1"></a>). A subtler attacker leaves the bundle intact but
changes individual blocks while it downloads, for example through crafted HTTP
range responses, hoping that Rugix Ctrl writes them before it notices
(**T2**<a id="t2"></a>). Malformed metadata, signatures, or key envelopes aim
at the parsers themselves, to corrupt memory or to exhaust resources before any
check can refuse the input (**T3**<a id="t3"></a>). Even without forging
anything, the attacker can serve an authentic bundle that the device should no
longer accept: an older release with a known vulnerability, or a release for
another product that is signed under the same root (**T4**<a id="t4"></a>). Or
the attacker withholds updates altogether, so that devices keep running
software with known vulnerabilities (**T5**<a id="t5"></a>). A local user who
can pass bundles to the daemon can attempt the same attacks.

**Attackers who obtain encrypted bundles.** Encrypted bundles travel through
the same servers, networks, and drives. An attacker who obtains one wants to
read its content, such as proprietary software (**T6**<a id="t6"></a>). Unable
to do that, the attacker may forge or modify a key envelope, to make a device
decrypt the bundle with a key that the attacker chose or before its
authenticity is established (**T7**<a id="t7"></a>). Even without the content,
an observer on the network, or the server that delivers the bundle, can learn
which parts of a release changed from the sizes of bundles and payloads and
from the byte ranges that delta updates download (**T8**<a id="t8"></a>).

**Attackers who target signing.** Because a device accepts whatever the
integrator's keys sign, the signing process is a target in its own right. An
attacker may obtain a certificate that chains to a trusted root but was never
meant to sign updates, for example a certificate from a general-purpose company
CA (**T9**<a id="t9"></a>). Over the many years that devices stay in service,
an algorithm on which signatures rely may be broken, for example by quantum
computers (**T10**<a id="t10"></a>). Most damaging is a stolen signing key:
since any bundle can run code as root, a key that satisfies a device's policy
lets the attacker take over the device, whatever kind of bundle the key was
meant for (**T11**<a id="t11"></a>).

**Local users and compromised services.** A user or a service that is not root
may try to act with root's privileges through Rugix Ctrl. Through the daemon,
it might weaken checks, reboot or reset the device, or make the device send
requests to networks that it cannot reach itself (**T12**<a id="t12"></a>). It
might also occupy the daemon or hold the update lock, for example with slow
requests, so that legitimate updates cannot install (**T13**<a id="t13"></a>).
Anyone who can change the device clock, locally or through time
synchronization, can set it back to make an expired signer certificate valid
again, or forward to make current certificates appear expired
(**T14**<a id="t14"></a>).

**Attackers on the device's networks.** Apps can declare services, such as web
interfaces, as exports, and other tools on the device may make these services
reachable from a network. An attacker on that network may then use a service
without authorization (**T15**<a id="t15"></a>).

**Attackers who compromise releases.** Integrators build Rugix releases into
their products. An attacker who compromises one of Rugix's dependencies or its
build can therefore reach every product that ships the affected release
(**T16**<a id="t16"></a>).

### Guarantees

#### Authenticity

**Guarantee.** Nothing from a bundle takes effect on a device unless the bundle
is authentic. This addresses [T1](#t1), [T9](#t9), [T10](#t10), [T11](#t11),
and [T14](#t14).

**How it holds.** A bundle consists of a header and payloads. The header
contains the hashes of the payloads, which in turn cover every block of payload
data, together with the bundle's version and products. The hash of the header,
the bundle hash, therefore covers the whole bundle. Rugix Ctrl establishes that
the header is authentic before it decrypts or installs anything:

- **By signatures,** in normal operation. A signature counts only if its signer
  certificate chains to a root that the device trusts, is valid according to
  the device clock, is not a CA certificate, and permits digital signatures and
  code signing where it declares key usages. If `signatures.crls` is set,
  every signer and intermediate certificate in that chain needs a complete
  certificate revocation list (CRL) signed by the key that issued it. The
  issuer must permit certificate and CRL signing if it declares key usages.
  A chain fails if any issuer lacks coverage or any authenticated list for
  that issuer revokes the certificate. Another fully covered chain can still
  qualify. An unreadable or malformed CRL disables all signature-based
  acceptance. The device's configuration lists one or more policies, and a
  bundle is accepted if its signatures satisfy one of them. A policy can
  restrict the key algorithms, for example to ML-DSA, and can require several
  signatures from independent keys.
  Because the roots, CRLs, and policies are part of the device's configuration,
  an update can replace them, for example to revoke a compromised signer
  certificate, to retire a compromised root, or to move to post-quantum
  signatures during the many years that a device stays in service.
- **By bundle hash,** if root passes the expected hash on the command line. The
  hash then replaces the signature policies, so it must come from a source
  that an attacker cannot influence.
- **By an explicit override,** if root skips verification of an unencrypted
  bundle, for example to recover a device.

Without signature settings, Rugix Ctrl installs only bundles that root
authorizes in one of the last two ways. Daemon clients can use them only if the
daemon is configured with `dangerously-insecure = true`.

The trusted core, `rugix-bundle-core`, enforces this boundary in its types. It
performs no I/O and contains no `unsafe` code. A parsed bundle is opaque:
`ParsedBundle::authenticate` turns it into an `AuthenticBundle`, the only kind
of bundle that can be decrypted and whose blocks installers accept.
`ParsedBundle::inspect` serves tools that display metadata, and its blocks
cannot reach an installer. Only two modules of Rugix Ctrl may create the values
that widen trust: `src/trust.rs`, which loads the trust configuration and reads
the clock, and `src/operations/install/overrides.rs`, which converts the
overrides of root or of a permitted daemon request. A Clippy lint in
[`clippy.toml`](clippy.toml) forbids these constructors elsewhere.

**Verification.**

- System tests: `tests/test_security_authenticity.py` refuses unsigned bundles,
  untrusted roots, modified headers, wrong bundle hashes, expired or not yet
  valid signer certificates, revoked signer certificates, and signatures while
  a configured CRL cannot be read. It checks that refused bundles preserve the
  spare partitions and the boot selection, including when `--root-cert`
  selects an unrelated root.
- Unit tests: `crates/libs/rugix-bundle-core/tests/authenticity.rs` for
  policies, CRLs, and overrides, `crates/libs/rugix-pki/tests/` for certificate
  checks, revocation, and ML-DSA, and the compile-fail tests in
  `crates/libs/rugix-bundle-core/src/compile_fail.rs` for the type boundary.
- Fuzz targets: `bundle_metadata` and `cms_signature`.

**Limits.** A signing key that satisfies a policy authorizes any bundle, and
any bundle can run code as root, so a stolen key is as powerful as root. Rugix
checks revocation only against the configured CRLs. A revocation takes effect
when the device receives the list, typically with a system update. Rugix
ignores CRL expiry to allow offline updates and cannot detect replacement
with an older signed list. Protect CRL files against rollback.

Short signer certificate lifetimes and policies that require independent
keys limit the damage until a revocation reaches a device. To distrust a
root, remove it with a system update. A CRL revokes individual certificates,
so a key with several certificates stays usable until each of them is
revoked. Devices check certificate validity at installation time, so shorter
lifetimes require signing bundles more often. Certificates without extended
key usage are accepted because the root decides what a certificate may sign.
Devices should trust only a CA dedicated to update signing. An attacker who
can set the device clock back can make an expired certificate valid again.
Key custody and the device's time source belong to the product and cannot
be tested here.

#### Integrity

**Guarantee.** A payload block reaches its target only after it matches its
hash in the authentic header. This addresses [T2](#t2).

**How it holds.** Rugix Ctrl checks every block as it reads it, whether the
block comes from the network, from a stream, or from data on the device that it
reuses for a delta update, so that corrupted local data cannot reach a target
either. It never uses a block that fails the check; it fetches the block again
from another source or aborts the installation. Every payload must have a
block encoding, so that no data reaches its target unchecked. The output of a
static delta is checked as a whole before Rugix Ctrl records the slot or
selects it for booting.

**Verification.**

- System tests: `tests/test_security_integrity.py` modifies a payload block
  over HTTP and in a file and checks that the installation fails, that the
  spare slot is not selected, and that an update handler receives only the
  blocks before the modified one. `tests/test_security_integrity_delta.py`
  checks the same for a static delta whose output does not match.
- Unit tests: `crates/libs/rugix-bundle-core/tests/integrity.rs`, the block
  fetcher in `crates/libs/rugix-bundle/src/reader/block_fetcher.rs`, the HTTP
  source in `crates/apps/rugix-ctrl/src/http_source/`, and the store in
  `crates/libs/rugix-store/`.
- Fuzz targets: `payload_blocks` and `bundle_reader`.

#### Confidentiality

**Guarantee.** The content of an encrypted bundle is readable only with its
content key. This addresses [T6](#t6) and [T7](#t7).

**How it holds.** An encrypted bundle hides its header, its payload headers,
and its blocks under a random content key. Key envelopes wrap the content key
for the holders of pre-shared keys, and a device reads the content key from an
envelope for one of the pre-shared keys in its configuration. The authentic
header contains a commitment to the content key. Rugix Ctrl decrypts a bundle
only after its header is authentic, and it accepts a content key only if the
key matches the commitment, so a forged envelope can only make an installation
fail.

**Verification.**

- System tests: `tests/test_security_confidentiality.py` refuses encrypted
  bundles without a matching envelope and without an authentic header, also
  when root skips verification, and installs them with embedded and separate
  envelopes and as a delta update.
- Unit tests: `crates/libs/rugix-bundle-core/tests/confidentiality.rs`.
- Fuzz targets: `key_envelope` and `bundle_reader`.

**Limits.** Encryption does not hide the size of a bundle, its number of
payloads, or which byte ranges a delta update downloads ([T8](#t8)). Every
device that holds a pre-shared key can decrypt every bundle wrapped for that
key, so a key extracted from one device exposes all of them.

#### Rollback Protection

**Guarantee.** A device can refuse authentic bundles that are older than a
minimum version or meant for another product. This addresses [T4](#t4).

**How it holds.** The product and the minimum versions are configured in
`/etc/rugix/ctrl.toml`. If a product is configured, system bundles must list
it, and app bundles must list it or no product at all. The minimum system
version applies to full and incremental system updates, and each app can have
its own minimum. Rugix Ctrl checks a bundle against them before it reads any
payload. It also records the version of each app generation and checks it
again when a generation is explicitly activated or rolled back to.

**Verification.**

- System tests: `tests/test_security_rollback.py` refuses full and incremental
  system updates below the minimum or for another product without changing
  the device. `tests/test_security_rollback_apps.py` refuses such app bundles
  and the activation of such generations.
- Unit tests: `crates/apps/rugix-ctrl/src/components/versions.rs`.

**Limits.** A vulnerable version stays installable until the integrator raises
the minimum. The minimums are part of the system image, so installing a newer
version does not raise them. An app that is already running keeps running after
its minimum is raised. The bootloader's fallback to the previous slot after a
failed trial boot does not check the minimums. Without a configured product and
minimum versions, Rugix Ctrl installs any authentic bundle.

#### Local Users

**Guarantee.** Users other than root can only do what the privileged daemon
allows. This addresses [T12](#t12) and [T13](#t13).

**How it holds.** When root requests a device operation, `rugix-ctrl` performs it directly
and applies the checks described above; command line options let root replace
or skip a check explicitly. When any other user runs it, `rugix-ctrl` forwards
the operation to the daemon. Only members of the daemon's socket group can
connect. The daemon applies the same policy to every client and logs each
request with the user and the process that sent it.

By default, a client can query the system and install bundles that pass the
checks above, from a stream or from a URL. Installing an app activates it, and
installing a system update reboots into it, unless the client chooses
otherwise. Other operations, such as commits and factory resets, each require a
feature flag in `/etc/rugix/daemon.toml`. No client can replace or skip a check
unless the daemon is configured with `dangerously-insecure = true`. The daemon
limits the size of requests and how long it waits for them, only a client with
an authentic bundle takes the update lock, and a closed connection cancels its
operation.

The local `rugix-ctrl completions` command prints a shell script from the
built-in command definitions. It requires no privileges, reads no device
state and makes no daemon requests.

**Verification.**

- System tests: `tests/test_ctrl_daemon.py` installs an update through the
  daemon and checks that the daemon enforces its policy.
- Unit tests: `crates/apps/rugix-ctrl/src/daemon/` for the policy, the socket
  and peer checks, request limits, and cancellation.

**Limits.** A client chooses the URL from which the device downloads, so it can
make the device send requests to anything the device can reach. A client with
an authentic bundle that downloads slowly can delay other updates.

#### Robust Parsing

**Guarantee.** Malformed input from untrusted sources causes an error. This
addresses [T3](#t3).

**How it holds.** Rugix is written in Rust. The trusted core contains no
`unsafe` code, and the few `unsafe` blocks elsewhere do not parse untrusted
input. Rugix limits the size, count, and nesting of bundle metadata,
signatures, and key envelopes before it allocates memory for them, and it
limits the size of decompressed blocks.

**Verification.**

- Fuzz targets in [`fuzz/fuzz_targets/`](fuzz/fuzz_targets) for bundle
  metadata, bundle reading, payload blocks, signatures, key envelopes, and
  bootloader environments. CI runs each briefly on every pull request, which
  catches regressions but is not exhaustive.
- Unit tests for size limits in `crates/libs/rugix-bundle-core/tests/` and
  `crates/libs/rugix-pki/tests/security.rs`, and for the bootloader
  environments in `crates/libs/rugix-boot/`.

### Secure Defaults

Rugix's defaults are secure wherever the right choice does not depend on the
product.

| Setting | Default | To change it |
| --- | --- | --- |
| Bundle authentication | Required | Command line option as root, or `dangerously-insecure` for daemon clients |
| Optional daemon operations | Disabled | Feature flag in `daemon.toml` |
| Trusted roots, CRLs, and policies | None | Configure in `ctrl.toml` |
| Product and minimum versions | None | Configure in `ctrl.toml` |
| Bundle encryption | Off | Encrypt when building, configure keys on devices |

The last three rows depend on the product: its roots, its versions, and its
keys. The integrator configures them.

## State Management

With state management, Rugix Ctrl runs as the system's init process. It mounts
the system read-only with an overlay, which is discarded on every boot by
default, and it keeps only the paths that the integrator declares as
persistent. It also manages the data partition, which holds persistent state
and installed apps. The data partition can be plain, encrypted with LUKS2 and a
key that a TPM 2.0 seals, or handled by a custom driver. `rugix-ctrl state
reset` returns the state to its defaults, and `rugix-ctrl data wipe` wipes and
recreates the data partition on the next boot.

### Trust Model

State management builds on the trust model of updates and apps and adds two
parties:

- **Workloads and services** can change their own data and the persistent
  state they own, which they and other processes may read after a reboot.
  Rugix's own management state, such as app generations and the flags that
  control resets and reboots, is writable only by root. The state
  configuration and the scripts of custom data partition drivers belong to the
  trusted configuration.
- **Physical attackers** can access a device's storage and console. Rugix
  cannot protect the system partitions against them by itself: where physical
  access is a threat, its protections hold only if the product provides boot
  integrity, for example secure boot with a verified root filesystem and a
  locked kernel command line.

### Threats

A compromised service may change files so that its changes survive reboots and
give it a lasting foothold (**T17**<a id="t17"></a>). An attacker with physical
access can modify a device's storage while it is off, changing its software,
configuration, or data, including the data partition
(**T18**<a id="t18"></a>). With access to the console, the attacker can provoke
a failure during initialization in the hope of getting a root shell
(**T19**<a id="t19"></a>). Storage also outlives a device's use: an attacker
can read data or pre-shared keys from it, or recover them from a device that
was decommissioned or sold (**T20**<a id="t20"></a>).

### Guarantees

#### Known-Good State

**Guarantee.** Changes outside the declared persistent paths do not survive a
reboot, and a reset or a wipe returns the device to a defined state. This
addresses [T17](#t17).

**How it holds.** The system is mounted read-only, and changes go to an overlay
that init discards on every boot. Only the paths that the integrator declares
as persistent are kept on the data partition. If initialization fails, init
does not start the system, and it offers a root shell for debugging only if the
kernel command line enables it ([T19](#t19)).

**Verification.** `tests/test_state.py` checks persistent state and factory
reset, and `tests/test_init.py` checks that the error shell is off unless the
kernel command line enables it.

**Limits.** A compromised service can still change the files in the persistent
paths that it can write, and they survive until a reset.

#### Data at Rest

**Guarantee.** With the `luks2-tpm2` driver, the content of the data partition
is unreadable when the storage is removed from the device. This addresses
[T20](#t20).

**How it holds.** The TPM releases the key only while the measurements it is
bound to, such as the device's secure boot state, match their enrolled values.
A wipe destroys the key, which makes the old data unrecoverable.

**Verification.** `tests/test_data_encryption.py` and
`tests/test_data_encryption_tpm.py` check that encrypted data survives updates
and that a wipe creates a new volume with a new key.

**Limits.** Encryption keeps data confidential but does not detect offline
modification of the data partition ([T18](#t18)); products that need to
detect it add integrity protection with a custom driver. On a plain partition,
flash storage may keep old data after a wipe, and whether old data is
unrecoverable depends on the storage, which cannot be tested here.

### Secure Defaults

| Setting | Default | To change it |
| --- | --- | --- |
| Overlay | Discarded on each boot | `persist` overlay mode or `force-persist-overlay` flag |
| Init error shell | Off | `rugix.init.shell_on_error` on the kernel command line |
| Data partition encryption | Off | Configure the `luks2-tpm2` driver |

Data partition encryption needs a TPM, so the integrator enables it.

## What Integrators Must Do

A product is protected as described here only if its integrator does the
following. The
[security guide](https://rugix.org/docs/ctrl/next/integration/security)
explains each step.

- Configure the trusted roots or signature policies, and never use the options
  that skip checks, or `dangerously-insecure`, on production devices. Pass a
  bundle hash only if it comes from an authenticated source.
- Use a CA dedicated to update signing and a separate root per product or
  product line. Keep signing keys in an HSM or a protected CI environment,
  protect every key that satisfies a policy alike, limit the validity of signer
  certificates to how long their bundles stay in distribution, and plan root
  rotation, revocation, and recovery from a key compromise before devices
  ship. With revocation checking enabled, ship a CRL for each issuing CA
  before using it, even if the CA has revoked no certificates yet. Distribute
  an updated CRL after each revocation.
- Declare the version and products of every bundle, configure the device's
  product and minimum versions, and raise the minimums in the update that
  fixes a vulnerability.
- Keep the device clock correct, and maintain the CA certificates of HTTPS
  update servers.
- Add only trusted users and services to the daemon's socket group, and enable
  only the daemon features that the device needs.
- Make sure that the tools that act on app exports, such as remote access or
  fleet management tools, expose app services only to authenticated users,
  and bind app services to `127.0.0.1` ([T15](#t15)).
- Encrypt bundles whose content must stay confidential, with separate
  pre-shared keys per product line or customer, and keep pre-shared keys
  readable by root only.
- Build products from verified Rugix releases, ship fixed versions of Rugix in
  the product's updates, monitor Rugix's advisories and SBOMs, harden the
  operating system, and do not ship example images or development installers.

With state management, the integrator also does the following:

- Ship Rugix's configuration and hooks in the system image, and do not declare
  their paths as persistent. Keep the overlay in its default mode, and treat
  files in persistent paths as written by the services that can write them.
- Where physical access is a threat, enable secure boot with a verified root
  filesystem and a locked kernel command line, encrypt the data partition with
  `luks2-tpm2`, add integrity protection where needed, and leave the init error
  shell off.
- Keep pre-shared keys on the data partition rather than in the system image.
- Wipe the data partition before a device is decommissioned or transferred,
  confirm that the wipe completed, and erase other data by platform-specific
  means.

## Development and Release

Rugix's own development guards against compromised releases ([T16](#t16)).
Changes to the code that implements the protections in this document need a
person's review; [`CODEOWNERS`](.github/CODEOWNERS) lists the paths. Lockfiles
pin the dependencies of every release build, new direct dependencies need a
code owner's review, and CI checks licenses and advisories with `cargo-deny`
and `osv-scanner` on every pull request. Each pull request also runs unit tests,
Clippy with the trust lint, and a short run of each fuzz target. The [system test schedule](tests/README.md#system-tests-in-ci)
defines when CI runs the QEMU smoke tests and the full suite.

CI builds releases from release tags and publishes them with `SHA256SUMS`,
CycloneDX SBOMs, and, from Rugix 1.6.0 on, build provenance signed through
Sigstore. [`RELEASING.md`](RELEASING.md#verify-a-release) explains how to verify
a release. The
[security policy](https://github.com/rugix/.github/blob/main/SECURITY.md#supported-versions)
states which releases receive security fixes.

## What Is Not a Vulnerability

Rugix does not aim to protect against root, isolate the code it runs, detect
withheld updates ([T5](#t5)), hide the size or structure of bundles, fetch
certificate revocation information, provide boot integrity, or authenticate the
users of app services. The following behaviors are therefore intended. If you
are unsure, or if Rugix behaves differently than described here, please report
privately anyway.

- Anything that requires root, including changes to the configuration, the
  trusted roots, or the pre-shared keys.
- Anything that the options for replacing or skipping checks, or
  `dangerously-insecure`, enable.
- Code that an authentic bundle runs, even if the bundle was signed with a key
  meant for another kind of bundle ([T11](#t11)).
- Installing an older or foreign authentic bundle that no configured product
  or minimum version forbids ([T4](#t4)).
- Accepting a compromised certificate before it expires unless a configured
  CRL revokes it, or a certificate without extended key usage that chains to a
  trusted root ([T9](#t9), [T11](#t11)).
- Accepting a bundle that satisfies any one of several configured policies.
- Effects of an incorrect device clock ([T14](#t14)).
- The sizes, payload counts, and delta download ranges of encrypted bundles
  ([T8](#t8)).
- App services that other tools expose without authentication ([T15](#t15)).
- Offline attacks on devices without boot integrity or storage encryption
  ([T18](#t18), [T20](#t20)).
- The development installer in [`installer/`](installer).

## Maintaining This Model

A change that adds or changes a way for input to reach Rugix, a trust boundary,
an authentication or encryption mechanism, a check that admits bundles, or the
update mechanism must update this document in the same pull request.
