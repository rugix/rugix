# System Tests

The system tests check Rugix Ctrl and Rugix Bundler on real systems. Each test
bakes an operating system image with Rugix Bakery, boots it in a QEMU virtual
machine (VM), and exercises Rugix Ctrl over SSH, for example, by installing an
update bundle and rebooting into it. The tests use
[Rugix Testkit](https://github.com/rugix/rugix-testkit), which documents the
available fixtures. The Python dependency in `pyproject.toml` and the Bakery
repository in `rugix-bakery.toml` pin the same Testkit revision. Update both
when upgrading Testkit.

## Running the Tests

The mise test task obtains QEMU, OVMF, and mtools, plus swtpm, OpenSSL, Skopeo, and xdelta3
from the pinned Nix environment. Install Nix with flakes enabled, mise,
and the repository's Python tools with `mise install`. The host must support
Podman or Docker for Rugix Bakery's container builds.

The tests need builds of Rugix Ctrl and Rugix Bundler. The systems install
Rugix Ctrl from these builds and the tests run Rugix Bundler from them. From the
repository root, build them into `build/binaries`:

```sh
mise run build x86_64-unknown-linux-musl x86_64-unknown-linux-gnu
```

The `init-quiet` system needs the `x86_64-unknown-linux-gnu` build. Set
`RUGIX_BINARIES_DIR` to use builds from elsewhere and `RUGIX_BUNDLER` to select
a specific Bundler binary.

Rugix Bakery runs from the image named by `RUGIX_BAKERY_IMAGE`, which must be
available locally. From the repository root, run all tests on four parallel
workers:

```sh
export RUGIX_BAKERY_IMAGE=ghcr.io/rugix/rugix-bakery:branch-main
podman pull "$RUGIX_BAKERY_IMAGE"
mise run test:system -n 4
```

Any other pytest arguments work as well, for example, to run a single module:

```sh
mise run test:system test_update_bundle.py
```

Tests marked as `extended` only run when `RUGIX_TESTS_EXTENDED=1` is set. The
serial output and command history of each test's VMs end up in
`test-outputs/`.

Bakery does not notice when mounted binaries change. After rebuilding Rugix
Ctrl, delete `tests/.rugix/` so that cached layers pick up the new build. The
tests fail if a VM runs another Rugix Ctrl than the build under test.

Dynamic delta updates use block indexes to reuse blocks from existing slots,
downloading only missing blocks. The dynamic delta test compares downloads of
the same update before and after indexing the active slots. It requires at
least a 50% reduction and checks that the updated system boots. The comparison
allows filesystem metadata to change between baked images without assuming a
fixed number of changed blocks.

## System Tests in CI

Ready pull requests run a QEMU smoke suite covering signed installation
through the daemon, authenticity refusals, and trial boot, rollback, and
commit. Draft pull requests and changes limited to top-level Markdown or this
README skip QEMU. The Rust and Python checks still run.

Apply the `full-system-tests` label to run the full suite on a ready pull
request. The full suite also runs for merge queue candidates, pushes to
`main`, release tags, and manually dispatched builds. A
repository that uses the merge queue can require the `Test` check to verify
the queued revision before merge.

## Security Properties

The system tests check each security property of Rugix Ctrl end to end: the VM
refuses a violation and keeps the state that the violation would change, as
each test states, for example the boot selection, the spare partitions, the
recorded slot state, or the installed apps. Checking that the system still boots
what it booted before is not enough on its own, because a refused update could
still have written the spare partitions. Unit tests and fuzz targets check the
crates that enforce the property.

### Authenticity

Rugix Ctrl installs a bundle only if its header is authentic: its signatures
satisfy the signature settings, it has the hash given with `--bundle-hash`, or
root explicitly skips the check of an unencrypted bundle. Signer certificates
must be valid at the time of installation.

- System tests: `test_security_authenticity.py` refuses unsigned bundles,
  signatures without a trusted root, a modified header, a wrong bundle hash,
  and signer certificates that are revoked or outside their validity period.
  It also refuses signed bundles when a configured CRL is missing or
  `--root-cert` selects an unrelated root. Refusals preserve the spare
  partitions and boot selection. The tests also install
  signed bundles, bundles with their hash, and unsigned bundles when root
  explicitly skips verification.
- Unit tests: `crates/libs/rugix-bundle-core/tests/authenticity.rs`,
  `crates/libs/rugix-pki/tests/` (including `revocation.rs`), and
  `signature_settings_decide_accepted_signatures` in Rugix Ctrl.
- Fuzz targets: `bundle_metadata` and `cms_signature`.

### Confidentiality

Rugix Ctrl decrypts an encrypted bundle only after its header is authentic, and
only with a configured key that unwraps its content key.

- System tests: `test_security_confidentiality.py` refuses encrypted bundles
  without an envelope for a device key, with an envelope for another key, and
  without an authentic header, even if root skips the verification, and checks
  that the spare partitions and the boot selection stay unchanged. It installs
  them with an embedded or a separate envelope, and as a dynamic delta over
  HTTP.
- Unit tests: `crates/libs/rugix-bundle-core/tests/confidentiality.rs`.
- Fuzz targets: `key_envelope` and `bundle_reader`.

### Integrity

Rugix Ctrl uses a payload block only once it matches its hash in the authentic
header, and the output of a delta payload only once it matches its declared
hash.

- System tests: `test_security_integrity.py` refuses a bundle with a modified
  payload block, over HTTP and from a file, without selecting the spare group,
  and checks that the handler of a payload receives only the verified blocks
  before a modified one. `test_security_integrity_delta.py` refuses a static
  delta whose output does not match its declared hash, without selecting the
  spare group or recording the state of the written slots, which could otherwise
  become the source of later deltas.
- Unit tests: `crates/libs/rugix-bundle-core/tests/integrity.rs`, and
  `delta_app_files_are_installed_only_with_their_declared_output` and
  `preflight_rejects_delta_execute_payloads` in Rugix Ctrl.
- Fuzz targets: `payload_blocks` and `bundle_reader`.

### Rollback Protection

Rugix Ctrl checks versions and products in the authenticated bundle header.
Set `product` in `/etc/rugix/ctrl.toml` to require that product in system
bundles and in app bundles that declare a product list. Set `minimum-system`
and `minimum-apps` under `[versions]` to set the system minimum and per-app
minimums. Rugix Ctrl checks each app generation's recorded version and products
against the current policy when switching to it. `--insecure-allow-downgrade`
skips the version comparison and still checks the product. Daemon clients need
`dangerously-insecure` to use it.

- `test_security_rollback.py` checks that refused incremental updates never run
  their scripts and refused full updates preserve the spare partitions and boot
  selection. It also checks that a running daemon reads a changed
  policy and `system info` reports the configured product and minimum.
- `test_security_rollback_apps.py` checks that refused app installs create no
  generation and refused activations and rollbacks keep the active generation.
  A policy change can make a staged generation ineligible. Garbage collection
  follows its normal retention rules. `apps info` reports
  the minimum and each generation's version, products, and reason for refusal,
  if any. An app below a raised minimum keeps running and can be restored after
  a failed update.
- Rust tests cover version and product checks, bundle encoding, Bundler
  options, configuration validation, and app recovery.

### Trust Boundary

Clippy checks calls that widen device trust. Audited call sites document their
exceptions with Clippy expectations. The
[compile-fail tests](../crates/libs/rugix-bundle-core/src/compile_fail.rs) check
decoder privacy, verification value construction, and rejection of inspected
blocks where authentic blocks are required.

## Compatibility

Rugix Ctrl installs an update only if the installed components stay consistent,
unless root explicitly skips the check. The check catches mistakes. It is not a
security property.

- System tests: `test_compatibility.py` refuses updates that break an installed
  component or require missing hardware before they take effect, and installs
  one as root with `--skip-compatibility-check`, for both component sources.
  `test_compatibility_apps.py` refuses an app bundle that requires missing
  hardware and leaves the app uninstalled.
- Unit tests cover scope derivation in `crates/libs/rugix-bundle-core/tests/scope.rs`
  and component checks in Rugix Ctrl's `components` module. The installer tests
  verify that undeclared system updates can be decided without loading components.

## Project Layout

This directory is a Rugix Bakery project. `rugix-bakery.toml` declares the test
systems, which build on layers in `layers/` and recipes in `recipes/`. Most
layers extend `customized-efi`, which itself builds on the testkit's
`rugix-testkit/debian-efi` base layer. `apps/` and `bundles/` contain the
sources of app bundles and update bundles that tests pack on the host.
