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
  signatures under an untrusted root, a modified header, a wrong bundle hash,
  and signer certificates that are not yet or no longer valid, and checks that
  the spare partitions and the boot selection stay unchanged. It installs
  signed bundles, bundles with their hash, and, as root, bundles with an
  explicitly skipped check. `test_update_bundle.py` also checks that refused
  bundles do not select the spare group.
- Unit tests: `crates/libs/rugix-bundle-core/tests/authenticity.rs`,
  `crates/libs/rugix-pki/tests/security.rs` and `test_signatures.rs`, and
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

### Admission

Rugix Ctrl installs an update, and changes which app generations are active,
only if the installed components stay consistent, unless root explicitly skips
the check. Version constraints between components
refuse downgrades.

- System tests: `test_security_admission.py` refuses an incompatible update and
  a downgrade before they take effect, and installs them as root with
  `--skip-compatibility-check`. `test_security_admission_apps.py` refuses an
  app bundle that requires missing hardware and leaves the app uninstalled, and
  refuses to activate a generation that conflicts with an installed component,
  which keeps the previous generation active and the refused one stopped.
- Unit tests: `crates/libs/rugix-admission/tests/admission.rs`,
  `crates/libs/rugix-bundle-core/tests/admission.rs`, and, in Rugix Ctrl,
  `undeclared_system_updates_do_not_load_installed_components`,
  `mismatched_app_change_proofs_are_refused`, and
  `app_change_proofs_are_bound_to_their_app_manager`.

### Rollback Protection

Rugix Ctrl installs a bundle only if the version in its authenticated header is at
least the minimum that applies to it, and only if it is built for the device's
product. `/etc/rugix/ctrl.toml` configures the minimum of full and incremental
system updates, the minimum of each app, and the product. If a minimum applies,
bundles without a version are refused. System bundles must list the configured
product, and app bundles that list products must include it.
`--insecure-allow-downgrade` skips only the comparison with the minimum.

The minimum of an app is the stricter of the configured one and the app's floor.
An app bundle's floor is recorded once the activation of its generation commits,
and activations and rollbacks are checked against it as well. The floor survives
removing the app; a factory reset clears it.

Accepted gap: an app's floor can be lost if its activation committed, its floor
never durably reached the ledger file, for example because of a power loss or a
write error, and the device then booted an older Rugix Ctrl, after a failed
system trial or with `reboot --spare`, which rewrote the app's state without the
floor. The configured minimum still applies. The older Rugix Ctrl enforces no
minimums anyway.

- System tests: `test_security_rollback.py` refuses incremental updates below the
  minimum, with a prerelease of the minimum, and without a version before their
  script runs, installs updates at or above it, and installs a refused version as
  root with `--insecure-allow-downgrade`, and `system info` shows the minimum.
  Without a minimum, updates without a
  version install as before. It refuses system updates that do not list the
  configured product, also with the override, and a full system update below the
  minimum or for another product before it writes the spare partitions or selects
  the spare group. After `ctrl.toml` is replaced with a minimum, the running daemon
  refuses a client's update below it without a restart; the client may use the
  override only with `dangerously-insecure`, and installs updates at or above the
  minimum. `test_security_rollback_apps.py` refuses app bundles below the
  app's minimum, without a version, and for another product, leaving no
  generation behind, installs product-independent app bundles and app bundles
  for the product, and refuses product-independent app bundles once the device
  requires products of apps. It records a floor only once an activation commits,
  not for a generation that fails to activate, then refuses installing,
  activating, and rolling back below it without changing the active generation,
  lets root activate below it with `--insecure-allow-downgrade` without lowering
  it, refuses a generation staged before the floor rose, keeps the floor after
  `apps remove` until a factory reset, keeps a generation below a raised
  configured minimum running and restores it after a failed update, and removes
  generations below the floor with `apps gc`. `apps info` shows the effective
  minimum and its source and why a generation would be refused.
- Unit tests: `crates/libs/rugix-admission/tests/versions.rs`, which checks every
  scope against the product rules and the minimums and activations against the
  app's floor, the version tests of
  `crates/libs/rugix-bundle-core/tests/admission.rs` and of the header format,
  `bundle_policies_are_validated_on_load` in Rugix Ctrl, and Rugix Bundler's
  `tests/versioning.rs`. For floors, the app manager tests in Rugix Ctrl's
  `src/apps/manager/tests.rs`: `floors_rise_with_committed_activations_and_survive_removal`,
  `outgoing_floors_are_recorded_before_their_record_is_replaced`,
  `floors_survive_state_records_of_older_releases`,
  `versions_survive_generation_metadata_of_older_releases`,
  `failed_activations_do_not_raise_floors`,
  `failed_link_publication_keeps_the_committed_activation`,
  `recovery_restores_the_previous_generation_instead_of_a_refused_one`,
  `recovery_completes_the_floors_of_unsynced_activations`,
  `recorded_floors_are_made_durable_before_they_are_relied_on`,
  `outgoing_floors_are_promoted_only_from_durable_records`,
  `recovery_records_floors_before_it_repairs_links`,
  `floors_are_loaded_only_under_the_lock_of_their_manager`, and
  `garbage_collection_removes_refused_generations`. The `compile_fail` examples
  of `AppFloor` and `Locked` check that a floor cannot outlive the lock it was
  loaded under and that each decision takes its own.

### Authorization

Clients of the Rugix Ctrl daemon may perform only the operations that the
daemon's policy permits, and Rugix Ctrl's privileged effects take place only
with evidence of an authorized request. Incremental updates never select a boot
group.

- System tests: `test_security_authorization.py` refuses commits, reboots, and
  factory resets without their daemon feature while an update is on trial, and
  installations of signed bundles that reboot or use an override without the
  reboot feature or dangerously insecure mode. The boot selection, the boot ID,
  the spare partitions, the factory reset and deferred reboot flags, and the
  update script's marker stay unchanged. As positive controls, the same client
  commits once the daemon enables the feature and installs the signed bundle
  without the refused options.
  `test_security_authorization_apps.py` refuses every app lifecycle operation,
  including installations of a signed app bundle with a configuration or an
  override, leaves the installed app's generation, workload, and configuration
  unchanged, and installs the bundle once the daemon enables the feature.
  `test_ctrl_daemon.py` checks that clients
  install verified updates within the default policy.
  `test_update_incremental_reboot.py` refuses boot group selections of
  incremental updates and checks that an explicit reboot keeps the boot
  selection.
- Unit tests: `crates/libs/rugix-authorization/tests/authorization.rs`, which
  checks every operation against every combination of daemon features, the
  daemon policy tests in Rugix Ctrl's `src/daemon/policy.rs`, and, in Rugix
  Ctrl, `installation_evidence_follows_the_authorized_action`,
  `incremental_updates_do_not_select_boot_groups`, and
  `install_permits_cover_only_the_installed_app`.

### Trust Boundary

Only audited places create the values that widen what a device trusts, see the
crate documentation of the core crates. The overrides of verification,
compatibility, and versions are types of `rugix-authorization` with constructors
private to it, so only an authorization decision creates them. The other
constructors are restricted in `trusted-calls.toml`, which approves each caller
by a hash of its code. The `trusted_calls` lint in `lints/trusted-calls`
enforces the file in `mise run check`, and also checks that the core crates
forbid `unsafe` code and do not read the clock and that only
`src/bundle/inspect.rs` in Rugix Ctrl inspects unverified bundles.

- Lint tests: the UI fixtures in `lints/trusted-calls/ui` and
  `lints/trusted-calls/examples` cover each form of use, such as calls,
  function pointers, imports, and macro expansions, and each failure, such as
  unapproved uses, changed hashes, and unknown or missing entries. Unit tests
  check that reports of earlier checks do not count.
- Unit tests: compile-fail doc tests in the core crates check that their proofs
  and the overrides of `rugix-authorization` cannot be created by hand.

## Project Layout

This directory is a Rugix Bakery project. `rugix-bakery.toml` declares the test
systems, which build on layers in `layers/` and recipes in `recipes/`. Most
layers extend `customized-efi`, which itself builds on the testkit's
`rugix-testkit/debian-efi` base layer. `apps/` and `bundles/` contain the
sources of app bundles and update bundles that tests pack on the host.
