"""Authorization: clients of the Rugix Ctrl daemon may only perform the operations
that the daemon's policy permits.

Members of the ``rugix-daemon`` group are daemon clients. The base layer
installs the daemon with its default policy, which permits update installation
but disables insecure operations and all optional features. Every refused
request would otherwise succeed, which a positive control shows.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import Bundler, RugixCtrl, VMHandle

from support import (
    bundle_hash,
    client_command,
    enable_daemon_feature,
    exists,
    refused_for_client,
    setup_daemon_client,
    spare_partitions,
)

MARKER = "/tmp/authorization-marker"
RESET_FLAG = "/run/rugix/state/.rugix/reset-state"
DEFERRED_REBOOT_FLAG = "/run/rugix/mounts/data/.rugix/deferred-reboot-spare"
MANIFEST = """\
update-type = "incremental"

[[payloads]]
filename = "update-script.sh"
[payloads.delivery]
type = "execute"
handler = ["/bin/bash", "-"]
[payloads.block-encoding]
chunker = "fixed-64"
"""


@pytest.fixture(scope="module")
def script_bundle(bundler: Bundler, rugix_project: Path, update_keys: Path) -> Path:
    """Signed incremental bundle whose script creates a marker file."""
    directory = rugix_project / "build" / "authorization"
    (directory / "payloads").mkdir(parents=True, exist_ok=True)
    (directory / "payloads" / "update-script.sh").write_text(
        f"#!/bin/bash\ntouch {MARKER}\n"
    )
    (directory / "rugix-bundle.toml").write_text(MANIFEST)
    unsigned = bundler.bundle(directory, directory.with_suffix(".rugixb"))
    return bundler.sign(
        unsigned,
        update_keys / "signer.crt",
        update_keys / "signer.key",
        directory.with_name("authorization-signed.rugixb"),
    )


@pytest.fixture
def trial_vm(
    vm: VMHandle,
    rugix: RugixCtrl,
    signed_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> VMHandle:
    """A VM that tries an update and has a daemon client.

    Changes to ``/etc`` do not survive reboots, so the client is created after
    the reboot into the trial.
    """
    rugix.install_and_reboot(bundle_url(signed_bundle))
    rugix.assert_boot(default="a", active="b")
    setup_daemon_client(vm)
    return vm


def _boot_id(vm: VMHandle) -> str:
    return vm.run(["cat", "/proc/sys/kernel/random/boot_id"], hide=True).stdout


def test_system_operations_require_their_daemon_features(
    trial_vm: VMHandle, rugix: RugixCtrl
) -> None:
    """While an update is on trial, commits, reboots, and factory resets are
    refused without their daemon feature, before anything takes effect. With the
    feature enabled, the client may commit."""
    vm = trial_vm
    boot_id = _boot_id(vm)
    refusals = {
        "system-commit": [["system", "commit"]],
        "system-reboot": [["system", "reboot"], ["system", "reboot", "--spare"]],
        "factory-reset": [["state", "reset"]],
    }
    for feature, commands in refusals.items():
        for command in commands:
            stderr = refused_for_client(vm, command)
            assert f"features.{feature} = true" in stderr, command
    assert not exists(vm, RESET_FLAG)
    assert _boot_id(vm) == boot_id
    rugix.assert_boot(default="a", active="b")

    enable_daemon_feature(vm, "system-commit")
    client_command(vm, ["system", "commit"], check=True)
    rugix.assert_boot(default="b", active="b")


def test_installations_require_their_daemon_features(
    vm: VMHandle,
    rugix: RugixCtrl,
    bundler: Bundler,
    signed_bundle: Path,
    script_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Installations of signed bundles that reboot explicitly or use an override
    are refused without the reboot feature or dangerously insecure mode, before
    they take effect. The same client installs the same bundle without them."""
    setup_daemon_client(vm)
    boot_id = _boot_id(vm)
    spare = spare_partitions(vm)
    system_update = bundle_url(signed_bundle)
    for reboot in ("yes", "deferred"):
        stderr = refused_for_client(
            vm, ["update", "install", "--reboot", reboot, system_update]
        )
        assert "features.system-reboot = true" in stderr, reboot
    script_update = bundle_url(script_bundle)
    for override in (
        ["--insecure-skip-bundle-verification"],
        ["--bundle-hash", bundle_hash(bundler, script_bundle)],
        ["--root-cert", "/etc/rugix/root.crt"],
        ["--skip-compatibility-check"],
    ):
        stderr = refused_for_client(vm, ["update", "install", *override, script_update])
        assert "dangerously-insecure = true" in stderr, override
    assert not exists(vm, MARKER)
    assert not exists(vm, DEFERRED_REBOOT_FLAG)
    assert spare_partitions(vm) == spare
    assert _boot_id(vm) == boot_id
    rugix.assert_boot(default="a", active="a")

    client_command(vm, ["update", "install", script_update], check=True)
    assert exists(vm, MARKER)
