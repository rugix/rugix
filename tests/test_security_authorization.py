"""Authorization: clients of the Rugix Ctrl daemon may only perform the operations
that the daemon's policy permits.

Members of the ``rugix-daemon`` group are daemon clients. The base layer
installs the daemon with its default policy, which permits update installation
but disables insecure operations and all optional features. The tests run while
an update is on trial, so that a commit or a boot selection would be visible.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import Bundler, RugixCtrl, VMHandle

from support import (
    client_command,
    exists,
    refused_for_client,
    restart_daemon,
    setup_daemon_client,
)

MARKER = "/tmp/authorization-marker"
RESET_FLAG = "/run/rugix/state/.rugix/reset-state"
DEFERRED_REBOOT_FLAG = "/run/rugix/mounts/data/.rugix/deferred-reboot-spare"
WRONG_BUNDLE_HASH = "sha512-256:" + "0" * 64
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
    trial_vm: VMHandle,
    rugix: RugixCtrl,
    script_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Commits, reboots, factory resets, and installations that reboot are
    refused without their daemon feature, before anything takes effect. With the
    feature enabled, the client may commit."""
    vm = trial_vm
    boot_id = _boot_id(vm)
    url = bundle_url(script_bundle)
    refusals = {
        "system-commit": [["system", "commit"]],
        "system-reboot": [
            ["system", "reboot"],
            ["system", "reboot", "--spare"],
            ["update", "install", "--reboot", "yes", url],
            ["update", "install", "--reboot", "deferred", url],
        ],
        "factory-reset": [["state", "reset"]],
    }
    for feature, commands in refusals.items():
        for command in commands:
            stderr = refused_for_client(vm, command)
            assert f"features.{feature} = true" in stderr, command
    assert not exists(vm, MARKER)
    assert not exists(vm, RESET_FLAG)
    assert not exists(vm, DEFERRED_REBOOT_FLAG)
    assert _boot_id(vm) == boot_id
    rugix.assert_boot(default="a", active="b")

    # With the feature enabled, the same client may commit.
    vm.run(
        [
            "sh",
            "-c",
            "printf '[features]\\nsystem-commit = true\\n' >/etc/rugix/daemon.toml",
        ],
        hide=True,
    )
    restart_daemon(vm)
    client_command(vm, ["system", "commit"], check=True)
    rugix.assert_boot(default="b", active="b")


def test_overrides_require_dangerously_insecure_mode(
    trial_vm: VMHandle,
    rugix: RugixCtrl,
    script_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Verification and compatibility overrides are refused for daemon clients
    unless the daemon runs in dangerously insecure mode."""
    vm = trial_vm
    url = bundle_url(script_bundle)
    for override in (
        ["--insecure-skip-bundle-verification"],
        ["--bundle-hash", WRONG_BUNDLE_HASH],
        ["--root-cert", "/etc/rugix/other-root.crt"],
        ["--skip-compatibility-check"],
    ):
        for command in ("update", "apps"):
            stderr = refused_for_client(vm, [command, "install", *override, url])
            assert "dangerously-insecure = true" in stderr, (command, override)
    assert not exists(vm, MARKER)
    rugix.assert_boot(default="a", active="b")
