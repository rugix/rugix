"""Authorization: clients of the Rugix Ctrl daemon may only perform the operations
that the daemon's policy permits.

Members of the ``rugix-daemon`` group are daemon clients. The base layer
installs the daemon with its default policy, which permits update installation
but disables insecure operations and all optional features.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import Bundler, CmdResult, RugixCtrl, VMHandle

from support import (
    assert_boot_unchanged,
    exists,
    refused,
    trust_test_root,
    wait_until,
)

CLIENT = "rugix-client"
MARKER = "/tmp/authorization-marker"
CONFIG = "/tmp/app-config.json"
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
def script_bundle(bundler: Bundler, rugix_project: Path) -> Path:
    """Incremental bundle whose script creates a marker file."""
    directory = rugix_project / "build" / "authorization"
    (directory / "payloads").mkdir(parents=True, exist_ok=True)
    (directory / "payloads" / "update-script.sh").write_text(
        f"#!/bin/bash\ntouch {MARKER}\n"
    )
    (directory / "rugix-bundle.toml").write_text(MANIFEST)
    return bundler.bundle(directory, directory.with_suffix(".rugixb"))


@pytest.fixture
def daemon_vm(vm: VMHandle) -> VMHandle:
    """A VM whose daemon trusts the test root and that has a client user."""
    trust_test_root(vm)
    vm.run(["useradd", "--system", "--gid", "rugix-daemon", CLIENT], hide=True)
    vm.run(["systemctl", "restart", "rugix-ctrl-daemon.service"], hide=True)
    wait_until(
        lambda: _as_client(vm, ["daemon", "info", "--json"]).ok,
        "the daemon accepts clients",
        timeout=30,
    )
    vm.run(["sh", "-c", f"echo '{{}}' >{CONFIG} && chmod 644 {CONFIG}"], hide=True)
    return vm


def test_operations_require_their_daemon_features(
    daemon_vm: VMHandle,
    rugix: RugixCtrl,
    script_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Each privileged operation family is refused without its daemon feature,
    before it takes effect."""
    vm = daemon_vm
    url = bundle_url(script_bundle)
    refusals = {
        "system-reboot": [
            ["update", "install", "--reboot", "yes", url],
            ["update", "install", "--reboot", "deferred", url],
            ["system", "reboot"],
            ["system", "reboot", "--spare"],
        ],
        "system-commit": [["system", "commit"]],
        "factory-reset": [["state", "reset"]],
        "app-lifecycle": [
            ["apps", "install", "--config", CONFIG, url],
            ["apps", "activate", "example"],
            ["apps", "deactivate", "example"],
            ["apps", "start", "example"],
            ["apps", "stop", "example"],
            ["apps", "rollback", "example"],
            ["apps", "remove", "example"],
            ["apps", "gc"],
            ["apps", "logs", "example"],
            ["apps", "config", "get", "example"],
            ["apps", "config", "set", "example", CONFIG],
        ],
    }
    for feature, commands in refusals.items():
        for command in commands:
            stderr = _refused_for_client(vm, command)
            assert f"features.{feature} = true" in stderr, command
    assert not exists(vm, MARKER)
    assert_boot_unchanged(vm, rugix)


def test_overrides_require_dangerously_insecure_mode(
    daemon_vm: VMHandle,
    rugix: RugixCtrl,
    script_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Verification and compatibility overrides are refused for daemon clients
    unless the daemon runs in dangerously insecure mode."""
    vm = daemon_vm
    url = bundle_url(script_bundle)
    for override in (
        ["--insecure-skip-bundle-verification"],
        ["--bundle-hash", WRONG_BUNDLE_HASH],
        ["--root-cert", "/etc/rugix/other-root.crt"],
        ["--skip-compatibility-check"],
    ):
        for command in ("update", "apps"):
            stderr = _refused_for_client(vm, [command, "install", *override, url])
            assert "dangerously-insecure = true" in stderr, (command, override)
    assert not exists(vm, MARKER)


def _refused_for_client(vm: VMHandle, args: list[str]) -> str:
    return refused(vm, ["runuser", "-u", CLIENT, "--", "rugix-ctrl", *args])


def _as_client(vm: VMHandle, args: list[str]) -> CmdResult:
    return vm.run(
        ["runuser", "-u", CLIENT, "--", "rugix-ctrl", *args],
        check=False,
        timeout=600,
        hide=True,
    )
