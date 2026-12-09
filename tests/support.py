"""Helpers shared by the system tests."""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from rugix_testkit import Bundler, CmdResult, RugixCtrl, VMHandle

BASE_PAGE = "Rugix test system: base"
"""Marker on the web page of `customized-amd64`."""

UPDATE_PAGE = "Rugix test system: update"
"""Marker on the web page of `customized-amd64-delta`, which differs only in it."""


def web_page(vm: VMHandle) -> str:
    """Return the web page that nginx serves on the VM, waiting for nginx."""
    command = ["curl", "--silent", "--fail", "http://localhost/"]
    wait_until(lambda: vm.run(command, check=False, hide=True).ok, "nginx serves")
    return vm.run(command, hide=True).stdout


def exists(vm: VMHandle, path: str) -> bool:
    """Return whether *path* exists on the VM."""
    return vm.run(["test", "-e", path], check=False, hide=True).ok


TEST_ROOT_CONFIG = '[signatures]\nroots = ["/etc/rugix/root.crt"]\n'
"""Rugix Ctrl configuration that verifies bundles with the test root certificate."""


def write_ctrl_config(vm: VMHandle, config: str) -> None:
    """Replace the Rugix Ctrl configuration of the VM with *config*."""
    vm.run(["sh", "-c", f"printf '%s' '{config}' >/etc/rugix/ctrl.toml"], hide=True)


def trust_test_root(vm: VMHandle) -> None:
    """Configure Rugix Ctrl to verify bundles with the test root certificate."""
    write_ctrl_config(vm, TEST_ROOT_CONFIG)


def refused(vm: VMHandle, args: list[str], *, timeout: float = 600) -> str:
    """Run a command that must fail on the VM and return its error output."""
    result = vm.run(args, check=False, hide=True, timeout=timeout)
    assert not result.ok, f"{result.command} succeeded:\n{result.stderr}"
    return result.stderr


def assert_boot_unchanged(vm: VMHandle, rugix: RugixCtrl) -> None:
    """Reboot and check that the committed group `a` with the base system boots,
    so that no refused update selected the spare group."""
    vm.reboot()
    rugix.assert_boot(default="a", active="a")
    assert BASE_PAGE in web_page(vm)


SPARE_PARTITIONS = """
disk=$(lsblk -no PKNAME "$(findmnt -no SOURCE /run/rugix/mounts/data)")
for part in /sys/block/"$disk"/"$disk"*; do
    case "$(cat "$part/partition")" in
        3 | 5) sha256sum "/dev/$(basename "$part")" ;;
    esac
done
"""


def spare_partitions(vm: VMHandle) -> str:
    """Return the checksums of the partitions of the spare group `b`."""
    checksums = vm.run(["sh", "-c", SPARE_PARTITIONS], hide=True, timeout=600).stdout
    assert len(checksums.splitlines()) == 2, checksums
    return checksums


def bundle_hash(bundler: Bundler, bundle: Path) -> str:
    """Return the header hash of *bundle*, which ``--bundle-hash`` takes."""
    result = subprocess.run(
        [bundler.executable, "hash", str(bundle)],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def openssl(directory: Path, *args: str) -> None:
    """Run OpenSSL on the host in *directory*."""
    subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)


def wait_until(
    condition: Callable[[], bool], description: str, *, timeout: float = 60
) -> None:
    """Poll *condition* every second until it holds or *timeout* expires."""
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"timed out after {timeout}s waiting until {description}"
            )
        time.sleep(1)


def apps(vm: VMHandle) -> dict[str, Any]:
    """Return the output of ``rugix-ctrl apps list``."""
    return vm.run_json(["rugix-ctrl", "apps", "list"])


def app_info(vm: VMHandle, app: str) -> Any:
    """Return the output of ``rugix-ctrl apps info``."""
    return vm.run_json(["rugix-ctrl", "apps", "info", app])


def app_logs(vm: VMHandle, app: str, *args: str) -> list[Any]:
    """Return the log records that ``rugix-ctrl apps logs --json`` prints."""
    output = vm.run(
        ["rugix-ctrl", "apps", "logs", app, "--json", *args], hide=True
    ).stdout
    return [json.loads(line) for line in output.splitlines()]


def app_state(vm: VMHandle, app: str) -> str | None:
    """Return the workload state of *app*, or ``None`` if it is not installed."""
    entry = apps(vm).get(app)
    return None if entry is None else entry["status"]["state"]


def wait_for_app_state(
    vm: VMHandle, app: str, state: str, *, timeout: float = 60
) -> None:
    """Wait until the workload of *app* reaches *state*."""
    wait_until(
        lambda: app_state(vm, app) == state, f"{app} is {state}", timeout=timeout
    )


def install_app(vm: VMHandle, url: str) -> None:
    """Install an unsigned app bundle from *url*."""
    vm.run(
        ["rugix-ctrl", "apps", "install", "--insecure-skip-bundle-verification", url],
        timeout=600,
        hide=True,
    )


DAEMON_CLIENT = "rugix-client"
"""User that the daemon client helpers run Rugix Ctrl as."""


def setup_daemon_client(vm: VMHandle) -> None:
    """Trust the test root and create a daemon client user."""
    trust_test_root(vm)
    vm.run(["useradd", "--system", "--gid", "rugix-daemon", DAEMON_CLIENT], hide=True)
    restart_daemon(vm)


def restart_daemon(vm: VMHandle) -> None:
    """Restart the daemon, so that it loads its configuration, and wait for it."""
    vm.run(["systemctl", "restart", "rugix-ctrl-daemon.service"], hide=True)
    wait_until(
        lambda: client_command(vm, ["daemon", "info"]).ok,
        "the daemon accepts clients",
        timeout=30,
    )


def enable_daemon_feature(vm: VMHandle, feature: str) -> None:
    """Enable *feature* in the daemon's policy and restart the daemon."""
    vm.run(
        [
            "sh",
            "-c",
            f"printf '[features]\\n{feature} = true\\n' >/etc/rugix/daemon.toml",
        ],
        hide=True,
    )
    restart_daemon(vm)


def client_command(vm: VMHandle, args: list[str], *, check: bool = False) -> CmdResult:
    """Run Rugix Ctrl as the daemon client."""
    return vm.run(
        ["runuser", "-u", DAEMON_CLIENT, "--", "rugix-ctrl", *args],
        check=check,
        timeout=600,
        hide=True,
    )


def refused_for_client(vm: VMHandle, args: list[str]) -> str:
    """Run Rugix Ctrl as the daemon client, which must fail, and return the error."""
    return refused(vm, ["runuser", "-u", DAEMON_CLIENT, "--", "rugix-ctrl", *args])
