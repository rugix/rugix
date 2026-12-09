"""Admission of apps: Rugix Ctrl installs and activates an app generation only if
the installed components stay consistent with it, unless root explicitly skips
the check.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import Bundler, VMHandle

from support import apps, exists, refused, wait_for_app_state

APP_NAME = "admission-app"
DEVICE_COMPONENT = "/etc/rugix/components/port-owner.toml"
ORCHESTRATOR = """\
#!/bin/bash
set -euo pipefail
case "$1" in
    activate | start) touch /tmp/{app}-{generation}-started ;;
    deactivate | stop) ;;
    status) echo '{{"state": "running"}}' ;;
esac
"""
COMPONENT = 'id = "app.{app}"\nversion = "{generation}"\n'
PORT_CLAIM = '\n[[claims]]\nid = "network.tcp.9000"\n'
HARDWARE_REQUIREMENT = '\n[[requires]]\nid = "hardware.test-board"\n'


@pytest.fixture
def boot_system() -> str:
    return "customized-amd64-apps"


def _marker(generation: int) -> str:
    return f"/tmp/{APP_NAME}-{generation}-started"


def _pack(
    bundler: Bundler, directory: Path, label: str, generation: int, component: str
) -> Path:
    source = directory / label
    shutil.rmtree(source, ignore_errors=True)
    (source / "components").mkdir(parents=True)
    (source / "orchestrator").write_text(
        ORCHESTRATOR.format(app=APP_NAME, generation=generation)
    )
    (source / "orchestrator").chmod(0o755)
    (source / "components" / "app.toml").write_text(component)
    output = directory / f"{label}.rugixb"
    output.unlink(missing_ok=True)
    return bundler.apps_pack(
        "generic",
        ["--app", APP_NAME, "--components", str(source / "components")],
        source / "orchestrator",
        output,
    )


@pytest.fixture(scope="module")
def app_dir(rugix_project: Path) -> Path:
    directory = rugix_project / "build" / "admission-apps"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def test_incompatible_app_bundles_are_refused(
    vm: VMHandle,
    bundler: Bundler,
    app_dir: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """An app bundle whose components require hardware the device lacks is
    refused and leaves the app uninstalled. Root installs it explicitly."""
    component = COMPONENT.format(app=APP_NAME, generation=1) + HARDWARE_REQUIREMENT
    url = bundle_url(_pack(bundler, app_dir, "missing-hardware", 1, component))
    install = ["rugix-ctrl", "apps", "install", "--insecure-skip-bundle-verification"]
    stderr = refused(vm, [*install, url])
    assert "component compatibility check failed" in stderr
    assert APP_NAME not in apps(vm)
    assert not exists(vm, _marker(1))

    vm.run([*install, "--skip-compatibility-check", url], hide=True, timeout=600)
    wait_for_app_state(vm, APP_NAME, "running")
    assert exists(vm, _marker(1))


def test_conflicting_activations_are_refused(
    vm: VMHandle,
    bundler: Bundler,
    app_dir: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Activating a generation that conflicts with an installed component is
    refused, the previous generation stays active, and the refused generation's
    workload never starts. Root activates it explicitly.

    Generation 2 claims a TCP port. After it is installed without being
    activated, the device declares a component that claims the same port.
    """
    first = _pack(
        bundler, app_dir, "first", 1, COMPONENT.format(app=APP_NAME, generation=1)
    )
    second = _pack(
        bundler,
        app_dir,
        "second",
        2,
        COMPONENT.format(app=APP_NAME, generation=2) + PORT_CLAIM,
    )
    install = ["rugix-ctrl", "apps", "install", "--insecure-skip-bundle-verification"]
    vm.run([*install, bundle_url(first)], hide=True, timeout=600)
    wait_for_app_state(vm, APP_NAME, "running")
    vm.run([*install, "--no-activate", bundle_url(second)], hide=True)
    device_component = f'id = "device.port-owner"{PORT_CLAIM}'
    vm.run(["mkdir", "-p", "/etc/rugix/components"], hide=True)
    vm.run(
        ["sh", "-c", f"printf '%s' '{device_component}' >{DEVICE_COMPONENT}"],
        hide=True,
    )

    stderr = refused(vm, ["rugix-ctrl", "apps", "activate", APP_NAME, "2"])
    assert "component compatibility check failed" in stderr
    assert apps(vm)[APP_NAME]["generation"] == 1
    assert exists(vm, _marker(1))
    assert not exists(vm, _marker(2))

    vm.run(
        ["rugix-ctrl", "apps", "activate", "--skip-compatibility-check", APP_NAME, "2"],
        hide=True,
    )
    assert apps(vm)[APP_NAME]["generation"] == 2
    assert exists(vm, _marker(2))
