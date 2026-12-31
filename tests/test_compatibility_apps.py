"""Compatibility of apps: Rugix Ctrl installs and activates an app generation only if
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

APP_NAME = "compatibility-app"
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
    directory = rugix_project / "build" / "compatibility-apps"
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
