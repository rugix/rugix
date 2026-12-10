"""Rollback protection of apps: Rugix Ctrl installs an app bundle only if its
authenticated version is at least the app's minimum, and only if it is built for
the device's product, if one is configured and the bundle lists products.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import Bundler, VMHandle

from support import app_info, apps, refused, write_ctrl_config

APP_NAME = "rollback-app"
ORCHESTRATOR = """\
#!/bin/bash
set -euo pipefail
case "$1" in
    activate | start) touch /tmp/{app}-{label}-started ;;
    deactivate | stop) ;;
    status) echo '{{"state": "running"}}' ;;
esac
"""
INSTALL = ["rugix-ctrl", "apps", "install", "--insecure-skip-bundle-verification"]


@pytest.fixture
def boot_system() -> str:
    return "customized-amd64-apps"


def _pack(bundler: Bundler, directory: Path, label: str, versioning: list[str]) -> Path:
    source = directory / label
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir(parents=True)
    (source / "orchestrator").write_text(ORCHESTRATOR.format(app=APP_NAME, label=label))
    (source / "orchestrator").chmod(0o755)
    output = directory / f"{label}.rugixb"
    output.unlink(missing_ok=True)
    return bundler.apps_pack(
        "generic", ["--app", APP_NAME, *versioning], source / "orchestrator", output
    )


@pytest.fixture(scope="module")
def app_bundles(bundler: Bundler, rugix_project: Path) -> dict[str, Path]:
    """App bundles with different versions and products."""
    directory = rugix_project / "build" / "rollback-apps"
    directory.mkdir(parents=True, exist_ok=True)
    versions = {
        "unversioned": [],
        "v1": ["--version", "1.0"],
        "v2": ["--version", "2.0"],
        "gateway": ["--version", "2.0", "--product", "gateway"],
        "panel": ["--version", "2.0", "--product", "panel"],
    }
    return {
        label: _pack(bundler, directory, label, versioning)
        for label, versioning in versions.items()
    }


def _generations(vm: VMHandle) -> int:
    if APP_NAME not in apps(vm):
        return 0
    return len(app_info(vm, APP_NAME)["generations"])


def test_app_minimums_and_products_are_checked_on_installation(
    vm: VMHandle,
    app_bundles: dict[str, Path],
    bundle_url: Callable[[Path], str],
) -> None:
    """With a configured minimum for the app, app bundles below it or without a
    version are refused and leave no generation behind. With a configured
    product, product-independent app bundles and app bundles that list the
    product install, while app bundles only for another product are refused. With
    `require-app-products`, product-independent app bundles are refused as well."""
    install = [*INSTALL, "--no-activate"]
    write_ctrl_config(
        vm,
        '[bundle-policy]\nproduct = "gateway"\n'
        f'[bundle-policy.minimum-app-versions]\n{APP_NAME} = "2.0"\n',
    )
    for label, reason in (
        ("unversioned", "declares no version, but the minimum version 2.0"),
        ("v1", "version 1.0 is below the minimum version 2.0"),
        ("panel", 'not built for the product "gateway"'),
    ):
        stderr = refused(vm, [*install, bundle_url(app_bundles[label])])
        assert reason in stderr, (label, stderr)
        assert _generations(vm) == 0, label

    vm.run([*install, bundle_url(app_bundles["v2"])], hide=True, timeout=600)
    assert _generations(vm) == 1
    vm.run([*install, bundle_url(app_bundles["gateway"])], hide=True, timeout=600)
    assert _generations(vm) == 2

    write_ctrl_config(
        vm, '[bundle-policy]\nproduct = "gateway"\nrequire-app-products = true\n'
    )
    stderr = refused(vm, [*install, bundle_url(app_bundles["v2"])])
    assert 'not built for the product "gateway"' in stderr, stderr
    assert _generations(vm) == 2

    stderr = refused(
        vm,
        [*install, "--insecure-allow-downgrade", bundle_url(app_bundles["panel"])],
    )
    assert 'not built for the product "gateway"' in stderr, stderr
    vm.run(
        [*install, "--insecure-allow-downgrade", bundle_url(app_bundles["gateway"])],
        hide=True,
        timeout=600,
    )
    assert _generations(vm) == 3
