"""Rollback protection of apps: Rugix Ctrl installs an app bundle only if its
authenticated version is at least the app's minimum, and only if it is built for
the device's product, if one is configured and the bundle lists products. The
minimum is the stricter of the configured one and the app's floor, which a bundle
raises once its generation's activation commits, and which survives removing the
app.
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
    activate | start) {activate} ;;
    deactivate | stop) ;;
    status) echo '{{"state": "running"}}' ;;
esac
"""
INSTALL = ["rugix-ctrl", "apps", "install", "--insecure-skip-bundle-verification"]


@pytest.fixture
def boot_system() -> str:
    return "customized-amd64-apps"


def _pack(
    bundler: Bundler,
    directory: Path,
    label: str,
    versioning: list[str],
    *,
    fails: bool = False,
) -> Path:
    source = directory / label
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir(parents=True)
    activate = "exit 1" if fails else f"touch /tmp/{APP_NAME}-{label}-started"
    (source / "orchestrator").write_text(ORCHESTRATOR.format(activate=activate))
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
        "v1.5": ["--version", "1.5"],
        "v2": ["--version", "2.0"],
        "v2-floor": ["--version", "2.0", "--version-floor", "2.0"],
        "gateway": ["--version", "2.0", "--product", "gateway"],
        "panel": ["--version", "2.0", "--product", "panel"],
    }
    bundles = {
        label: _pack(bundler, directory, label, versioning)
        for label, versioning in versions.items()
    }
    bundles["v3-failing"] = _pack(
        bundler,
        directory,
        "v3-failing",
        ["--version", "3.0", "--version-floor", "3.0"],
        fails=True,
    )
    return bundles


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


def _active(vm: VMHandle) -> int | None:
    lifecycle = app_info(vm, APP_NAME)["lifecycle"]
    return lifecycle.get("generation") if lifecycle["state"] == "active" else None


def _install(vm: VMHandle, url: str, *args: str) -> None:
    vm.run([*INSTALL, *args, url], hide=True, timeout=600)


FLOOR_REFUSAL = "below the minimum version 2.0 recorded on the device"


def test_floors_rise_only_with_committed_activations(
    vm: VMHandle,
    app_bundles: dict[str, Path],
    bundle_url: Callable[[Path], str],
) -> None:
    """A bundle's floor takes effect only once its generation's activation commits:
    a generation that fails to activate records no floor, and the previous one is
    restored. Once a floor is recorded, installing, activating, and rolling back
    to versions below it are refused without changing the active generation. Root
    may roll back with `--insecure-allow-downgrade`, which leaves the floor in
    place. Garbage collection removes generations below the floor."""
    url = {label: bundle_url(bundle) for label, bundle in app_bundles.items()}
    _install(vm, url["v1"])
    assert _active(vm) == 1

    refused(vm, [*INSTALL, url["v3-failing"]])
    assert _active(vm) == 1
    _install(vm, url["v2-floor"])
    assert _active(vm) == 3

    stderr = refused(vm, [*INSTALL, url["v1"]])
    assert FLOOR_REFUSAL in stderr, stderr
    assert _generations(vm) == 3
    info = app_info(vm, APP_NAME)
    assert info["minimumVersion"] == {"version": "2.0", "source": "floor"}, info
    generations = {
        generation["number"]: generation for generation in info["generations"]
    }
    assert FLOOR_REFUSAL in generations[1]["refused"], generations
    assert (generations[3]["version"], generations[3]["versionFloor"]) == ("2.0", "2.0")
    assert "refused" not in generations[3], generations
    for command in (
        ["rugix-ctrl", "apps", "rollback", APP_NAME],
        ["rugix-ctrl", "apps", "activate", APP_NAME, "1"],
    ):
        stderr = refused(vm, command)
        assert FLOOR_REFUSAL in stderr, (command, stderr)
        assert _active(vm) == 3, command

    vm.run(
        ["rugix-ctrl", "apps", "activate", "--insecure-allow-downgrade", APP_NAME, "1"],
        hide=True,
        timeout=600,
    )
    assert _active(vm) == 1
    stderr = refused(vm, [*INSTALL, url["v1.5"]])
    assert FLOOR_REFUSAL in stderr, stderr
    vm.run(["rugix-ctrl", "apps", "activate", APP_NAME, "3"], hide=True, timeout=600)
    removed = vm.run_json(["rugix-ctrl", "apps", "gc"])[APP_NAME]["removed"]
    assert isinstance(removed, list) and 1 in removed, removed
    assert _active(vm) == 3


def test_staged_generations_are_checked_on_activation(
    vm: VMHandle,
    app_bundles: dict[str, Path],
    bundle_url: Callable[[Path], str],
) -> None:
    """A generation staged with `--no-activate` before another generation raised
    the floor is refused on activation, and the active workload stays as it is."""
    url = {label: bundle_url(bundle) for label, bundle in app_bundles.items()}
    _install(vm, url["v1.5"], "--no-activate")
    _install(vm, url["v2-floor"])
    assert _active(vm) == 2
    stderr = refused(vm, ["rugix-ctrl", "apps", "activate", APP_NAME, "1"])
    assert FLOOR_REFUSAL in stderr, stderr
    assert _active(vm) == 2


def test_floors_survive_removal_until_a_factory_reset(
    vm: VMHandle,
    app_bundles: dict[str, Path],
    bundle_url: Callable[[Path], str],
) -> None:
    """Removing an app keeps its floor, so reinstalling an older version is
    refused. A factory reset clears the floor together with the apps."""
    url = {label: bundle_url(bundle) for label, bundle in app_bundles.items()}
    _install(vm, url["v2-floor"])
    vm.run(["rugix-ctrl", "apps", "remove", APP_NAME], hide=True, timeout=600)
    assert APP_NAME not in apps(vm)
    stderr = refused(vm, [*INSTALL, url["v1"]])
    assert FLOOR_REFUSAL in stderr, stderr
    assert APP_NAME not in apps(vm)

    vm.run_disconnecting(["rugix-ctrl", "state", "reset"])
    vm.wait_for_reboot()
    _install(vm, url["v1"])
    assert _active(vm) == 1


def test_running_generations_below_a_raised_minimum_keep_running(
    vm: VMHandle,
    app_bundles: dict[str, Path],
    bundle_url: Callable[[Path], str],
) -> None:
    """A generation below a minimum that the configuration raised later keeps
    running and can be started and stopped, and an update that fails to activate
    restores it."""
    url = {label: bundle_url(bundle) for label, bundle in app_bundles.items()}
    _install(vm, url["v1"])
    write_ctrl_config(vm, f'[bundle-policy.minimum-app-versions]\n{APP_NAME} = "2.0"\n')
    for command in ("stop", "start"):
        vm.run(["rugix-ctrl", "apps", command, APP_NAME], hide=True, timeout=600)
    assert _active(vm) == 1
    [active] = [g for g in app_info(vm, APP_NAME)["generations"] if g["active"]]
    assert "below the minimum version 2.0 configured" in active["refused"], active
    refused(vm, [*INSTALL, url["v3-failing"]])
    assert _active(vm) == 1
