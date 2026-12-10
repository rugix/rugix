"""Rollback protection of the system: Rugix Ctrl installs a full or incremental
system update only if its authenticated version is at least the minimum that
``/etc/rugix/ctrl.toml`` configures, and only if it lists the device's product, if
one is configured.

Most bundles are incremental updates whose script records that it ran. A full
system bundle checks that refused updates leave the spare partitions untouched.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import BakeryBuilder, Bundler, RugixCtrl, VMHandle

from support import (
    assert_boot_unchanged,
    exists,
    refused,
    spare_partitions,
    write_ctrl_config,
)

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
INSTALL = ["rugix-ctrl", "update", "install", "--insecure-skip-bundle-verification"]
POLICY = '[bundle-policy]\nminimum-system-version = "2.0"\n'
PRODUCT_POLICY = '[bundle-policy]\nproduct = "gateway"\n'


def _marker(name: str) -> str:
    return f"/tmp/rollback-{name}"


def _script_bundle(
    bundler: Bundler, directory: Path, name: str, versioning: list[str]
) -> Path:
    shutil.rmtree(directory / name, ignore_errors=True)
    (directory / name / "payloads").mkdir(parents=True)
    (directory / name / "payloads" / "update-script.sh").write_text(
        f"#!/bin/bash\ntouch {_marker(name)}\n"
    )
    (directory / name / "rugix-bundle.toml").write_text(MANIFEST)
    output = directory / f"{name}.rugixb"
    output.unlink(missing_ok=True)
    bundler.run(["bundle", *versioning, str(directory / name), str(output)])
    return output


@pytest.fixture(scope="module")
def bundles(bundler: Bundler, rugix_project: Path) -> dict[str, Path]:
    """Incremental bundles with different versions and products."""
    directory = rugix_project / "build" / "rollback"
    directory.mkdir(parents=True, exist_ok=True)
    versions = {
        "unversioned": [],
        "below": ["--version", "1.9", "--product", "gateway"],
        "prerelease": ["--version", "2.0-rc.1", "--product", "gateway"],
        "equal": ["--version", "2.0", "--product", "gateway"],
        "above": ["--version", "2.1", "--product", "gateway"],
        "other-product": ["--version", "2.1", "--product", "panel"],
    }
    return {
        name: _script_bundle(bundler, directory, name, versioning)
        for name, versioning in versions.items()
    }


@pytest.fixture(scope="module")
def full_bundle(bakery: BakeryBuilder, bundler: Bundler, rugix_project: Path) -> Path:
    """The test system as a full update with version 1.0 for the product `panel`."""
    base = bakery.bake_bundle("customized-amd64")
    unpacked = rugix_project / "build" / "rollback-full"
    shutil.rmtree(unpacked, ignore_errors=True)
    bundler.run(["unpack", str(base), str(unpacked)])
    output = rugix_project / "build" / "rollback-full.rugixb"
    output.unlink(missing_ok=True)
    bundler.run(
        ["bundle", "--version", "1.0", "--product", "panel"]
        + [str(unpacked), str(output)]
    )
    shutil.rmtree(unpacked)
    return output


def test_system_updates_below_the_minimum_are_refused(
    vm: VMHandle, bundles: dict[str, Path], bundle_url: Callable[[Path], str]
) -> None:
    """With a configured minimum, incremental updates below it and updates
    without a version are refused before their script runs, while updates at or
    above it install. Root installs a refused version with
    `--insecure-allow-downgrade`."""
    write_ctrl_config(vm, POLICY)
    for name, reason in (
        ("unversioned", "declares no version, but the minimum version 2.0"),
        ("below", "version 1.9 is below the minimum version 2.0"),
        ("prerelease", "version 2.0-rc.1 is below the minimum version 2.0"),
    ):
        stderr = refused(vm, [*INSTALL, bundle_url(bundles[name])])
        assert reason in stderr, (name, stderr)
        assert "configured in /etc/rugix/ctrl.toml" in stderr, (name, stderr)
        assert not exists(vm, _marker(name)), name

    for name in ("equal", "above"):
        vm.run([*INSTALL, bundle_url(bundles[name])], hide=True, timeout=600)
        assert exists(vm, _marker(name)), name

    vm.run(
        [*INSTALL, "--insecure-allow-downgrade", bundle_url(bundles["below"])],
        hide=True,
        timeout=600,
    )
    assert exists(vm, _marker("below"))


def test_unversioned_updates_install_without_a_minimum(
    vm: VMHandle, bundles: dict[str, Path], bundle_url: Callable[[Path], str]
) -> None:
    """Without a configured minimum, updates without a version and older
    versions install as before."""
    for name in ("unversioned", "below"):
        vm.run([*INSTALL, bundle_url(bundles[name])], hide=True, timeout=600)
        assert exists(vm, _marker(name)), name


def test_system_updates_for_other_products_are_refused(
    vm: VMHandle, bundles: dict[str, Path], bundle_url: Callable[[Path], str]
) -> None:
    """With a configured product, system updates that do not list it are refused,
    also with `--insecure-allow-downgrade`, which skips only the version
    comparison."""
    write_ctrl_config(vm, PRODUCT_POLICY)
    for name in ("unversioned", "other-product"):
        for override in ([], ["--insecure-allow-downgrade"]):
            stderr = refused(vm, [*INSTALL, *override, bundle_url(bundles[name])])
            assert 'not built for the product "gateway"' in stderr, (name, stderr)
            assert not exists(vm, _marker(name)), name

    vm.run([*INSTALL, bundle_url(bundles["above"])], hide=True, timeout=600)
    assert exists(vm, _marker("above"))


def test_refused_full_updates_leave_the_spare_partitions_unchanged(
    vm: VMHandle,
    rugix: RugixCtrl,
    full_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """A full system update below the minimum, or for another product, is refused
    before it writes the spare partitions or selects the spare group."""
    before = spare_partitions(vm)
    for config, reason in (
        (POLICY, "version 1.0 is below the minimum version 2.0"),
        (PRODUCT_POLICY, 'not built for the product "gateway"'),
    ):
        write_ctrl_config(vm, config)
        stderr = refused(
            vm, [*INSTALL, "--reboot", "set", bundle_url(full_bundle)], timeout=1200
        )
        assert reason in stderr, stderr
    assert spare_partitions(vm) == before
    assert_boot_unchanged(vm, rugix)
