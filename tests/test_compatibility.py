"""Admission: Rugix Ctrl installs an update only if the components installed after
it are consistent, unless root explicitly skips the check.

The device declares the component ``system.test-os`` at version 2 and a policy
that requires version 2 or later, which refuses downgrades. The bundles are
incremental updates whose script records that it ran.
"""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import Bundler, RugixCtrl, VMHandle

from support import exists, refused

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
DEVICE_COMPONENTS = {
    "test-os.toml": 'id = "system.test-os"\nversion = "2"\n',
    "policy.toml": (
        'id = "policy.no-downgrade"\n\n'
        '[[requires]]\nid = "system.test-os"\nversion = ">=2"\n'
    ),
}


def _marker(name: str) -> str:
    return f"/tmp/admitted-{name}"


def _script_bundle(
    bundler: Bundler, directory: Path, name: str, component: str
) -> Path:
    shutil.rmtree(directory / name, ignore_errors=True)
    (directory / name / "payloads").mkdir(parents=True)
    (directory / name / "components").mkdir()
    (directory / name / "payloads" / "update-script.sh").write_text(
        f"#!/bin/bash\ntouch {_marker(name)}\n"
    )
    (directory / name / "components" / "component.toml").write_text(component)
    (directory / name / "rugix-bundle.toml").write_text(MANIFEST)
    return bundler.bundle(directory / name, directory / f"{name}.rugixb")


@pytest.fixture(scope="module")
def bundles(bundler: Bundler, rugix_project: Path) -> dict[str, Path]:
    """Bundles that upgrade, downgrade, and require missing hardware."""
    directory = rugix_project / "build" / "admission"
    directory.mkdir(parents=True, exist_ok=True)
    return {
        "upgrade": _script_bundle(
            bundler, directory, "upgrade", 'id = "system.test-os"\nversion = "3"\n'
        ),
        "downgrade": _script_bundle(
            bundler, directory, "downgrade", 'id = "system.test-os"\nversion = "1"\n'
        ),
        "incompatible": _script_bundle(
            bundler,
            directory,
            "incompatible",
            'id = "driver.test-board"\nversion = "1"\n\n'
            '[[requires]]\nid = "hardware.test-board"\n',
        ),
    }


@pytest.fixture
def admitting_vm(vm: VMHandle) -> VMHandle:
    """A VM with the device's components."""
    vm.run(["mkdir", "-p", "/etc/rugix/components"], hide=True)
    for name, content in DEVICE_COMPONENTS.items():
        vm.run(
            ["sh", "-c", f"printf '%s' '{content}' >/etc/rugix/components/{name}"],
            hide=True,
        )
    return vm


def test_incompatible_updates_and_downgrades_are_refused(
    admitting_vm: VMHandle,
    rugix: RugixCtrl,
    bundles: dict[str, Path],
    bundle_url: Callable[[Path], str],
) -> None:
    """Updates whose components are inconsistent with the installed ones are
    refused before they take effect, and root may skip the check explicitly."""
    vm = admitting_vm
    install = ["rugix-ctrl", "update", "install", "--insecure-skip-bundle-verification"]
    for name in ("downgrade", "incompatible"):
        stderr = refused(vm, [*install, bundle_url(bundles[name])])
        assert "component compatibility check failed" in stderr, name
        assert not exists(vm, _marker(name)), name

    vm.run([*install, bundle_url(bundles["upgrade"])], hide=True, timeout=600)
    assert exists(vm, _marker("upgrade"))

    vm.run(
        [*install, "--skip-compatibility-check", bundle_url(bundles["downgrade"])],
        hide=True,
        timeout=600,
    )
    assert exists(vm, _marker("downgrade"))
