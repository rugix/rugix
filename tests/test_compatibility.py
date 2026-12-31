"""Compatibility: Rugix Ctrl installs an update only if the components installed
after it are consistent, unless root explicitly skips the check.

The device declares the component ``system.test-os`` at version 2 and an agent
that works with versions 2 and 3 of it. The bundles are incremental updates whose
script records that it ran.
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
    "agent.toml": (
        'id = "service.test-agent"\nversion = "1"\n\n'
        '[[requires]]\nid = "system.test-os"\nversion = ">=2, <4"\n'
    ),
}


def _marker(name: str) -> str:
    return f"/tmp/compatible-{name}"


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
    """Bundles that suit the agent, break the agent, and require missing
    hardware."""
    directory = rugix_project / "build" / "compatibility"
    directory.mkdir(parents=True, exist_ok=True)
    return {
        "compatible": _script_bundle(
            bundler, directory, "compatible", 'id = "system.test-os"\nversion = "3"\n'
        ),
        "breaks-agent": _script_bundle(
            bundler,
            directory,
            "breaks-agent",
            'id = "system.test-os"\nversion = "4"\n',
        ),
        "missing-hardware": _script_bundle(
            bundler,
            directory,
            "missing-hardware",
            'id = "driver.test-board"\nversion = "1"\n\n'
            '[[requires]]\nid = "hardware.test-board"\n',
        ),
    }


@pytest.fixture
def device_vm(vm: VMHandle) -> VMHandle:
    """A VM with the device's components."""
    vm.run(["mkdir", "-p", "/etc/rugix/components"], hide=True)
    for name, content in DEVICE_COMPONENTS.items():
        vm.run(
            ["sh", "-c", f"printf '%s' '{content}' >/etc/rugix/components/{name}"],
            hide=True,
        )
    return vm


def test_incompatible_updates_are_refused(
    device_vm: VMHandle,
    rugix: RugixCtrl,
    bundles: dict[str, Path],
    bundle_url: Callable[[Path], str],
) -> None:
    """Updates whose components are inconsistent with the installed ones are
    refused before they take effect, and root may skip the check explicitly."""
    vm = device_vm
    install = ["rugix-ctrl", "update", "install", "--insecure-skip-bundle-verification"]
    for name in ("breaks-agent", "missing-hardware"):
        stderr = refused(vm, [*install, bundle_url(bundles[name])])
        assert "component compatibility check failed" in stderr, name
        assert not exists(vm, _marker(name)), name

    vm.run([*install, bundle_url(bundles["compatible"])], hide=True, timeout=600)
    assert exists(vm, _marker("compatible"))

    vm.run(
        [*install, "--skip-compatibility-check", bundle_url(bundles["breaks-agent"])],
        hide=True,
        timeout=600,
    )
    assert exists(vm, _marker("breaks-agent"))
