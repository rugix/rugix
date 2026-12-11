"""Integrity of delta updates: Rugix Ctrl uses the output of a static delta only if
it matches the hash that the authentic bundle header declares for it.

Rugix Ctrl recognizes the source of a static delta only in slots that it
installed from a bundle, so the test first installs the full source bundle.
"""

from __future__ import annotations

import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import BakeryBuilder, Bundler, RugixCtrl, VMHandle

from support import BASE_PAGE, UPDATE_PAGE, exists, refused, web_page

SLOT_STATE = "/run/rugix/mounts/data/rugix/slots/{slot}/state.json"


@pytest.fixture(scope="module")
def base_bundle(bakery: BakeryBuilder) -> Path:
    return bakery.bake_bundle("customized-amd64")


@pytest.fixture(scope="module")
def delta_bundle(
    bakery: BakeryBuilder, bundler: Bundler, base_bundle: Path, rugix_project: Path
) -> Path:
    """Static delta from `customized-amd64` to a system with another web page."""
    target = bakery.bake_bundle("customized-amd64-delta")
    output = rugix_project / "build" / "integrity-delta.rugixb"
    return bundler.delta(base_bundle, target, output)


@pytest.fixture(scope="module")
def mismatched_delta(bundler: Bundler, delta_bundle: Path, rugix_project: Path) -> Path:
    """The static delta, but declaring the hash of its source as its output's."""
    unpacked = rugix_project / "build" / "integrity-mismatched"
    shutil.rmtree(unpacked, ignore_errors=True)
    bundler.run(["unpack", str(delta_bundle), str(unpacked)])
    manifest = (unpacked / "rugix-bundle.toml").read_text()
    source_hash = re.search(r'hashes = \["([^"]+)"\]', manifest)
    assert source_hash is not None, manifest
    manifest, replaced = re.subn(
        r'original-hash = "[^"]+"',
        f'original-hash = "{source_hash.group(1)}"',
        manifest,
    )
    assert replaced > 0, manifest
    (unpacked / "rugix-bundle.toml").write_text(manifest)
    output = bundler.bundle(
        unpacked, rugix_project / "build" / "integrity-mismatched.rugixb"
    )
    shutil.rmtree(unpacked)
    return output


def test_delta_output_must_match_its_declared_hash(
    vm: VMHandle,
    rugix: RugixCtrl,
    base_bundle: Path,
    delta_bundle: Path,
    mismatched_delta: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """A static delta whose output does not match the declared hash is refused
    without selecting the spare group or recording the state of the written
    slots, while the delta with the correct hash installs its target system."""
    rugix.install_and_reboot(bundle_url(base_bundle))
    rugix.system_commit()
    rugix.assert_boot(default="b", active="b")

    stderr = refused(
        vm,
        ["rugix-ctrl", "update", "install", "--reboot", "set"]
        + ["--insecure-skip-bundle-verification", bundle_url(mismatched_delta)],
    )
    assert "does not match" in stderr
    # The partially written slot must not be offered as the source of a delta.
    for slot in ("boot-a", "system-a"):
        assert not exists(vm, SLOT_STATE.format(slot=slot)), slot
    vm.reboot()
    rugix.assert_boot(default="b", active="b")
    assert BASE_PAGE in web_page(vm)

    rugix.install_and_reboot(bundle_url(delta_bundle))
    rugix.assert_boot(default="b", active="a")
    assert UPDATE_PAGE in web_page(vm)
    # A successful delta records the state that the refused one must not.
    for slot in ("boot-a", "system-a"):
        assert exists(vm, SLOT_STATE.format(slot=slot)), slot
