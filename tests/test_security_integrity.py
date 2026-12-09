"""Integrity: Rugix Ctrl uses a payload block only once it matches the hash in the
authentic bundle header.

The tests authenticate the header with ``--bundle-hash``, so that only the
modified payload data can cause the refusal.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import BakeryBuilder, Bundler, RugixCtrl, VMHandle

from support import assert_boot_unchanged, bundle_hash, refused

REMOTE_BUNDLE = "/tmp/modified.rugixb"


@pytest.fixture(scope="module")
def update_bundle(bakery: BakeryBuilder) -> Path:
    return bakery.bake_bundle("customized-amd64-delta")


@pytest.fixture(scope="module")
def modified_bundle(update_bundle: Path, rugix_project: Path) -> Path:
    """The update bundle with one byte of payload data inverted.

    The header and the payload headers take up the first kilobytes, so the byte
    in the middle of the file belongs to a block of the system payload.
    """
    data = bytearray(update_bundle.read_bytes())
    data[len(data) // 2] ^= 0xFF
    output = rugix_project / "build" / "integrity-modified.rugixb"
    output.write_bytes(data)
    return output


def test_modified_payload_blocks_are_refused(
    vm: VMHandle,
    rugix: RugixCtrl,
    bundler: Bundler,
    update_bundle: Path,
    modified_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """A bundle with a modified payload block is refused over HTTP and from a
    file, and the system keeps booting the committed group."""
    expected_hash = bundle_hash(bundler, update_bundle)
    assert bundle_hash(bundler, modified_bundle) == expected_hash
    vm.upload(modified_bundle, REMOTE_BUNDLE)
    for source in (bundle_url(modified_bundle), REMOTE_BUNDLE):
        refused(
            vm,
            ["rugix-ctrl", "update", "install", "--reboot", "set"]
            + ["--bundle-hash", expected_hash, source],
        )
    assert_boot_unchanged(vm, rugix)
