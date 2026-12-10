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

from support import assert_boot_unchanged, bundle_hash, exists, refused

REMOTE_BUNDLE = "/tmp/modified.rugixb"
RECEIVED = "/tmp/received-blocks"
BLOCK_SIZE = 4096
CORRUPT_BLOCK = 8
MANIFEST = f"""\
update-type = "incremental"

[[payloads]]
filename = "blocks"
[payloads.delivery]
type = "execute"
handler = ["/bin/sh", "-c", "cat >{RECEIVED}"]
[payloads.block-encoding]
chunker = "fixed-4"
"""
BLOCKS = b"".join(
    f"block {index:04}\n".encode().ljust(BLOCK_SIZE, b".") for index in range(16)
)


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
        stderr = refused(
            vm,
            ["rugix-ctrl", "update", "install", "--reboot", "set"]
            + ["--bundle-hash", expected_hash, source],
        )
        # The blocks are compressed, so the modified block may fail to decompress
        # before its hash is checked.
        assert (
            "invalid block hash" in stderr or "unable to decompress block" in stderr
        ), source
    assert_boot_unchanged(vm, rugix)


@pytest.fixture(scope="module")
def blocks_bundle(bundler: Bundler, rugix_project: Path) -> Path:
    """Incremental bundle whose handler writes the blocks it receives to a file.

    The payload has 16 uncompressed blocks of 4 KiB, each with a distinct header.
    """
    directory = rugix_project / "build" / "integrity-blocks"
    (directory / "payloads").mkdir(parents=True, exist_ok=True)
    (directory / "payloads" / "blocks").write_bytes(BLOCKS)
    (directory / "rugix-bundle.toml").write_text(MANIFEST)
    return bundler.bundle(directory, directory.with_suffix(".rugixb"))


@pytest.fixture(scope="module")
def corrupt_blocks_bundle(blocks_bundle: Path) -> Path:
    """The blocks bundle with one byte inverted in its ninth block."""
    data = bytearray(blocks_bundle.read_bytes())
    block = f"block {CORRUPT_BLOCK:04}\n".encode()
    position = data.index(block) + BLOCK_SIZE // 2
    assert data.count(block) == 1
    data[position] ^= 0xFF
    output = blocks_bundle.with_name("integrity-blocks-corrupt.rugixb")
    output.write_bytes(data)
    return output


def test_modified_blocks_never_reach_their_target(
    vm: VMHandle,
    bundler: Bundler,
    blocks_bundle: Path,
    corrupt_blocks_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """The handler of a payload receives only the verified blocks before a
    modified block, over HTTP and from a file, and every block of the unmodified
    bundle."""
    expected_hash = bundle_hash(bundler, blocks_bundle)
    vm.upload(corrupt_blocks_bundle, REMOTE_BUNDLE)
    install = ["rugix-ctrl", "update", "install", "--bundle-hash", expected_hash]
    for source in (bundle_url(corrupt_blocks_bundle), REMOTE_BUNDLE):
        vm.run(["rm", "-f", RECEIVED], hide=True)
        stderr = refused(vm, [*install, source])
        assert "invalid block hash" in stderr, source
        if exists(vm, RECEIVED):
            received = _received(vm)
            assert BLOCKS.startswith(received), source
            assert len(received) <= CORRUPT_BLOCK * BLOCK_SIZE, source

    vm.run([*install, bundle_url(blocks_bundle)], hide=True, timeout=600)
    assert _received(vm) == BLOCKS


def _received(vm: VMHandle) -> bytes:
    """Return the bytes that the handler wrote, read as hex to keep them exact."""
    output = vm.run(["od", "-An", "-v", "-tx1", RECEIVED], hide=True).stdout
    return bytes.fromhex("".join(output.split()))
