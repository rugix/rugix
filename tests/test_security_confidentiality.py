"""Confidentiality: Rugix Ctrl decrypts an encrypted bundle only with a configured
key that unwraps its content key, and only after its header is authentic.

The device holds the pre-shared key ``device.psk``. Key envelopes wrap the
content key of the bundle for the holders of pre-shared keys.
"""

from __future__ import annotations

import re
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import BakeryBuilder, Bundler, CmdResult, RugixCtrl, VMHandle

from support import (
    TEST_ROOT_CONFIG,
    UPDATE_PAGE,
    assert_boot_unchanged,
    refused,
    spare_partitions,
    web_page,
    write_ctrl_config,
)

DEVICE_KEY = "/etc/rugix/bundle.psk"
DECRYPTION_CONFIG = (
    TEST_ROOT_CONFIG
    + f'\n[encryption]\nkeys = [{{ type = "pre-shared", path = "{DEVICE_KEY}" }}]\n'
)
REMOTE_BUNDLE = "/var/www/html/encrypted.rugixb"
BUNDLE_URL = "http://localhost/encrypted.rugixb"


@pytest.fixture(scope="module")
def encryption_dir(rugix_project: Path) -> Path:
    directory = rugix_project / "build" / "confidentiality"
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    return directory


@pytest.fixture(scope="module")
def keys(bundler: Bundler, encryption_dir: Path) -> Path:
    """Content key, the device's pre-shared key, another pre-shared key, and an
    envelope of the content key for each pre-shared key."""
    for command, name in [
        ("generate-content-key", "content.key"),
        ("generate-psk", "device.psk"),
        ("generate-psk", "other.psk"),
    ]:
        bundler.run(["encryption", command, str(encryption_dir / name)])
    for psk in ("device", "other"):
        bundler.run(
            ["encryption", "create-envelope"]
            + ["--content-key", str(encryption_dir / "content.key")]
            + ["--psk", str(encryption_dir / f"{psk}.psk")]
            + [str(encryption_dir / f"{psk}.rugixk")]
        )
    return encryption_dir


@pytest.fixture(scope="module")
def encrypted(bakery: BakeryBuilder, bundler: Bundler, keys: Path) -> Path:
    """The update bundle, encrypted with the content key."""
    source = keys / "source"
    bundler.run(
        ["unpack", str(bakery.bake_bundle("customized-amd64-delta")), str(source)]
    )
    output = keys / "encrypted.rugixb"
    bundler.run(
        [
            "bundle",
            "--encrypt-with",
            str(keys / "content.key"),
            str(source),
            str(output),
        ]
    )
    shutil.rmtree(source)
    return output


@pytest.fixture(scope="module")
def signed_encrypted(
    bundler: Bundler, encrypted: Path, keys: Path, update_keys: Path
) -> Path:
    """The encrypted bundle, signed by ``signer.crt``."""
    return bundler.sign(
        encrypted,
        update_keys / "signer.crt",
        update_keys / "signer.key",
        keys / "signed-encrypted.rugixb",
    )


def _with_envelope(bundler: Bundler, bundle: Path, envelope: Path) -> Path:
    output = bundle.with_name(f"{bundle.stem}-{envelope.stem}.rugixb")
    bundler.run(
        ["encryption", "embed-envelope", str(bundle), str(envelope), str(output)]
    )
    return output


@pytest.fixture(scope="module")
def device_bundle(bundler: Bundler, signed_encrypted: Path, keys: Path) -> Path:
    """The encrypted bundle with an embedded envelope for the device's key."""
    return _with_envelope(bundler, signed_encrypted, keys / "device.rugixk")


@pytest.fixture(scope="module")
def unsigned_bundle(bundler: Bundler, encrypted: Path, keys: Path) -> Path:
    """The unsigned encrypted bundle with an envelope for the device's key."""
    return _with_envelope(bundler, encrypted, keys / "device.rugixk")


@pytest.fixture(scope="module")
def other_bundle(bundler: Bundler, signed_encrypted: Path, keys: Path) -> Path:
    """The encrypted bundle with an embedded envelope for another key only."""
    return _with_envelope(bundler, signed_encrypted, keys / "other.rugixk")


def _configure_decryption(vm: VMHandle, keys: Path) -> None:
    """Verify bundles with the test root and hold the device key, until reboot."""
    vm.upload(keys / "device.psk", DEVICE_KEY)
    vm.run(["chmod", "600", DEVICE_KEY], hide=True)
    write_ctrl_config(vm, DECRYPTION_CONFIG)


@pytest.fixture
def decrypting_vm(vm: VMHandle, keys: Path) -> VMHandle:
    """A VM that verifies bundles with the test root and holds the device key."""
    _configure_decryption(vm, keys)
    return vm


def test_encrypted_bundles_need_a_matching_key(
    decrypting_vm: VMHandle,
    rugix: RugixCtrl,
    signed_encrypted: Path,
    other_bundle: Path,
    unsigned_bundle: Path,
    device_bundle: Path,
    keys: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Encrypted bundles without an envelope for a device key, with an envelope
    for another key, or without an authentic header, even if root skips the
    verification, are refused. With an
    envelope for the device key, embedded or given separately, they install."""
    vm = decrypting_vm
    spare = spare_partitions(vm)
    install = ["rugix-ctrl", "update", "install", "--reboot", "set"]
    for bundle in (signed_encrypted, other_bundle):
        stderr = refused(vm, [*install, bundle_url(bundle)])
        assert "unable to obtain the content key" in stderr, bundle.name
    stderr = refused(
        vm,
        [*install, "--insecure-skip-bundle-verification", bundle_url(unsigned_bundle)],
    )
    assert "encrypted bundles require verified signatures" in stderr
    vm.upload(keys / "other.rugixk", "/tmp/other.rugixk")
    stderr = refused(
        vm,
        [*install, "--key-envelope", "/tmp/other.rugixk", bundle_url(signed_encrypted)],
    )
    assert "unable to obtain the content key" in stderr
    assert spare_partitions(vm) == spare
    assert_boot_unchanged(vm, rugix)

    _configure_decryption(vm, keys)
    vm.upload(keys / "device.rugixk", "/tmp/device.rugixk")
    vm.run(
        ["rugix-ctrl", "update", "install", "--reboot", "no"]
        + ["--key-envelope", "/tmp/device.rugixk", bundle_url(signed_encrypted)],
        hide=True,
        timeout=600,
    )
    rugix.install_and_reboot(bundle_url(device_bundle), insecure=False)
    rugix.assert_boot(default="a", active="b")
    assert UPDATE_PAGE in web_page(vm)


def test_encrypted_dynamic_delta_over_http(
    decrypting_vm: VMHandle, rugix: RugixCtrl, device_bundle: Path
) -> None:
    """An encrypted bundle served over HTTP reuses the blocks of indexed local
    slots, downloading only a fraction of the bundle, and the update boots."""
    vm = decrypting_vm
    vm.upload(device_bundle, REMOTE_BUNDLE)
    vm.run(["chmod", "644", REMOTE_BUNDLE], hide=True)
    for slot in ("boot-a", "system-a"):
        vm.run(
            ["rugix-ctrl", "slots", "create-index", slot, "casync-64", "sha512-256"],
            hide=True,
        )
    result = rugix.update_install(BUNDLE_URL, reboot="no", insecure=False)
    assert _downloaded_percent(result) < 50

    vm.run_disconnecting(["rugix-ctrl", "system", "reboot", "--spare"])
    vm.wait_for_reboot()
    rugix.assert_boot(default="a", active="b")
    assert UPDATE_PAGE in web_page(vm)


def _downloaded_percent(result: CmdResult) -> float:
    downloaded = re.search(r"downloaded ([\d.]+)% .* of the full bundle", result.stderr)
    assert downloaded is not None, result.stderr
    return float(downloaded.group(1))
