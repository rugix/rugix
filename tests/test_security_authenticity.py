"""Authenticity: Rugix Ctrl installs a bundle only if its header is authentic.

A header is authentic if its signatures satisfy the configured signature settings,
if it has the hash given with ``--bundle-hash``, or if root explicitly skips the
check of an unencrypted bundle. Signer certificates must be valid at the time of
installation and must not be revoked by a configured CRL. Refused bundles leave the
boot selection unchanged.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import BakeryBuilder, Bundler, RugixCtrl, VMHandle
from rugix_testkit.locks import exclusive_lock

from support import (
    TEST_ROOT_CONFIG,
    UPDATE_PAGE,
    assert_boot_unchanged,
    bundle_hash,
    openssl,
    refused,
    spare_partitions,
    trust_test_root,
    web_page,
    write_ctrl_config,
)

WRONG_BUNDLE_HASH = "sha512-256:" + "0" * 64


@pytest.fixture(scope="module")
def update_bundle(bakery: BakeryBuilder) -> Path:
    """Unsigned bundle of a system whose web page differs from the booted one."""
    return bakery.bake_bundle("customized-amd64-delta")


@pytest.fixture(scope="module")
def signed_update(
    bundler: Bundler, update_bundle: Path, update_keys: Path, rugix_project: Path
) -> Path:
    """The update bundle signed by ``signer.crt``, which the test root issued."""
    output = rugix_project / "build" / "authenticity-signed.rugixb"
    return bundler.sign(
        update_bundle, update_keys / "signer.crt", update_keys / "signer.key", output
    )


@pytest.fixture(scope="module")
def foreign_update(
    bundler: Bundler, update_bundle: Path, update_keys: Path, rugix_project: Path
) -> Path:
    """The update bundle signed by a signer that an untrusted root issued."""
    with exclusive_lock(update_keys / ".lock"):
        if not (update_keys / "foreign-signer.crt").exists():
            _issue_foreign_signer(update_keys)
    output = rugix_project / "build" / "authenticity-foreign.rugixb"
    return bundler.sign(
        update_bundle,
        update_keys / "foreign-signer.crt",
        update_keys / "foreign-signer.key",
        output,
    )


@pytest.fixture(scope="module")
def root_crls(update_keys: Path) -> Path:
    """Directory with CRLs of the test root: ``empty.crl`` revokes nothing and
    ``revoked.crl`` revokes ``signer.crt``."""
    crls = update_keys / "revocation"
    with exclusive_lock(update_keys / ".lock"):
        if not (crls / "revoked.crl").exists():
            _issue_root_crls(crls)
    return crls


@pytest.fixture(scope="module")
def modified_update(signed_update: Path, rugix_project: Path) -> Path:
    """The signed update bundle with a modified header.

    The header begins with the bundle manifest, whose system payload file name
    changes, so that the header still decodes but the signature does not cover it.
    """
    data = signed_update.read_bytes()
    original = b'"partition-4.img"'
    position = data.index(original)
    assert position < 4096, "the manifest is not part of the header"
    output = rugix_project / "build" / "authenticity-modified.rugixb"
    output.write_bytes(
        data[:position] + b'"partition-5.img"' + data[position + len(original) :]
    )
    return output


def test_unauthentic_bundles_are_refused(
    vm: VMHandle,
    rugix: RugixCtrl,
    update_bundle: Path,
    signed_update: Path,
    foreign_update: Path,
    modified_update: Path,
    root_crls: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Unsigned bundles, bundles signed under an untrusted root, bundles with a
    modified header, and bundles without the given hash are refused before they
    write the spare partitions or change the next boot. The same applies when
    the caller explicitly supplies an unrelated root, when a configured CRL
    revokes the signer, and when a configured CRL cannot be read."""
    trust_test_root(vm)
    spare = spare_partitions(vm)
    install = ["rugix-ctrl", "update", "install", "--reboot", "set"]
    for bundle in (update_bundle, foreign_update, modified_update):
        stderr = refused(vm, [*install, bundle_url(bundle)])
        assert "bundle verification failed" in stderr, bundle.name

    stderr = refused(
        vm,
        [
            *install,
            "--root-cert",
            "/etc/rugix/other-root.crt",
            bundle_url(signed_update),
        ],
    )
    assert "bundle verification failed" in stderr

    stderr = refused(
        vm, [*install, "--bundle-hash", WRONG_BUNDLE_HASH, bundle_url(update_bundle)]
    )
    assert "invalid header hash" in stderr

    vm.upload(root_crls / "revoked.crl", "/etc/rugix/root.crl")
    for crl in ("/etc/rugix/root.crl", "/etc/rugix/missing.crl"):
        write_ctrl_config(vm, _crl_config(crl))
        stderr = refused(vm, [*install, bundle_url(signed_update)])
        assert "bundle verification failed" in stderr, crl
    assert spare_partitions(vm) == spare
    assert_boot_unchanged(vm, rugix)


def test_authentic_bundles_are_installed(
    vm: VMHandle,
    rugix: RugixCtrl,
    bundler: Bundler,
    update_bundle: Path,
    signed_update: Path,
    root_crls: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """A bundle signed under the configured root, also with a configured CRL
    that does not revoke its signer, a bundle with the given hash, and, as root,
    an unsigned bundle with an explicitly skipped check install."""
    vm.upload(root_crls / "empty.crl", "/etc/rugix/root.crl")
    write_ctrl_config(vm, _crl_config("/etc/rugix/root.crl"))
    rugix.install_and_reboot(bundle_url(signed_update), insecure=False)
    rugix.assert_boot(default="a", active="b")
    assert UPDATE_PAGE in web_page(vm)
    rugix.system_commit()

    vm.run_disconnecting(
        ["rugix-ctrl", "update", "install", "--reboot", "yes"]
        + [
            "--bundle-hash",
            bundle_hash(bundler, update_bundle),
            bundle_url(update_bundle),
        ],
        timeout=600,
    )
    vm.wait_for_reboot()
    rugix.assert_boot(default="b", active="a")
    assert UPDATE_PAGE in web_page(vm)
    rugix.system_commit()

    rugix.update_install(bundle_url(update_bundle), reboot="no", insecure=True)
    rugix.assert_boot(default="a", active="a")


def test_signer_certificates_must_be_valid(
    vm: VMHandle,
    rugix: RugixCtrl,
    signed_update: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Signatures do not verify while the device clock is before or after the
    validity of the signer certificate."""
    trust_test_root(vm)
    spare = spare_partitions(vm)
    vm.run(["timedatectl", "set-ntp", "false"], check=False, hide=True)
    try:
        for date in ("2001-01-01", "2101-01-01"):
            vm.run(["date", "--set", date], hide=True)
            stderr = refused(
                vm,
                ["rugix-ctrl", "update", "install", "--reboot", "set"]
                + [bundle_url(signed_update)],
            )
            assert "bundle verification failed" in stderr, date
    finally:
        vm.run(["date", "--set", f"@{int(time.time())}"], hide=True)
    assert spare_partitions(vm) == spare
    assert_boot_unchanged(vm, rugix)


def _crl_config(crl: str) -> str:
    """Rugix Ctrl configuration that verifies bundles with the test root and checks
    them against *crl*, which the test root issued."""
    return (
        f'{TEST_ROOT_CONFIG}[[signatures.revocation]]\ncrl = "{crl}"\n'
        'issuer = "/etc/rugix/root.crt"\n'
    )


def _issue_root_crls(crls: Path) -> None:
    crls.mkdir(exist_ok=True)
    (crls / "ca.cnf").write_text(
        "[ca]\ndefault_ca = root\n[root]\ndatabase = index.txt\n"
        "crlnumber = crlnumber\ncertificate = ../root.crt\nprivate_key = ../root.key\n"
        "default_md = sha256\ndefault_crl_days = 30\n"
    )
    (crls / "index.txt").write_text("")
    (crls / "crlnumber").write_text("01\n")
    openssl(crls, "ca", "-config", "ca.cnf", "-gencrl", "-out", "empty.crl")
    openssl(crls, "ca", "-config", "ca.cnf", "-revoke", "../signer.crt")
    openssl(crls, "ca", "-config", "ca.cnf", "-gencrl", "-out", "revoked.crl")


def _issue_foreign_signer(keys: Path) -> None:
    openssl(
        keys,
        *["ecparam", "-name", "prime256v1", "-genkey", "-noout"],
        *["-out", "foreign-signer.key"],
    )
    openssl(
        keys,
        *["req", "-new", "-key", "foreign-signer.key", "-out", "foreign-signer.csr"],
        *["-subj", "/CN=Foreign Signer"],
    )
    openssl(
        keys,
        *["x509", "-req", "-in", "foreign-signer.csr"],
        *["-CA", "other-root.crt", "-CAkey", "other-root.key", "-CAcreateserial"],
        *["-out", "foreign-signer.crt", "-days", "3650", "-extfile", "signer.ext"],
    )
