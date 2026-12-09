"""Incremental updates never select a boot group.

``--reboot yes`` reboots without changing the boot selection, and ``--reboot
set`` and ``--reboot deferred`` are refused before the update is installed.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
from rugix_testkit import Bundler, RugixCtrl, VMHandle

from support import BASE_PAGE, exists, refused, web_page

MARKER = "/run/rugix/mounts/data/incremental-update-marker"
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


@pytest.fixture(scope="module")
def script_bundle(bundler: Bundler, rugix_project: Path) -> Path:
    """Incremental bundle whose script creates a marker on the data partition."""
    directory = rugix_project / "build" / "incremental-reboot"
    (directory / "payloads").mkdir(parents=True, exist_ok=True)
    (directory / "payloads" / "update-script.sh").write_text(
        f"#!/bin/bash\ntouch {MARKER}\n"
    )
    (directory / "rugix-bundle.toml").write_text(MANIFEST)
    return bundler.bundle(directory, directory.with_suffix(".rugixb"))


def test_incremental_updates_do_not_select_boot_groups(
    vm: VMHandle,
    rugix: RugixCtrl,
    script_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Boot group selections are refused before installation, and an explicit
    reboot restarts the committed group."""
    url = bundle_url(script_bundle)
    install = ["rugix-ctrl", "update", "install", "--insecure-skip-bundle-verification"]
    for reboot in ("set", "deferred"):
        stderr = refused(vm, [*install, "--reboot", reboot, url])
        assert "incremental updates do not select a boot group" in stderr, reboot
        assert not exists(vm, MARKER), reboot

    vm.run_disconnecting([*install, "--reboot", "yes", url], timeout=600)
    vm.wait_for_reboot()
    assert exists(vm, MARKER)
    rugix.assert_boot(default="a", active="a")
    assert BASE_PAGE in web_page(vm)
    vm.reboot()
    rugix.assert_boot(default="a", active="a")
