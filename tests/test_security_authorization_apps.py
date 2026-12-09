"""Authorization of app operations: daemon clients may not manage apps unless the
daemon's policy enables the ``app-lifecycle`` feature.

Root installs two generations of the ``hello-config`` app, so that a rollback
is possible, then a daemon client tries every app lifecycle operation with a signed bundle that would otherwise install. The app
keeps its generation, workload, and configuration. Once the daemon enables the
feature, the same client installs the bundle with its configuration.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from rugix_testkit import Bundler, VMHandle

from support import (
    app_info,
    bundle_hash,
    client_command,
    enable_daemon_feature,
    refused_for_client,
    setup_daemon_client,
    wait_for_app_state,
)

APP_NAME = "hello-config"
CONFIG = "/tmp/app-config.json"
DEVICE_CONFIG = {"endpoint": "https://device.example.com"}


@pytest.fixture
def boot_system() -> str:
    return "customized-amd64-apps"


@pytest.fixture(scope="module")
def app_bundle(bundler: Bundler, rugix_project: Path, update_keys: Path) -> Path:
    """The ``hello-config`` app, signed by ``signer.crt``."""
    app_dir = rugix_project / "apps" / "generic-config"
    output = rugix_project / "apps" / "build" / "authorization-config_amd64.rugixb"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    unsigned = bundler.apps_pack(
        "generic",
        [
            "--app",
            APP_NAME,
            "--config-schema",
            str((app_dir / "config.schema.json").relative_to(rugix_project)),
            "--config-default",
            str((app_dir / "config.default.json").relative_to(rugix_project)),
        ],
        app_dir / "orchestrator",
        output,
    )
    return bundler.sign(
        unsigned,
        update_keys / "signer.crt",
        update_keys / "signer.key",
        output.with_name("authorization-config-signed_amd64.rugixb"),
    )


def _app_state(vm: VMHandle) -> Any:
    """The app's generations and status, and its effective configuration."""
    info = app_info(vm, APP_NAME)
    configuration = vm.run_json(["rugix-ctrl", "apps", "config", "get", APP_NAME])
    return info, configuration


def test_app_operations_require_the_app_lifecycle_feature(
    vm: VMHandle,
    bundler: Bundler,
    update_keys: Path,
    app_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Every app lifecycle operation, including installations that set the
    configuration or use an override, is refused for a daemon client and leaves
    the app as it was. With the feature enabled, the client installs the app with
    its configuration."""
    url = bundle_url(app_bundle)
    vm.upload(update_keys / "root.crt", "/etc/rugix/root.crt")
    setup_daemon_client(vm)
    for _ in range(2):
        vm.run(["rugix-ctrl", "apps", "install", url], hide=True, timeout=600)
    wait_for_app_state(vm, APP_NAME, "running")
    vm.run(["sh", "-c", f"echo '{json.dumps(DEVICE_CONFIG)}' >{CONFIG}"], hide=True)
    vm.run(["chmod", "644", CONFIG], hide=True)
    before = _app_state(vm)

    for command in (
        ["apps", "install", "--config", CONFIG, url],
        ["apps", "activate", APP_NAME],
        ["apps", "deactivate", APP_NAME],
        ["apps", "start", APP_NAME],
        ["apps", "stop", APP_NAME],
        ["apps", "rollback", APP_NAME],
        ["apps", "remove", APP_NAME],
        ["apps", "gc"],
        ["apps", "logs", APP_NAME],
        ["apps", "config", "get", APP_NAME],
        ["apps", "config", "set", APP_NAME, CONFIG],
    ):
        stderr = refused_for_client(vm, command)
        assert "features.app-lifecycle = true" in stderr, command
    for override in (
        ["--insecure-skip-bundle-verification"],
        ["--bundle-hash", bundle_hash(bundler, app_bundle)],
        ["--root-cert", "/etc/rugix/root.crt"],
        ["--skip-compatibility-check"],
    ):
        stderr = refused_for_client(vm, ["apps", "install", *override, url])
        assert "dangerously-insecure = true" in stderr, override

    assert _app_state(vm) == before
    wait_for_app_state(vm, APP_NAME, "running")

    enable_daemon_feature(vm, "app-lifecycle")
    client_command(vm, ["apps", "install", "--config", CONFIG, url], check=True)
    wait_for_app_state(vm, APP_NAME, "running")
    info, configuration = _app_state(vm)
    assert len(info["generations"]) == 3
    assert configuration == DEVICE_CONFIG
