"""Authorization of app operations: daemon clients may not manage apps unless the
daemon's policy enables the ``app-lifecycle`` feature.

Root installs the ``hello-config`` app, then a daemon client tries every app
lifecycle operation. The app keeps its generation, workload, and configuration.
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
    install_app,
    refused_for_client,
    setup_daemon_client,
    wait_for_app_state,
)

APP_NAME = "hello-config"
CONFIG = "/tmp/app-config.json"


@pytest.fixture
def boot_system() -> str:
    return "customized-amd64-apps"


@pytest.fixture(scope="module")
def app_bundle(bundler: Bundler, rugix_project: Path) -> Path:
    app_dir = rugix_project / "apps" / "generic-config"
    output = rugix_project / "apps" / "build" / "authorization-config_amd64.rugixb"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    return bundler.apps_pack(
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


def _app_state(vm: VMHandle) -> Any:
    """The app's generations and status, and its effective configuration."""
    info = app_info(vm, APP_NAME)
    configuration = vm.run_json(["rugix-ctrl", "apps", "config", "get", APP_NAME])
    return info, configuration


def test_app_operations_require_the_app_lifecycle_feature(
    vm: VMHandle,
    app_bundle: Path,
    bundle_url: Callable[[Path], str],
) -> None:
    """Every app lifecycle operation, including an installation that sets the
    configuration, is refused for a daemon client and leaves the app as it was."""
    url = bundle_url(app_bundle)
    install_app(vm, url)
    wait_for_app_state(vm, APP_NAME, "running")
    setup_daemon_client(vm, trust_root=False)
    vm.run(["sh", "-c", f"echo '{json.dumps({'endpoint': 'x'})}' >{CONFIG}"], hide=True)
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

    assert _app_state(vm) == before
    wait_for_app_state(vm, APP_NAME, "running")
