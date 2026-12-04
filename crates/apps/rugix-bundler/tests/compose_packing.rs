//! Packing Docker Compose apps with the `rugix-bundler` command line.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn write_executable(path: &Path, content: &str) {
    fs::write(path, content).expect("fake tool should be written");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .expect("fake tool should be executable");
}

/// A Compose app with registry and locally built images is packed using the image tools
/// found on the search path.
#[test]
fn compose_apps_are_packed_with_fake_image_tools() {
    let temp = tempfile::TempDir::new().expect("temp dir should be created");
    let bin_dir = temp.path().join("bin");
    fs::create_dir(&bin_dir).expect("bin dir should be created");
    write_executable(
        &bin_dir.join("skopeo"),
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "--version" ]]; then
    echo "skopeo version 0.0-test"
    exit 0
fi
if [[ "${1:-}" == "--tmpdir" ]]; then
    shift 2
fi
if [[ "${1:-}" == "inspect" ]]; then
    echo "sha256:1111111111111111111111111111111111111111111111111111111111111111"
    exit 0
fi
if [[ "${1:-}" == "copy" ]]; then
    dest="${@: -1}"
    dest="${dest#docker-archive:}"
    path="${dest%%:*}"
    printf 'fake image\n' >"${path}"
    exit 0
fi
exit 1
"#,
    );
    write_executable(
        &bin_dir.join("podman"),
        r#"#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "build" ]]; then
    echo "STEP 1/1: FROM scratch"
    exit 0
fi
if [[ "${1:-}" == "image" && "${2:-}" == "inspect" ]]; then
    echo "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    exit 0
fi
if [[ "${1:-}" == "info" ]]; then
    echo '{"graphDriverName":"overlay","graphRoot":"/tmp/fake-storage","runRoot":"/tmp/fake-run"}'
    exit 0
fi
exit 1
"#,
    );
    let service_dir = temp.path().join("service");
    fs::create_dir(&service_dir).expect("service dir should be created");
    fs::write(service_dir.join("Dockerfile"), "FROM scratch\n")
        .expect("Dockerfile should be written");
    fs::write(
        temp.path().join("docker-compose.yml"),
        r#"
services:
  db:
    image: docker.io/library/busybox:1.36
  api:
    image: localhost/example/api:dev
    build: ./service
"#,
    )
    .expect("compose should be written");

    let original_path = std::env::var_os("PATH").expect("PATH should be set");
    let mut search_path = vec![bin_dir];
    search_path.extend(std::env::split_paths(&original_path));
    let output = Command::new(env!("CARGO_BIN_EXE_rugix-bundler"))
        .current_dir(temp.path())
        .env(
            "PATH",
            std::env::join_paths(search_path).expect("search path should be valid"),
        )
        .args([
            "apps",
            "pack",
            "docker-compose",
            "--app",
            "test-app",
            "--platform",
            "linux/arm64",
            "--pull",
            "--builder",
            "podman",
            "docker-compose.yml",
            "app.rugixb",
        ])
        .output()
        .expect("rugix-bundler should run");
    assert!(
        output.status.success(),
        "packing failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(temp.path().join("app.rugixb").is_file());
    // Stdout carries only the bundle hash, even though the builder writes to stdout.
    let stdout = String::from_utf8(output.stdout).expect("stdout should be UTF-8");
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    assert!(!stdout.contains("STEP"), "{stdout}");
}
