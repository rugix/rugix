//! Versions and products of bundles created with `rugix-bundler`.

use std::process::Command;
use std::process::Output;

/// A system bundle takes its version and products from the manifest or the command line,
/// which overrides the manifest. Unpacking and static deltas keep them, so a delta of a
/// versioned bundle is versioned as well. Floors are refused for system bundles.
///
/// The slot is not a default delta slot, so the delta bundle carries the payload in full,
/// which tests the delta without requiring `xdelta3`.
#[test]
fn versions_and_products_are_kept_through_unpacking_and_deltas() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::create_dir_all(path("bundle/payloads")).unwrap();
    let payload = (0..64 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    std::fs::write(path("bundle/payloads/system.img"), &payload).unwrap();
    std::fs::write(
        path("bundle/rugix-bundle.toml"),
        "update-type = \"full\"\nversion = \"5.0.0\"\nproducts = [\"gateway\"]\n\
         [[payloads]]\nfilename = \"system.img\"\n\
         delivery = { type = \"slot\", slot = \"data\" }\n\
         block-encoding = { chunker = \"fixed-4\" }\n",
    )
    .unwrap();
    let bundler = env!("CARGO_BIN_EXE_rugix-bundler");
    let run = |args: &str| -> Output {
        Command::new(bundler)
            .current_dir(dir.path())
            .args(args.split_whitespace())
            .output()
            .unwrap()
    };
    let succeeds = |args: &str| -> String {
        let output = run(args);
        assert!(
            output.status.success(),
            "{args} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    succeeds("bundle bundle old.rugixb");
    let inspection = succeeds("inspect old.rugixb");
    assert!(inspection.contains("Version: 5.0.0"), "{inspection}");
    assert!(inspection.contains("Products: gateway"), "{inspection}");

    std::fs::write(path("bundle/payloads/system.img"), payload.repeat(2)).unwrap();
    succeeds("bundle --version 5.1.0 --product gateway --product panel bundle new.rugixb");
    let inspection = succeeds("inspect new.rugixb");
    assert!(inspection.contains("Version: 5.1.0"), "{inspection}");
    assert!(
        inspection.contains("Products: gateway, panel"),
        "{inspection}"
    );

    succeeds("unpack new.rugixb unpacked");
    let manifest = std::fs::read_to_string(path("unpacked/rugix-bundle.toml")).unwrap();
    assert!(manifest.contains("version = \"5.1.0\""), "{manifest}");

    succeeds("delta old.rugixb new.rugixb delta.rugixb");
    let inspection = succeeds("inspect delta.rugixb");
    assert!(inspection.contains("Version: 5.1.0"), "{inspection}");
    assert!(
        inspection.contains("Products: gateway, panel"),
        "{inspection}"
    );

    let output = run("bundle --version-floor 5.0.0 bundle floor.rugixb");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid version or products"), "{stderr}");
}

/// An app bundle keeps its version floor through a static delta between two of its
/// versions.
#[test]
fn app_deltas_keep_the_version_floor() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let bundler = env!("CARGO_BIN_EXE_rugix-bundler");
    let succeeds = |args: &[&str]| -> String {
        let output = Command::new(bundler)
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let pack = |version: &str, output: &str| {
        std::fs::write(path("orchestrator"), format!("#!/bin/sh\n# {version}\n")).unwrap();
        succeeds(&[
            "apps",
            "pack",
            "generic",
            "--app",
            "web",
            "--version",
            version,
            "--version-floor",
            "1.1",
            "orchestrator",
            output,
        ]);
    };
    pack("1.1", "old.rugixb");
    pack("1.2", "new.rugixb");
    succeeds(&["delta", "old.rugixb", "new.rugixb", "delta.rugixb"]);
    let inspection = succeeds(&["inspect", "delta.rugixb"]);
    assert!(inspection.contains("Version: 1.2"), "{inspection}");
    assert!(inspection.contains("Version floor: 1.1"), "{inspection}");
}
