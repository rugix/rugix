//! Encrypted bundles and key envelopes created with `rugix-bundler`.

use std::process::Command;
use std::process::Output;

/// A vendor encrypts a bundle, wraps its content key for a fleet's pre-shared key, and
/// embeds the envelope without changing the bundle hash. Without the content key, the
/// bundle reveals neither its payload nor its slot, and it unpacks only with the key.
#[test]
fn encrypted_bundles_round_trip_through_the_bundler() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::create_dir_all(path("bundle/payloads")).unwrap();
    let payload = (0..64 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    std::fs::write(path("bundle/payloads/weights.bin"), &payload).unwrap();
    std::fs::write(
        path("bundle/rugix-bundle.toml"),
        "update-type = \"full\"\n[[payloads]]\nfilename = \"weights.bin\"\n\
         delivery = { type = \"slot\", slot = \"secret-slot\" }\n\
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
    let fails_with = |args: &str, reason: &str| {
        let output = run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args} succeeded");
        assert!(stderr.contains(reason), "{args} failed with: {stderr}");
    };

    succeeds("encryption generate-content-key content.key");
    let psk_id = succeeds("encryption generate-psk fleet.psk");
    assert_eq!(succeeds("encryption psk-id fleet.psk"), psk_id);
    fails_with(
        "encryption generate-psk fleet.psk",
        "unable to create key file",
    );

    let hash = succeeds(
        "bundle --encrypt-with content.key --cipher chacha20-poly1305 bundle encrypted.rugixb",
    );
    let bytes = std::fs::read(path("encrypted.rugixb")).unwrap();
    assert!(!bytes.windows(11).any(|window| window == b"secret-slot"));
    let inspection = succeeds("inspect encrypted.rugixb");
    assert!(
        inspection.contains("cipher chacha20-poly1305"),
        "{inspection}"
    );
    assert!(!inspection.contains("secret-slot"), "{inspection}");
    let inspection = succeeds("inspect --content-key content.key encrypted.rugixb");
    assert!(inspection.contains("secret-slot"), "{inspection}");

    succeeds("encryption create-envelope --content-key content.key --psk fleet.psk fleet.rugixk");
    let envelope = succeeds("encryption inspect-envelope fleet.rugixk");
    assert!(envelope.contains(psk_id.trim()), "{envelope}");
    succeeds("encryption embed-envelope encrypted.rugixb fleet.rugixk embedded.rugixb");
    assert_eq!(succeeds("hash embedded.rugixb"), hash);
    assert!(succeeds("inspect embedded.rugixb").contains("Embedded key envelopes: 1"));

    fails_with("unpack embedded.rugixb unpacked", "provide its content key");
    succeeds("unpack --content-key content.key embedded.rugixb unpacked");
    assert_eq!(
        std::fs::read(path("unpacked/payloads/weights.bin")).unwrap(),
        payload
    );
    succeeds("bundle bundle plain.rugixb");
    fails_with(
        "encryption embed-envelope plain.rugixb fleet.rugixk out.rugixb",
        "only encrypted bundles take key envelopes",
    );

    // The next release gets its own content key. Its slot is not a default delta slot,
    // so the delta bundle carries the payload in full, which tests the encryption of the
    // delta without requiring `xdelta3`.
    succeeds("encryption generate-content-key next.key");
    succeeds("bundle --encrypt-with next.key bundle next.rugixb");
    let delta = "delta --old-content-key content.key --new-content-key next.key \
                 encrypted.rugixb next.rugixb";
    fails_with(&format!("{delta} delta.rugixb"), "must be encrypted");
    succeeds(&format!("{delta} --encrypt-with next.key delta.rugixb"));
    assert!(!succeeds("inspect delta.rugixb").contains("secret-slot"));
    assert!(succeeds("inspect --content-key next.key delta.rugixb").contains("secret-slot"));
}
