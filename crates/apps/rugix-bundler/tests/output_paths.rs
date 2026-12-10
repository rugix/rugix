//! Output path handling of the `rugix-bundler` command line.

use std::process::Command;

/// Creating and signing a bundle succeeds when the output is a bare file name
/// relative to the working directory.
#[test]
fn bare_output_file_names_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::create_dir_all(path("bundle/payloads")).unwrap();
    std::fs::write(path("bundle/payloads/data"), b"payload").unwrap();
    std::fs::write(
        path("bundle/rugix-bundle.toml"),
        "update-type = \"full\"\n[[payloads]]\nfilename = \"data\"\n\
         delivery = { type = \"execute\", handler = [\"true\"] }\n\
         block-encoding = { chunker = \"fixed-64\" }\n",
    )
    .unwrap();
    let run = |program: &str, args: &str| {
        let output = Command::new(program)
            .current_dir(dir.path())
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{program} {args} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let bundler = env!("CARGO_BIN_EXE_rugix-bundler");
    for command in [
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signer.key",
        "req -x509 -new -key signer.key -out signer.crt -subj /CN=Signer \
         -addext basicConstraints=critical,CA:FALSE",
    ] {
        run("openssl", command);
    }
    run(bundler, "bundle bundle unsigned.rugixb");
    run(
        bundler,
        "signatures sign unsigned.rugixb signer.crt signer.key signed.rugixb",
    );
    assert!(path("signed.rugixb").is_file());
}
