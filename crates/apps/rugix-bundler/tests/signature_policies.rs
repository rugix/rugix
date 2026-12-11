//! Signature verification of `rugix-bundler` with a Rugix Ctrl configuration file.

use std::process::Command;
use std::process::Output;

/// With `--config`, a bundle passes only if its signatures satisfy a configured policy,
/// and signature settings unknown to this version are rejected.
#[test]
fn verify_applies_configured_policies() {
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
    let run = |program: &str, args: &str| -> Output {
        Command::new(program)
            .current_dir(dir.path())
            .args(args.split_whitespace())
            .output()
            .unwrap()
    };
    let succeeds = |program: &str, args: &str| {
        let output = run(program, args);
        assert!(
            output.status.success(),
            "{program} {args} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let bundler = env!("CARGO_BIN_EXE_rugix-bundler");
    let fails_with = |args: &str, reason: &str| {
        let output = run(bundler, args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args} succeeded");
        assert!(stderr.contains(reason), "{args} failed with: {stderr}");
    };
    for party in ["vendor", "customer"] {
        for command in [
            format!("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out {party}-root.key"),
            format!("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out {party}.key"),
            format!(
                "req -x509 -new -key {party}-root.key -out {party}-root.crt -subj /CN=Root \
                 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign"
            ),
            format!(
                "req -x509 -key {party}.key -CA {party}-root.crt -CAkey {party}-root.key \
                 -out {party}.crt -subj /CN=Signer -addext basicConstraints=critical,CA:FALSE \
                 -addext keyUsage=digitalSignature"
            ),
        ] {
            succeeds("openssl", &command);
        }
    }
    succeeds(bundler, "bundle bundle unsigned.rugixb");
    succeeds(
        bundler,
        "signatures sign unsigned.rugixb vendor.crt vendor.key vendor.rugixb",
    );
    succeeds(
        bundler,
        "signatures sign vendor.rugixb customer.crt customer.key both.rugixb",
    );

    let policy = "[[signatures.policies]]\n\
                  signers = [{ roots = [\"vendor-root.crt\"] }, { roots = [\"customer-root.crt\"] }]\n";
    std::fs::write(path("ctrl.toml"), policy).unwrap();
    fails_with(
        "signatures verify --config ctrl.toml vendor.rugixb",
        "signatures satisfy no policy",
    );
    succeeds(bundler, "signatures verify --config ctrl.toml both.rugixb");
    std::fs::write(
        path("ctrl.toml"),
        format!("{policy}allow = {{ apps = [] }}\n"),
    )
    .unwrap();
    fails_with(
        "signatures verify --config ctrl.toml both.rugixb",
        "unsupported signature settings: signatures.policies[0].allow",
    );
}
