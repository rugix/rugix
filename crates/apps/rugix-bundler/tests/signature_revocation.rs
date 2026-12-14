//! Signature verification of `rugix-bundler` with certificate revocation lists.

use std::process::Command;
use std::process::Output;

/// Both CLI and configuration require coverage of the intermediate and signer.
/// A revoked signer is refused even when an empty CRL is supplied first.
#[test]
fn verify_rejects_revoked_signers() {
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
    std::fs::write(
        path("ca.cnf"),
        "[ca]\ndefault_ca = intermediate\n[intermediate]\ndatabase = index.txt\n\
         crlnumber = crlnumber\ncertificate = intermediate.crt\n\
         private_key = intermediate.key\ndefault_md = sha256\ndefault_crl_days = 30\n\
         [scoped]\nissuingDistributionPoint = critical,@idp\n[idp]\n\
         onlyCA = TRUE\nfullname = URI:http://example.com/ca.crl\n",
    )
    .unwrap();
    std::fs::write(path("index.txt"), "").unwrap();
    std::fs::write(path("crlnumber"), "01\n").unwrap();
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
    for command in [
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out root.key",
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out intermediate.key",
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signer.key",
        "req -x509 -new -key root.key -out root.crt -subj /CN=Root \
         -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign",
        "req -x509 -key intermediate.key -CA root.crt -CAkey root.key -out intermediate.crt \
         -subj /CN=Intermediate -addext basicConstraints=critical,CA:TRUE \
         -addext keyUsage=keyCertSign,cRLSign",
        "req -x509 -key signer.key -CA intermediate.crt -CAkey intermediate.key \
         -out signer.crt -subj /CN=Signer -addext basicConstraints=critical,CA:FALSE \
         -addext keyUsage=digitalSignature",
        "ca -config ca.cnf -cert root.crt -keyfile root.key -gencrl -out root.crl",
        "ca -config ca.cnf -gencrl -out empty.crl",
        "ca -config ca.cnf -gencrl -crlexts scoped -out ca-only.crl",
        "ca -config ca.cnf -revoke signer.crt -crl_reason keyCompromise",
        "ca -config ca.cnf -gencrl -out revoked.crl",
        "crl -in revoked.crl -outform DER -out revoked.der",
    ] {
        succeeds("openssl", command);
    }
    succeeds(bundler, "bundle bundle unsigned.rugixb");
    succeeds(
        bundler,
        "signatures sign --intermediate-cert intermediate.crt unsigned.rugixb signer.crt \
         signer.key signed.rugixb",
    );

    for (crls, accepted) in [
        (vec!["root.crl", "empty.crl"], true),
        (vec!["empty.crl"], false),
        (vec!["root.crl"], false),
        (vec!["root.crl", "revoked.crl"], false),
        (vec!["root.crl", "ca-only.crl"], false),
        (vec!["root.crl", "empty.crl", "missing.crl"], false),
        (vec!["root.crl", "empty.crl", "revoked.der"], false),
    ] {
        let options = crls
            .iter()
            .map(|file| format!("--crl {file}"))
            .collect::<Vec<_>>()
            .join(" ");
        let output = run(
            bundler,
            &format!("signatures verify {options} signed.rugixb root.crt"),
        );
        assert_eq!(output.status.success(), accepted, "{options}");
        std::fs::write(
            path("ctrl.toml"),
            format!("[signatures]\nroots = [\"root.crt\"]\ncrls = {crls:?}\n"),
        )
        .unwrap();
        let output = run(
            bundler,
            "signatures verify --config ctrl.toml signed.rugixb",
        );
        assert_eq!(output.status.success(), accepted, "{crls:?}");
    }
}
