//! Signature verification of `rugix-bundler` with certificate revocation lists.

use std::process::Command;
use std::process::Output;

/// A signature whose signer a CRL of an intermediate CA created by `openssl ca` revokes
/// does not verify, with the CRL in PEM or DER encoding given with `--crl` or in a Rugix
/// Ctrl configuration file, while a CRL without the signer does not prevent
/// verification. The intermediate's CRL is accepted only with the intermediate's
/// certificate as its issuer, and a configured CRL that cannot be read rejects every
/// signature.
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
         private_key = intermediate.key\ndefault_md = sha256\ndefault_crl_days = 30\n",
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
    let fails = |args: &str| {
        let output = run(bundler, args);
        assert!(!output.status.success(), "{args} succeeded");
    };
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
        "ca -config ca.cnf -gencrl -out empty.crl",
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

    succeeds(
        bundler,
        "signatures verify --crl empty.crl intermediate.crt signed.rugixb root.crt",
    );
    fails("signatures verify --crl empty.crl root.crt signed.rugixb root.crt");
    fails("signatures verify --crl revoked.crl intermediate.crt signed.rugixb root.crt");
    fails(
        "signatures verify --crl empty.crl intermediate.crt --crl revoked.der intermediate.crt \
         signed.rugixb root.crt",
    );
    for (crl, issuer, accepted) in [
        ("empty.crl", "intermediate.crt", true),
        ("empty.crl", "root.crt", false),
        ("revoked.crl", "intermediate.crt", false),
        ("missing.crl", "intermediate.crt", false),
    ] {
        std::fs::write(
            path("ctrl.toml"),
            format!(
                "[signatures]\nroots = [\"root.crt\"]\n\
                 [[signatures.revocation]]\ncrl = \"{crl}\"\nissuer = \"{issuer}\"\n"
            ),
        )
        .unwrap();
        let output = run(
            bundler,
            "signatures verify --config ctrl.toml signed.rugixb",
        );
        assert_eq!(output.status.success(), accepted, "{crl} {issuer}");
    }
}
