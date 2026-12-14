//! Checks of certificate chains against certificate revocation lists.

use std::process::Command;
use std::time::SystemTime;

use der::Decode;
use pem_rfc7468::LineEnding;
use rcgen::BasicConstraints;
use rcgen::Certificate;
use rcgen::CertificateParams;
use rcgen::CertificateRevocationListParams;
use rcgen::DistinguishedName;
use rcgen::DnType;
use rcgen::IsCa;
use rcgen::KeyIdMethod;
use rcgen::KeyPair;
use rcgen::RevokedCertParams;
use rcgen::SerialNumber;
use rcgen::date_time_ymd;
use rugix_pki::CmsSigner;
use rugix_pki::CmsSignerBuilder;
use rugix_pki::CmsVerifier;
use rugix_pki::RevocationList;

/// Certificate authority that issues certificates and CRLs.
struct Authority {
    cert: Certificate,
    key: KeyPair,
}

impl Authority {
    /// Self-signed root named `name`.
    fn root(name: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let cert = ca_params(name, 1).self_signed(&key).unwrap();
        Self { cert, key }
    }

    /// Intermediate CA named `name` with serial number `serial`.
    fn intermediate(&self, name: &str, serial: u64) -> Self {
        self.certify(name, serial, KeyPair::generate().unwrap())
    }

    /// Another certificate with serial number `serial` for the key of `intermediate`.
    fn reissue(&self, intermediate: &Authority, name: &str, serial: u64) -> Self {
        let key = KeyPair::from_pem(&intermediate.key.serialize_pem()).unwrap();
        self.certify(name, serial, key)
    }

    /// Intermediate CA named `name` with serial number `serial` and key `key`.
    fn certify(&self, name: &str, serial: u64, key: KeyPair) -> Self {
        let cert = ca_params(name, serial)
            .signed_by(&key, &self.cert, &self.key)
            .unwrap();
        Self { cert, key }
    }

    /// Signer with serial number `serial` and the intermediates between it and the root.
    fn signer(&self, serial: u64, intermediates: &[&Authority]) -> Signer {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["Signer".into()]).unwrap();
        params.serial_number = Some(SerialNumber::from(serial));
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Signer {
            cert: cert.pem(),
            key: key.serialize_pem(),
            intermediates: intermediates.iter().map(|ca| ca.cert.pem()).collect(),
        }
    }

    /// DER-encoded CRL revoking the certificates with serial numbers `revoked`, whose
    /// next update is in `next_update_year`.
    fn crl(&self, revoked: &[u64], next_update_year: i32) -> Vec<u8> {
        CertificateRevocationListParams {
            this_update: date_time_ymd(2000, 1, 1),
            next_update: date_time_ymd(next_update_year, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: revoked
                .iter()
                .map(|serial| RevokedCertParams {
                    serial_number: SerialNumber::from(*serial),
                    revocation_time: date_time_ymd(2000, 1, 1),
                    reason_code: None,
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.cert, &self.key)
        .unwrap()
        .der()
        .to_vec()
    }

    fn list(&self, revoked: &[u64], next_update_year: i32) -> RevocationList {
        RevocationList::new(&self.crl(revoked, next_update_year)).unwrap()
    }

    /// PEM-encoded certificate.
    fn pem(&self) -> Vec<u8> {
        self.cert.pem().into_bytes()
    }
}

/// Signer certificate, its private key, and the intermediates of its chain.
struct Signer {
    cert: String,
    key: String,
    intermediates: Vec<String>,
}

impl Signer {
    /// Whether a signature of this signer verifies against `root` with `lists`.
    fn verifies(&self, root: &Authority, lists: &[RevocationList]) -> bool {
        let mut builder = CmsSignerBuilder::new(self.cert.as_bytes(), self.key.as_bytes()).unwrap();
        for intermediate in &self.intermediates {
            builder = builder
                .with_intermediate_cert(intermediate.as_bytes())
                .unwrap();
        }
        let signature = builder.build().unwrap().sign(b"metadata").unwrap();
        verifies(&signature, &root.pem(), lists)
    }
}

/// Whether `signature` verifies against the PEM-encoded `root` with `lists`.
fn verifies(signature: &[u8], root: &[u8], lists: &[RevocationList]) -> bool {
    CmsVerifier::new(root)
        .unwrap()
        .with_revocation_lists(lists)
        .verify(signature, SystemTime::now())
        .is_ok()
}

/// Parameters of a CA certificate with the common name `name`.
fn ca_params(name: &str, serial: u64) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.serial_number = Some(SerialNumber::from(serial));
    params
}

/// Each issuer needs a CRL. An expired CRL provides coverage and still revokes
/// certificates issued by that CA, even when other issuers reuse serial numbers.
#[test]
fn crls_revoke_signers_and_intermediates() {
    let root = Authority::root("Root");
    let upper = root.intermediate("Upper", 2);
    let lower = upper.intermediate("Lower", 3);
    let signer = lower.signer(4, &[&lower, &upper]);
    let root_crl = root.list(&[], 2100);
    let upper_crl = upper.list(&[], 2100);
    let lower_crl = lower.list(&[], 2001);
    for (index, (lists, accepted)) in [
        (vec![], true),
        (
            vec![root_crl.clone(), upper_crl.clone(), lower_crl.clone()],
            true,
        ),
        (vec![upper_crl.clone(), lower_crl.clone()], false),
        (vec![root_crl.clone(), lower_crl.clone()], false),
        (vec![root_crl.clone(), upper_crl.clone()], false),
        (
            vec![root.list(&[2], 2100), upper_crl.clone(), lower_crl.clone()],
            false,
        ),
        (
            vec![root_crl.clone(), upper.list(&[3], 2100), lower_crl],
            false,
        ),
        (vec![root_crl, upper_crl, lower.list(&[4], 2001)], false),
        (
            vec![
                root.list(&[3, 4], 2100),
                upper.list(&[2, 4], 2100),
                lower.list(&[2, 3], 2100),
            ],
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(signer.verifies(&root, &lists), accepted, "case {index}");
    }
}

/// Verifies that every CRL of an issuer applies, not only the first one, and that a CRL
/// applies only to the certificates of the key that signed it, not to those of another
/// CA with the same name.
#[test]
fn crls_apply_to_the_certificates_of_their_issuer_key() {
    let old = Authority::root("Update CA");
    let new = Authority::root("Update CA");
    let old_list = old.list(&[7], 2100);
    let old_signer = old.signer(7, &[]);
    assert!(!old_signer.verifies(&old, &[old.list(&[], 2100), old_list.clone()]));
    let new_signer = new.signer(7, &[]);
    assert!(!new_signer.verifies(&new, std::slice::from_ref(&old_list)));
    assert!(new_signer.verifies(&new, &[old_list.clone(), new.list(&[], 2100)]));
    assert!(!new_signer.verifies(&new, &[old_list, new.list(&[7], 2100)]));
}

/// Verifies that revoking a certificate of an intermediate's key leaves chains through
/// another certificate of that key valid, also if the signature embeds both.
#[test]
fn crls_revoke_certificates_not_keys() {
    let root = Authority::root("Root");
    let revoked = root.intermediate("Intermediate", 2);
    let reissued = root.reissue(&revoked, "Intermediate", 3);
    let lists = [root.list(&[2], 2100), revoked.list(&[], 2100)];
    let verifies =
        |intermediates: &[&Authority]| revoked.signer(4, intermediates).verifies(&root, &lists);
    assert!(!verifies(&[&revoked]));
    assert!(verifies(&[&reissued]));
    assert!(verifies(&[&revoked, &reissued]));
}

/// Both encodings cover the signer. A damaged signature parses but cannot provide
/// coverage, even when the CRL is empty.
#[test]
fn crls_are_authenticated_against_the_chain() {
    let root = Authority::root("Root");
    let signer = root.signer(2, &[]);
    let mut der = root.crl(&[], 2100);
    let pem = pem_rfc7468::encode_string("X509 CRL", LineEnding::LF, &der).unwrap();
    for bytes in [&*der, pem.as_bytes()] {
        assert!(signer.verifies(&root, &[RevocationList::new(bytes).unwrap()]));
    }
    *der.last_mut().unwrap() ^= 1;
    assert!(!signer.verifies(&root, &[RevocationList::new(&der).unwrap()]));
    assert!(RevocationList::new(&root.pem()).is_err());
    assert!(RevocationList::new(root.cert.der().as_ref()).is_err());
}

/// A CA with key usage restricted to issuing certificates cannot authenticate a CRL.
#[test]
fn issuer_must_permit_crl_signing() {
    let root = Authority::root("Root");
    let list = root.list(&[], 2100);
    let mut params = ca_params("Root", 1);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let restricted = Authority {
        cert: params.self_signed(&root.key).unwrap(),
        key: root.key,
    };
    let signer = restricted.signer(2, &[]);
    assert!(signer.verifies(&restricted, &[]));
    assert!(!signer.verifies(&restricted, &[list]));
}

/// Verifies that CRLs that `openssl ca` creates with keys of each supported kind revoke
/// the signer they list and accept it while they list nothing.
#[test]
fn openssl_crls_apply_with_every_key_algorithm() {
    for algorithm in [
        "EC -pkeyopt ec_paramgen_curve:P-384",
        "RSA -pkeyopt rsa_keygen_bits:2048",
        "ED25519",
        "ML-DSA-65",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::write(
            path("ca.cnf"),
            "[ca]\ndefault_ca = root\n[root]\ndatabase = index.txt\ncrlnumber = crlnumber\n\
             certificate = root.crt\nprivate_key = root.key\ndefault_md = default\n\
             default_crl_days = 30\n",
        )
        .unwrap();
        std::fs::write(path("index.txt"), "").unwrap();
        std::fs::write(path("crlnumber"), "01\n").unwrap();
        for command in [
            format!("genpkey -algorithm {algorithm} -out root.key"),
            format!("genpkey -algorithm {algorithm} -out signer.key"),
            "req -x509 -new -key root.key -out root.crt -subj /CN=Root \
             -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign"
                .to_owned(),
            "req -x509 -key signer.key -CA root.crt -CAkey root.key -out signer.crt \
             -subj /CN=Signer -addext basicConstraints=critical,CA:FALSE \
             -addext keyUsage=digitalSignature"
                .to_owned(),
            "ca -config ca.cnf -gencrl -out empty.crl".to_owned(),
            "ca -config ca.cnf -revoke signer.crt".to_owned(),
            "ca -config ca.cnf -gencrl -out revoked.crl".to_owned(),
        ] {
            openssl(dir.path(), &command);
        }
        let read = |name: &str| std::fs::read(path(name)).unwrap();
        let signature = CmsSigner::new(&read("signer.crt"), &read("signer.key"))
            .unwrap()
            .sign(b"metadata")
            .unwrap();
        let root = read("root.crt");
        for (crl, accepted) in [("empty.crl", true), ("revoked.crl", false)] {
            let list = RevocationList::new(&read(crl)).unwrap();
            assert_eq!(
                verifies(&signature, &root, &[list]),
                accepted,
                "{algorithm} {crl}"
            );
        }
    }
}

/// Verifies that a CRL applies whether the certificates of its issuer encode the issuer's
/// ECDSA key as a compressed or an uncompressed point.
#[test]
fn crls_apply_with_every_encoding_of_the_issuer_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    std::fs::write(
        path("ca.cnf"),
        "[ca]\ndefault_ca = intermediate\n[intermediate]\ndatabase = index.txt\n\
         crlnumber = crlnumber\ncertificate = uncompressed.crt\nprivate_key = intermediate.key\n\
         default_md = sha256\ndefault_crl_days = 30\n",
    )
    .unwrap();
    std::fs::write(path("index.txt"), "").unwrap();
    std::fs::write(path("crlnumber"), "01\n").unwrap();
    let ca = "-addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign";
    for command in [
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out root.key".to_owned(),
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out intermediate.key".to_owned(),
        "ec -in intermediate.key -conv_form compressed -out compressed.key".to_owned(),
        "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signer.key".to_owned(),
        format!("req -x509 -new -key root.key -out root.crt -subj /CN=Root {ca}"),
        format!(
            "req -x509 -key intermediate.key -CA root.crt -CAkey root.key \
             -out uncompressed.crt -subj /CN=Intermediate {ca}"
        ),
        format!(
            "req -x509 -key compressed.key -CA root.crt -CAkey root.key \
             -out compressed.crt -subj /CN=Intermediate {ca}"
        ),
        "req -x509 -key signer.key -CA uncompressed.crt -CAkey intermediate.key \
         -out signer.crt -subj /CN=Signer -addext basicConstraints=critical,CA:FALSE"
            .to_owned(),
        "ca -config ca.cnf -gencrl -out empty.crl".to_owned(),
        "ca -config ca.cnf -revoke signer.crt".to_owned(),
        "ca -config ca.cnf -gencrl -out revoked.crl".to_owned(),
        "ca -config ca.cnf -cert root.crt -keyfile root.key -gencrl -out root.crl".to_owned(),
    ] {
        openssl(dir.path(), &command);
    }
    let read = |name: &str| std::fs::read(path(name)).unwrap();
    let point_format = |name: &str| {
        let der = pem_rfc7468::decode_vec(&read(name)).unwrap().1;
        let cert = x509_cert::Certificate::from_der(&der).unwrap();
        cert.tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()[0]
    };
    assert_eq!(point_format("uncompressed.crt"), 0x04);
    assert!(matches!(point_format("compressed.crt"), 0x02 | 0x03));
    let root = read("root.crt");
    let root_list = RevocationList::new(&read("root.crl")).unwrap();
    for embedded in ["uncompressed.crt", "compressed.crt"] {
        let signature = CmsSignerBuilder::new(&read("signer.crt"), &read("signer.key"))
            .unwrap()
            .with_intermediate_cert(&read(embedded))
            .unwrap()
            .build()
            .unwrap()
            .sign(b"metadata")
            .unwrap();
        assert!(verifies(&signature, &root, &[]), "{embedded}");
        for (file, accepted) in [("empty.crl", true), ("revoked.crl", false)] {
            let list = RevocationList::new(&read(file)).unwrap();
            assert_eq!(
                verifies(&signature, &root, &[root_list.clone(), list]),
                accepted,
                "{embedded} {file}"
            );
        }
    }
}

/// Run OpenSSL with the space-separated `arguments` in `dir`.
fn openssl(dir: &std::path::Path, arguments: &str) {
    let output = Command::new("openssl")
        .current_dir(dir)
        .args(arguments.split_whitespace())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "openssl {arguments} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
