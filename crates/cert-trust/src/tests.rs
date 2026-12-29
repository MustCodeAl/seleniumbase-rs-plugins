//! Unit tests for `seleniumbase-rs-cert-trust`.

use std::error::Error;
use std::fmt::Write as _;

use crate::base64::encode_base64;
use crate::sha256::sha256;
use crate::{
    CertTrustError, SPKI_SHA256_PIN_LEN, decode_first_pem_certificate, is_valid_spki_sha256_pin,
    merge_spki_pins, spki_sha256_pin_from_cert_bytes, spki_sha256_pin_from_der,
    spki_sha256_pin_from_pem, spki_sha256_pins_from_bytes, spki_sha256_pins_from_pem,
    validate_spki_sha256_pin,
};

const EC_TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBZDCCAQqgAwIBAgIUFpfadN8NrdK6ewsMKgCQzLDmFK8wCgYIKoZIzj0EAwIw
GDEWMBQGA1UEAwwNVGVzdCBQcm94eSBDQTAeFw0yNjEyMjMyMDE3MDJaFw0zNjEy
MjAyMDE3MDJaMBgxFjAUBgNVBAMMDVRlc3QgUHJveHkgQ0EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAARCFLwp/arUexEaN76UvJ/iFP9f9rRP8FNGpAZ8BPUbuUhT
geumu6TX8/2Qgn3VdMAiSsEb0Vj2uAJSytRkcu4AozIwMDAdBgNVHQ4EFgQUbD0a
sxNPMDeDywWTTgNlMLlZSB0wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNI
ADBFAiEA1yzDlzHhQVgNuLpqIm176noJRkXwh+ieZUpSeJiyFdwCIDdidgpVF2/z
QiGV46FCxZ9wk3y9rbtCMQg2bP8gSWqd
-----END CERTIFICATE-----";
const EC_EXPECTED_PIN: &str = "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo=";

const RSA_TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIC+DCCAeCgAwIBAgIUApDvfuvafyp/FJf8emgW6VkGWaQwDQYJKoZIhvcNAQEL
BQAwHDEaMBgGA1UEAwwRVGVzdCBSU0EgUHJveHkgQ0EwHhcNMjYxMjIzMjAxNzEw
WhcNMzYxMjIwMjAxNzEwWjAcMRowGAYDVQQDDBFUZXN0IFJTQSBQcm94eSBDQTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM48y5qmVmEkJtcEfai5Cq7z
CMhPzBV2SEmekgqwWUrm42KqKbA1FQ0tHulq71UFxCuPtJ/uwPVam2/XfY6MQt7Z
1l+lWVW2Pk3jbSzKt9MpybEjA5HNGVlZSTEV8EvOZMMUcxcXMR5+DA0VMyOaiw3P
kTJLAWwyRgx/796xQBb/L+GcrHzvGOia9uwTrTKCZcE1FXqqZHV4OtfM1hgm5O7Y
C2x2jvT9Pd4ocbdDCDzibe9byRULdqbyFnNlAgE8Fp/rjmOYUhm/Mw9aQCobTEf2
1tniFXCMci+fZGdCIu+7dYJDFSeMQeHlQVsddpMFxk6rfFnR1C5LvaMZjNSYWyUC
AwEAAaMyMDAwHQYDVR0OBBYEFALHIQIUejUvng5NLLqJyYdcmpsRMA8GA1UdEwEB
/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAHp1aiUc24Xxi43vshC4MkID+JaO
u/zzUq8VjYLzMbRZy3e5ZO1ZSlCIOaw0kAQnloUQqkoWnMc8aT/K5swCuFD+FizF
+9Apy4xfKBiy7oK5qBIC2O2ix9EdPRs0Aedti0qYuAPyAd/+w4kSjPs3AWBcMxga
bILFpXu2tXleotLO8hAbNCYKfZ8ISWfvz41Ie+nNSsV/gdn5xcuis6YfMHlpwvfv
NqbbKN9I0+oCW1sfFu/3nfGhfA38js6droeo9foilbBr8VRP92Lfyeo12Lk3n7kX
gSaGKGkk0/uzTkFT+ncbVpHfJKQ1ig8fGvkQSbZsqQcOwCf+3zMR8g0dVWU=
-----END CERTIFICATE-----";
const RSA_EXPECTED_PIN: &str = "Se+rUqh7E1JSfNuK4n3MN7pgUz3jn4guSx29IQdhuUo=";

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 0x80 {
        out.push(u8::try_from(value.len()).expect("short DER length fits u8"));
    } else {
        let bytes = value.len().to_be_bytes();
        let first_nonzero = bytes
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(bytes.len() - 1);
        let len_slice = &bytes[first_nonzero..];
        out.push(0x80 | u8::try_from(len_slice.len()).expect("DER length octet count fits u8"));
        out.extend_from_slice(len_slice);
    }
    out.extend_from_slice(value);
    out
}

#[test]
fn sha256_matches_nist_vectors() {
    let to_hex = |digest: [u8; 32]| {
        digest
            .iter()
            .fold(String::with_capacity(64), |mut out, byte| {
                let _ = write!(out, "{byte:02x}");
                out
            })
    };
    assert_eq!(
        to_hex(sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "empty message SHA-256 vector mismatch"
    );
    assert_eq!(
        to_hex(sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        "abc SHA-256 vector mismatch"
    );
    assert_eq!(
        to_hex(sha256(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        "56-byte multi-block SHA-256 vector mismatch"
    );
}

#[test]
fn pem_and_der_spki_pins_match_openssl_reference() {
    let ec_pin = spki_sha256_pin_from_pem(EC_TEST_CERT_PEM).expect("EC PEM pin");
    assert_eq!(ec_pin, EC_EXPECTED_PIN, "EC PEM pin should match OpenSSL");
    assert_eq!(
        ec_pin.len(),
        SPKI_SHA256_PIN_LEN,
        "EC pin length must equal canonical pin length"
    );
    assert!(is_valid_spki_sha256_pin(&ec_pin), "EC pin must validate");

    let rsa_pin = spki_sha256_pin_from_pem(RSA_TEST_CERT_PEM).expect("RSA PEM pin");
    assert_eq!(
        rsa_pin, RSA_EXPECTED_PIN,
        "RSA PEM pin should match OpenSSL"
    );
    assert!(is_valid_spki_sha256_pin(&rsa_pin), "RSA pin must validate");

    let ec_der = decode_first_pem_certificate(EC_TEST_CERT_PEM).expect("EC DER");
    assert_eq!(
        spki_sha256_pin_from_der(&ec_der).expect("EC DER pin"),
        EC_EXPECTED_PIN,
        "DER pin should match PEM pin"
    );
    assert_eq!(
        spki_sha256_pin_from_cert_bytes(&ec_der).expect("auto DER"),
        EC_EXPECTED_PIN,
        "auto-detected DER pin should match"
    );
    assert_eq!(
        spki_sha256_pin_from_cert_bytes(EC_TEST_CERT_PEM.as_bytes()).expect("auto PEM"),
        EC_EXPECTED_PIN,
        "auto-detected PEM pin should match"
    );
}

#[test]
fn multi_cert_pem_bundle_and_bytes_deduplicate_preserving_order() {
    let bundle = format!("{RSA_TEST_CERT_PEM}\n{EC_TEST_CERT_PEM}\n{RSA_TEST_CERT_PEM}\n");
    let from_pem = spki_sha256_pins_from_pem(&bundle).expect("valid multi-cert PEM bundle");
    assert_eq!(
        from_pem,
        vec![RSA_EXPECTED_PIN, EC_EXPECTED_PIN],
        "PEM bundle should preserve first-seen order while deduplicating"
    );

    let from_bytes = spki_sha256_pins_from_bytes(bundle.as_bytes()).expect("auto multi-cert PEM");
    assert_eq!(
        from_bytes, from_pem,
        "pins_from_bytes should match pins_from_pem for PEM bundle"
    );

    let ec_der = decode_first_pem_certificate(EC_TEST_CERT_PEM).expect("EC DER");
    let der_pins = spki_sha256_pins_from_bytes(&ec_der).expect("single DER via pins_from_bytes");
    assert_eq!(
        der_pins,
        vec![EC_EXPECTED_PIN],
        "pins_from_bytes should return single-element Vec for raw DER"
    );
}

#[test]
fn x509_v1_certificate_without_explicit_version_tag_parses() {
    let alg = der_tlv(0x30, &[0x06, 0x03, 0x55, 0x04, 0x03]);
    let key = der_tlv(0x03, &[0x00, 0xde, 0xad, 0xbe, 0xef]);
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(&alg);
    spki_body.extend_from_slice(&key);
    let spki = der_tlv(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01]));
    tbs_body.extend_from_slice(&alg);
    tbs_body.extend_from_slice(&der_tlv(0x30, &[]));
    tbs_body.extend_from_slice(&der_tlv(0x30, &[]));
    tbs_body.extend_from_slice(&der_tlv(0x30, &[]));
    tbs_body.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_body);

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&alg);
    cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01]));
    let cert = der_tlv(0x30, &cert_body);

    let expected = encode_base64(&sha256(&spki));
    assert_eq!(
        spki_sha256_pin_from_der(&cert).expect("X.509 v1 certificate should parse"),
        expected,
        "X.509 v1 SPKI pin mismatch"
    );
}

#[test]
fn validates_canonical_pins_and_rejects_malformed_inputs() {
    assert!(
        validate_spki_sha256_pin(EC_EXPECTED_PIN).is_ok(),
        "valid EC pin should pass validation"
    );
    for bad in [
        "",
        "short",
        "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo",
        "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbo==",
        "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhbp=",
        "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhb_=",
        "SaOTYkSzMlby6IlJYj2mEdpQSuhfZ1X5hapfmUXxhb,=",
        "--ignore-certificate-errors-spki-list=12345=",
    ] {
        assert!(
            validate_spki_sha256_pin(bad).is_err(),
            "expected pin rejection for {bad:?}"
        );
    }
    assert_eq!(
        spki_sha256_pin_from_cert_bytes(b""),
        Err(CertTrustError::EmptyInput),
        "empty cert bytes must return EmptyInput"
    );
    assert_eq!(
        spki_sha256_pins_from_bytes(b""),
        Err(CertTrustError::EmptyInput),
        "empty pins_from_bytes must return EmptyInput"
    );
    assert_eq!(
        spki_sha256_pins_from_pem("   \n\t "),
        Err(CertTrustError::EmptyInput),
        "blank PEM must return EmptyInput"
    );
    assert!(
        spki_sha256_pin_from_der(&[0x30, 0x80, 0x00, 0x00]).is_err(),
        "indefinite DER length must be rejected"
    );
    assert!(
        spki_sha256_pin_from_der(&[0x30, 0x81, 0x01, 0x00]).is_err(),
        "non-minimal DER long length must be rejected"
    );
    assert!(
        spki_sha256_pin_from_der(&[0x30, 0x82, 0x00, 0x80]).is_err(),
        "leading-zero DER length must be rejected"
    );
    assert!(
        spki_sha256_pin_from_pem("not a certificate").is_err(),
        "non-PEM text must be rejected"
    );
    assert!(
        spki_sha256_pins_from_pem("-----BEGIN CERTIFICATE-----\nabc").is_err(),
        "unterminated PEM block must be rejected"
    );
}

#[test]
fn merge_spki_pins_sorts_and_deduplicates_and_formats_errors() {
    let merged = merge_spki_pins([
        RSA_EXPECTED_PIN.to_owned(),
        EC_EXPECTED_PIN.to_owned(),
        RSA_EXPECTED_PIN.to_owned(),
    ])
    .expect("valid merge");
    assert_eq!(
        merged,
        vec![EC_EXPECTED_PIN, RSA_EXPECTED_PIN],
        "merged pins must be sorted and deduplicated"
    );

    let err: Box<dyn Error> = Box::new(CertTrustError::InvalidSpkiPin {
        pin: "bad".to_owned(),
        reason: "must be exactly 44 standard Base64 characters",
    });
    assert!(
        err.to_string().contains("44"),
        "error display should include length reason"
    );
}
