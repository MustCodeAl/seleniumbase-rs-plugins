//! Minimal strict ASN.1 DER parser for extracting an X.509 `SubjectPublicKeyInfo` TLV.

use crate::error::CertTrustError;

const BITS_PER_OCTET: u32 = 8;
const DER_TAG_INTEGER: u8 = 0x02;
const DER_TAG_BIT_STRING: u8 = 0x03;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_EXPLICIT_VERSION: u8 = 0xA0;
const DER_LONG_FORM_FLAG: u8 = 0x80;
const DER_LEN_OCTET_MASK: u8 = 0x7F;
const DER_MAX_LEN_OCTETS: usize = 4;
const DER_SHORT_FORM_LIMIT: usize = 0x80;

struct DerElement<'der> {
    tag: u8,
    full: &'der [u8],
    value: &'der [u8],
}

fn read_tlv(input: &[u8]) -> Result<(DerElement<'_>, &[u8]), CertTrustError> {
    let (&tag, after_tag) = input
        .split_first()
        .ok_or(CertTrustError::InvalidDer("unexpected end of TLV"))?;
    let (&first_len_octet, after_len_head) = after_tag
        .split_first()
        .ok_or(CertTrustError::InvalidDer("truncated TLV length"))?;

    let (value_len, header_len) = if first_len_octet & DER_LONG_FORM_FLAG == 0 {
        (usize::from(first_len_octet), 2usize)
    } else {
        let octet_count = usize::from(first_len_octet & DER_LEN_OCTET_MASK);
        if octet_count == 0 {
            return Err(CertTrustError::InvalidDer(
                "indefinite DER length is forbidden",
            ));
        }
        if octet_count > DER_MAX_LEN_OCTETS {
            return Err(CertTrustError::InvalidDer("DER length exceeds 4 octets"));
        }
        let len_bytes = after_len_head
            .get(..octet_count)
            .ok_or(CertTrustError::InvalidDer("truncated multi-octet length"))?;
        if len_bytes.first() == Some(&0) {
            return Err(CertTrustError::InvalidDer(
                "non-minimal DER length has leading zero octet",
            ));
        }
        let mut parsed_len = 0usize;
        for &octet in len_bytes {
            parsed_len = parsed_len
                .checked_shl(BITS_PER_OCTET)
                .and_then(|shifted| shifted.checked_add(usize::from(octet)))
                .ok_or(CertTrustError::InvalidDer("DER length overflow"))?;
        }
        if parsed_len < DER_SHORT_FORM_LIMIT {
            return Err(CertTrustError::InvalidDer(
                "non-minimal DER long-form length below 128",
            ));
        }
        (parsed_len, 2usize + octet_count)
    };

    let total_len = header_len
        .checked_add(value_len)
        .ok_or(CertTrustError::InvalidDer("TLV total length overflow"))?;
    if total_len > input.len() {
        return Err(CertTrustError::InvalidDer("TLV extends past end of input"));
    }

    let element = DerElement {
        tag,
        full: &input[..total_len],
        value: &input[header_len..total_len],
    };
    Ok((element, &input[total_len..]))
}

fn expect_tag<'der>(
    input: &'der [u8],
    expected_tag: u8,
    context: &'static str,
) -> Result<(DerElement<'der>, &'der [u8]), CertTrustError> {
    let (element, rest) = read_tlv(input)?;
    if element.tag != expected_tag {
        return Err(CertTrustError::InvalidDer(context));
    }
    Ok((element, rest))
}

pub(crate) fn extract_spki_tlv(der: &[u8]) -> Result<&[u8], CertTrustError> {
    let (cert_seq, trailing) = expect_tag(der, DER_TAG_SEQUENCE, "Certificate must be SEQUENCE")?;
    if !trailing.is_empty() {
        return Err(CertTrustError::InvalidDer(
            "unexpected trailing bytes after Certificate",
        ));
    }

    let (tbs_cert, rest) = expect_tag(
        cert_seq.value,
        DER_TAG_SEQUENCE,
        "TBSCertificate must be SEQUENCE",
    )?;
    let (_, rest) = expect_tag(
        rest,
        DER_TAG_SEQUENCE,
        "signatureAlgorithm must be SEQUENCE",
    )?;
    let (_, cert_tail) = expect_tag(
        rest,
        DER_TAG_BIT_STRING,
        "signatureValue must be BIT STRING",
    )?;
    if !cert_tail.is_empty() {
        return Err(CertTrustError::InvalidDer(
            "unexpected trailing elements inside Certificate",
        ));
    }

    let mut cursor = tbs_cert.value;
    if cursor.first() == Some(&DER_TAG_EXPLICIT_VERSION) {
        let (version_wrapper, next_cursor) =
            expect_tag(cursor, DER_TAG_EXPLICIT_VERSION, "version wrapper")?;
        let (_, version_tail) = expect_tag(
            version_wrapper.value,
            DER_TAG_INTEGER,
            "TBSCertificate version must be INTEGER",
        )?;
        if !version_tail.is_empty() {
            return Err(CertTrustError::InvalidDer(
                "unexpected trailing bytes in version field",
            ));
        }
        cursor = next_cursor;
    }

    let (_, cursor) = expect_tag(cursor, DER_TAG_INTEGER, "serialNumber must be INTEGER")?;
    let (_, cursor) = expect_tag(cursor, DER_TAG_SEQUENCE, "signature must be SEQUENCE")?;
    let (_, cursor) = expect_tag(cursor, DER_TAG_SEQUENCE, "issuer must be SEQUENCE")?;
    let (_, cursor) = expect_tag(cursor, DER_TAG_SEQUENCE, "validity must be SEQUENCE")?;
    let (_, cursor) = expect_tag(cursor, DER_TAG_SEQUENCE, "subject must be SEQUENCE")?;
    let (spki, _) = expect_tag(
        cursor,
        DER_TAG_SEQUENCE,
        "subjectPublicKeyInfo must be SEQUENCE",
    )?;

    let (_, spki_rest) = expect_tag(
        spki.value,
        DER_TAG_SEQUENCE,
        "SPKI algorithm must be SEQUENCE",
    )?;
    let (_, spki_tail) = expect_tag(
        spki_rest,
        DER_TAG_BIT_STRING,
        "SPKI subjectPublicKey must be BIT STRING",
    )?;
    if !spki_tail.is_empty() {
        return Err(CertTrustError::InvalidDer(
            "unexpected trailing bytes inside SubjectPublicKeyInfo",
        ));
    }

    Ok(spki.full)
}
