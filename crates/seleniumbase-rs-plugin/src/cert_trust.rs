//! Pure-Rust X.509 certificate SPKI SHA-256 pin extraction and validation.
//!
//! Computes and validates 44-character standard Base64 SHA-256 digests over a
//! certificate's DER-encoded `SubjectPublicKeyInfo` (`SPKI`), matching
//! Chromium's `--ignore-certificate-errors-spki-list` format without any
//! `unsafe` code or external crypto dependencies.

use std::collections::BTreeSet;

/// Length of a canonical standard-Base64-encoded SHA-256 digest (32 bytes).
pub const SPKI_SHA256_PIN_LEN: usize = 44;

const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";

const BITS_PER_OCTET: u32 = 8;
const DER_TAG_INTEGER: u8 = 0x02;
const DER_TAG_BIT_STRING: u8 = 0x03;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_EXPLICIT_VERSION: u8 = 0xA0;
const DER_LONG_FORM_FLAG: u8 = 0x80;
const DER_LEN_OCTET_MASK: u8 = 0x7F;
const DER_MAX_LEN_OCTETS: usize = 4;
const DER_SHORT_FORM_LIMIT: usize = 0x80;

const SHA256_DIGEST_BYTES: usize = 32;
const SHA256_BLOCK_BYTES: usize = 64;
const SHA256_WORDS: usize = 64;
const SHA256_MESSAGE_WORDS: usize = 16;
const SHA256_LENGTH_FIELD_BYTES: usize = 8;
const SHA256_WORD_BYTES: usize = 4;
const SHA256_STATE_WORDS: usize = 8;
const SHA256_PADDING_DELIMITER: u8 = 0x80;
const SHA256_BITS_PER_BYTE: u64 = 8;

const SHA256_LAG_W16: usize = 16;
const SHA256_LAG_W15: usize = 15;
const SHA256_LAG_W7: usize = 7;
const SHA256_LAG_W2: usize = 2;
const SHA256_SMALL_SIGMA0_ROT_A: u32 = 7;
const SHA256_SMALL_SIGMA0_ROT_B: u32 = 18;
const SHA256_SMALL_SIGMA0_SHR: u32 = 3;
const SHA256_SMALL_SIGMA1_ROT_A: u32 = 17;
const SHA256_SMALL_SIGMA1_ROT_B: u32 = 19;
const SHA256_SMALL_SIGMA1_SHR: u32 = 10;
const SHA256_BIG_SIGMA0_ROT_A: u32 = 2;
const SHA256_BIG_SIGMA0_ROT_B: u32 = 13;
const SHA256_BIG_SIGMA0_ROT_C: u32 = 22;
const SHA256_BIG_SIGMA1_ROT_A: u32 = 6;
const SHA256_BIG_SIGMA1_ROT_B: u32 = 11;
const SHA256_BIG_SIGMA1_ROT_C: u32 = 25;

const BASE64_TRIPLE_BYTES: usize = 3;
const BASE64_QUAD_CHARS: usize = 4;
const BASE64_SEXTET_MASK: u32 = 0x3F;
const BASE64_LAST_CHAR_TRAILING_BITS_MASK: u8 = 0x03;
const BASE64_TWO_PAD_TRAILING_BITS_MASK: u8 = 0x0F;
const BASE64_LOWER_OFFSET: u8 = 26;
const BASE64_DIGIT_OFFSET: u8 = 52;
const BASE64_PLUS_VALUE: u8 = 62;
const BASE64_SLASH_VALUE: u8 = 63;
const BASE64_SHIFT_FIRST_OCTET_HI: u8 = 2;
const BASE64_SHIFT_FIRST_OCTET_LO: u8 = 4;
const BASE64_SHIFT_SECOND_OCTET_HI: u8 = 4;
const BASE64_SHIFT_SECOND_OCTET_LO: u8 = 2;
const BASE64_SHIFT_THIRD_OCTET_HI: u8 = 6;
const BASE64_TRIPLE_SHIFT_BYTE0: u32 = 16;
const BASE64_TRIPLE_SHIFT_BYTE1: u32 = 8;
const BASE64_SEXTET_SHIFT_CHAR0: u32 = 18;
const BASE64_SEXTET_SHIFT_CHAR1: u32 = 12;
const BASE64_SEXTET_SHIFT_CHAR2: u32 = 6;
const BASE64_PAD_BYTE: u8 = b'=';
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Initial hash values defined by FIPS 180-4 Section 5.3.3.
const SHA256_INITIAL_HASH: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Round constants defined by FIPS 180-4 Section 4.2.2.
const SHA256_ROUND_CONSTANTS: [u32; SHA256_WORDS] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Failure while parsing an X.509 certificate or validating a SHA-256 SPKI pin.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CertTrustError {
    /// No certificate bytes were supplied.
    #[error("certificate input is empty")]
    EmptyInput,
    /// PEM framing markers were missing or malformed.
    #[error("invalid PEM certificate: {0}")]
    InvalidPem(&'static str),
    /// Base64 payload contained invalid characters or malformed padding.
    #[error("invalid base64 payload in certificate")]
    InvalidBase64,
    /// ASN.1 DER structure did not match an X.509 certificate with a valid SPKI.
    #[error("invalid X.509 DER structure: {0}")]
    InvalidDer(&'static str),
    /// An SPKI pin was not a canonical 44-character standard Base64 SHA-256 hash.
    #[error("invalid SHA-256 SPKI pin `{pin}`: {reason}")]
    InvalidSpkiPin {
        /// The rejected pin string.
        pin: String,
        /// Why the pin failed validation.
        reason: &'static str,
    },
}

/// Validates that `pin` is a canonical 44-character standard Base64 SHA-256 SPKI pin.
///
/// # Errors
///
/// Returns [`CertTrustError::InvalidSpkiPin`] when the length, alphabet,
/// trailing padding byte, or canonical padding bits do not match a 32-byte
/// standard Base64 digest.
pub fn validate_spki_sha256_pin(pin: &str) -> Result<(), CertTrustError> {
    let bytes = pin.as_bytes();
    if bytes.len() != SPKI_SHA256_PIN_LEN {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "must be exactly 44 standard Base64 characters",
        });
    }
    let Some((&last_byte, payload)) = bytes.split_last() else {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "must be exactly 44 standard Base64 characters",
        });
    };
    if last_byte != BASE64_PAD_BYTE {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "must end with a single `=` padding character",
        });
    }
    let mut last_sextet = 0u8;
    for &byte in payload {
        let Some(sextet) = decode_base64_sextet(byte) else {
            return Err(CertTrustError::InvalidSpkiPin {
                pin: pin.to_owned(),
                reason: "contains characters outside the standard Base64 alphabet",
            });
        };
        last_sextet = sextet;
    }
    if last_sextet & BASE64_LAST_CHAR_TRAILING_BITS_MASK != 0 {
        return Err(CertTrustError::InvalidSpkiPin {
            pin: pin.to_owned(),
            reason: "non-canonical trailing Base64 padding bits",
        });
    }
    Ok(())
}

/// Returns `true` when `pin` is a valid canonical 44-character standard Base64 SHA-256 SPKI pin.
#[must_use]
pub fn is_valid_spki_sha256_pin(pin: &str) -> bool {
    validate_spki_sha256_pin(pin).is_ok()
}

/// Extracts the `SubjectPublicKeyInfo` TLV from a DER-encoded X.509 certificate
/// and returns its 44-character standard Base64 SHA-256 pin.
///
/// # Errors
///
/// Returns [`CertTrustError::EmptyInput`] when `der` is empty or
/// [`CertTrustError::InvalidDer`] when `der` is not a valid X.509 certificate.
pub fn spki_sha256_pin_from_der(der: &[u8]) -> Result<String, CertTrustError> {
    if der.is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    let spki_tlv = extract_spki_tlv(der)?;
    let digest = sha256(spki_tlv);
    Ok(encode_base64(&digest))
}

/// Extracts the first `CERTIFICATE` PEM block from `pem` and computes its
/// 44-character standard Base64 SHA-256 SPKI pin.
///
/// # Errors
///
/// Returns [`CertTrustError::EmptyInput`], [`CertTrustError::InvalidPem`],
/// [`CertTrustError::InvalidBase64`], or [`CertTrustError::InvalidDer`].
pub fn spki_sha256_pin_from_pem(pem: &str) -> Result<String, CertTrustError> {
    if pem.trim().is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    let der = decode_first_pem_certificate(pem)?;
    spki_sha256_pin_from_der(&der)
}

/// Computes the 44-character standard Base64 SHA-256 SPKI pin from either PEM or
/// raw DER X.509 certificate bytes.
///
/// # Errors
///
/// Returns [`CertTrustError`] if the input is empty or is neither a valid PEM
/// nor a valid DER X.509 certificate.
pub fn spki_sha256_pin_from_cert_bytes(bytes: &[u8]) -> Result<String, CertTrustError> {
    if bytes.is_empty() {
        return Err(CertTrustError::EmptyInput);
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains(PEM_CERT_BEGIN)
    {
        return spki_sha256_pin_from_pem(text);
    }
    spki_sha256_pin_from_der(bytes)
}

/// Validates and deterministically merges SPKI pins (sorted and deduplicated).
///
/// # Errors
///
/// Returns [`CertTrustError::InvalidSpkiPin`] on the first invalid pin.
pub fn merge_spki_pins<I>(pins: I) -> Result<Vec<String>, CertTrustError>
where
    I: IntoIterator<Item = String>,
{
    let mut unique = BTreeSet::new();
    for pin in pins {
        validate_spki_sha256_pin(&pin)?;
        unique.insert(pin);
    }
    Ok(unique.into_iter().collect())
}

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

fn extract_spki_tlv(der: &[u8]) -> Result<&[u8], CertTrustError> {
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

fn decode_first_pem_certificate(pem: &str) -> Result<Vec<u8>, CertTrustError> {
    let start_idx = pem.find(PEM_CERT_BEGIN).ok_or(CertTrustError::InvalidPem(
        "missing BEGIN CERTIFICATE header",
    ))?;
    let body_start = start_idx + PEM_CERT_BEGIN.len();
    let after_begin = &pem[body_start..];
    let end_rel = after_begin
        .find(PEM_CERT_END)
        .ok_or(CertTrustError::InvalidPem("missing END CERTIFICATE footer"))?;
    let body = &after_begin[..end_rel];

    let compact: Vec<u8> = body
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(CertTrustError::InvalidPem("empty PEM certificate body"));
    }
    decode_base64(&compact)
}

const fn decode_base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + BASE64_LOWER_OFFSET),
        b'0'..=b'9' => Some(byte - b'0' + BASE64_DIGIT_OFFSET),
        b'+' => Some(BASE64_PLUS_VALUE),
        b'/' => Some(BASE64_SLASH_VALUE),
        _ => None,
    }
}

fn decode_base64(input: &[u8]) -> Result<Vec<u8>, CertTrustError> {
    if !input.len().is_multiple_of(BASE64_QUAD_CHARS) {
        return Err(CertTrustError::InvalidBase64);
    }
    let mut output = Vec::with_capacity((input.len() / BASE64_QUAD_CHARS) * BASE64_TRIPLE_BYTES);
    let (quads, _) = input.as_chunks::<BASE64_QUAD_CHARS>();
    let total_chunks = quads.len();
    for (chunk_idx, &[c0, c1, c2, c3]) in quads.iter().enumerate() {
        let is_last = chunk_idx + 1 == total_chunks;
        let first = decode_base64_sextet(c0).ok_or(CertTrustError::InvalidBase64)?;
        let second = decode_base64_sextet(c1).ok_or(CertTrustError::InvalidBase64)?;
        let third_pad = c2 == BASE64_PAD_BYTE;
        let fourth_pad = c3 == BASE64_PAD_BYTE;

        if (third_pad || fourth_pad) && !is_last {
            return Err(CertTrustError::InvalidBase64);
        }
        if third_pad && !fourth_pad {
            return Err(CertTrustError::InvalidBase64);
        }

        if third_pad {
            if second & BASE64_TWO_PAD_TRAILING_BITS_MASK != 0 {
                return Err(CertTrustError::InvalidBase64);
            }
            output.push(
                (first << BASE64_SHIFT_FIRST_OCTET_HI) | (second >> BASE64_SHIFT_FIRST_OCTET_LO),
            );
        } else if fourth_pad {
            let third = decode_base64_sextet(c2).ok_or(CertTrustError::InvalidBase64)?;
            if third & BASE64_LAST_CHAR_TRAILING_BITS_MASK != 0 {
                return Err(CertTrustError::InvalidBase64);
            }
            output.push(
                (first << BASE64_SHIFT_FIRST_OCTET_HI) | (second >> BASE64_SHIFT_FIRST_OCTET_LO),
            );
            output.push(
                (second << BASE64_SHIFT_SECOND_OCTET_HI) | (third >> BASE64_SHIFT_SECOND_OCTET_LO),
            );
        } else {
            let third = decode_base64_sextet(c2).ok_or(CertTrustError::InvalidBase64)?;
            let fourth = decode_base64_sextet(c3).ok_or(CertTrustError::InvalidBase64)?;
            output.push(
                (first << BASE64_SHIFT_FIRST_OCTET_HI) | (second >> BASE64_SHIFT_FIRST_OCTET_LO),
            );
            output.push(
                (second << BASE64_SHIFT_SECOND_OCTET_HI) | (third >> BASE64_SHIFT_SECOND_OCTET_LO),
            );
            output.push((third << BASE64_SHIFT_THIRD_OCTET_HI) | fourth);
        }
    }
    Ok(output)
}

fn encode_base64(bytes: &[u8]) -> String {
    let encoded_len = bytes.len().div_ceil(BASE64_TRIPLE_BYTES) * BASE64_QUAD_CHARS;
    let mut output = String::with_capacity(encoded_len);
    for chunk in bytes.chunks(BASE64_TRIPLE_BYTES) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let combined = (b0 << BASE64_TRIPLE_SHIFT_BYTE0) | (b1 << BASE64_TRIPLE_SHIFT_BYTE1) | b2;

        output.push(char::from(
            BASE64_ALPHABET
                [((combined >> BASE64_SEXTET_SHIFT_CHAR0) & BASE64_SEXTET_MASK) as usize],
        ));
        output.push(char::from(
            BASE64_ALPHABET
                [((combined >> BASE64_SEXTET_SHIFT_CHAR1) & BASE64_SEXTET_MASK) as usize],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                BASE64_ALPHABET
                    [((combined >> BASE64_SEXTET_SHIFT_CHAR2) & BASE64_SEXTET_MASK) as usize],
            ));
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(
                BASE64_ALPHABET[(combined & BASE64_SEXTET_MASK) as usize],
            ));
        } else {
            output.push('=');
        }
    }
    output
}

fn sha256(message: &[u8]) -> [u8; SHA256_DIGEST_BYTES] {
    let mut hash_state = SHA256_INITIAL_HASH;
    let (full_blocks, remainder) = message.as_chunks::<SHA256_BLOCK_BYTES>();
    for block in full_blocks {
        compress_sha256_block(&mut hash_state, block);
    }

    let mut final_blocks = [0u8; SHA256_BLOCK_BYTES * 2];
    final_blocks[..remainder.len()].copy_from_slice(remainder);
    final_blocks[remainder.len()] = SHA256_PADDING_DELIMITER;

    let total_len_needed = remainder.len() + 1 + SHA256_LENGTH_FIELD_BYTES;
    let padded_len = if total_len_needed <= SHA256_BLOCK_BYTES {
        SHA256_BLOCK_BYTES
    } else {
        SHA256_BLOCK_BYTES * 2
    };
    let bit_len = (message.len() as u64).wrapping_mul(SHA256_BITS_PER_BYTE);
    final_blocks[padded_len - SHA256_LENGTH_FIELD_BYTES..padded_len]
        .copy_from_slice(&bit_len.to_be_bytes());

    let (padded_blocks, _) = final_blocks[..padded_len].as_chunks::<SHA256_BLOCK_BYTES>();
    for block in padded_blocks {
        compress_sha256_block(&mut hash_state, block);
    }

    let mut digest = [0u8; SHA256_DIGEST_BYTES];
    let (digest_words, _) = digest.as_chunks_mut::<SHA256_WORD_BYTES>();
    for (word, slot) in hash_state.iter().zip(digest_words.iter_mut()) {
        *slot = word.to_be_bytes();
    }
    digest
}

fn compress_sha256_block(state: &mut [u32; SHA256_STATE_WORDS], block: &[u8; SHA256_BLOCK_BYTES]) {
    let mut schedule = [0u32; SHA256_WORDS];
    let (words, _) = block.as_chunks::<SHA256_WORD_BYTES>();
    for (idx, word_bytes) in words.iter().take(SHA256_MESSAGE_WORDS).enumerate() {
        schedule[idx] = u32::from_be_bytes(*word_bytes);
    }
    for idx in SHA256_MESSAGE_WORDS..SHA256_WORDS {
        let prev_15 = schedule[idx - SHA256_LAG_W15];
        let prev_2 = schedule[idx - SHA256_LAG_W2];
        let sigma0 = prev_15.rotate_right(SHA256_SMALL_SIGMA0_ROT_A)
            ^ prev_15.rotate_right(SHA256_SMALL_SIGMA0_ROT_B)
            ^ (prev_15 >> SHA256_SMALL_SIGMA0_SHR);
        let sigma1 = prev_2.rotate_right(SHA256_SMALL_SIGMA1_ROT_A)
            ^ prev_2.rotate_right(SHA256_SMALL_SIGMA1_ROT_B)
            ^ (prev_2 >> SHA256_SMALL_SIGMA1_SHR);
        schedule[idx] = schedule[idx - SHA256_LAG_W16]
            .wrapping_add(sigma0)
            .wrapping_add(schedule[idx - SHA256_LAG_W7])
            .wrapping_add(sigma1);
    }

    let [
        mut reg_a,
        mut reg_b,
        mut reg_c,
        mut reg_d,
        mut reg_e,
        mut reg_f,
        mut reg_g,
        mut reg_h,
    ] = *state;

    for round in 0..SHA256_WORDS {
        let big_sigma1 = reg_e.rotate_right(SHA256_BIG_SIGMA1_ROT_A)
            ^ reg_e.rotate_right(SHA256_BIG_SIGMA1_ROT_B)
            ^ reg_e.rotate_right(SHA256_BIG_SIGMA1_ROT_C);
        let choice = (reg_e & reg_f) ^ ((!reg_e) & reg_g);
        let temp1 = reg_h
            .wrapping_add(big_sigma1)
            .wrapping_add(choice)
            .wrapping_add(SHA256_ROUND_CONSTANTS[round])
            .wrapping_add(schedule[round]);
        let big_sigma0 = reg_a.rotate_right(SHA256_BIG_SIGMA0_ROT_A)
            ^ reg_a.rotate_right(SHA256_BIG_SIGMA0_ROT_B)
            ^ reg_a.rotate_right(SHA256_BIG_SIGMA0_ROT_C);
        let majority = (reg_a & reg_b) ^ (reg_a & reg_c) ^ (reg_b & reg_c);
        let temp2 = big_sigma0.wrapping_add(majority);

        reg_h = reg_g;
        reg_g = reg_f;
        reg_f = reg_e;
        reg_e = reg_d.wrapping_add(temp1);
        reg_d = reg_c;
        reg_c = reg_b;
        reg_b = reg_a;
        reg_a = temp1.wrapping_add(temp2);
    }

    let deltas = [reg_a, reg_b, reg_c, reg_d, reg_e, reg_f, reg_g, reg_h];
    for (slot, delta) in state.iter_mut().zip(deltas) {
        *slot = slot.wrapping_add(delta);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn sha256_matches_nist_vectors() {
        let to_hex = |digest: [u8; 32]| {
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            to_hex(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn pem_and_der_spki_pins_match_openssl_reference() {
        let ec_pin = spki_sha256_pin_from_pem(EC_TEST_CERT_PEM).expect("EC PEM pin");
        assert_eq!(ec_pin, EC_EXPECTED_PIN);
        assert!(is_valid_spki_sha256_pin(&ec_pin));

        let rsa_pin = spki_sha256_pin_from_pem(RSA_TEST_CERT_PEM).expect("RSA PEM pin");
        assert_eq!(rsa_pin, RSA_EXPECTED_PIN);
        assert!(is_valid_spki_sha256_pin(&rsa_pin));

        let ec_der = decode_first_pem_certificate(EC_TEST_CERT_PEM).expect("EC DER");
        assert_eq!(
            spki_sha256_pin_from_der(&ec_der).expect("EC DER pin"),
            EC_EXPECTED_PIN
        );
        assert_eq!(
            spki_sha256_pin_from_cert_bytes(&ec_der).expect("auto DER"),
            EC_EXPECTED_PIN
        );
        assert_eq!(
            spki_sha256_pin_from_cert_bytes(EC_TEST_CERT_PEM.as_bytes()).expect("auto PEM"),
            EC_EXPECTED_PIN
        );
    }

    #[test]
    fn validates_canonical_pins_and_rejects_malformed_inputs() {
        assert!(validate_spki_sha256_pin(EC_EXPECTED_PIN).is_ok());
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
            Err(CertTrustError::EmptyInput)
        );
        assert!(spki_sha256_pin_from_der(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(spki_sha256_pin_from_pem("not a certificate").is_err());
    }

    #[test]
    fn merge_spki_pins_sorts_and_deduplicates() {
        let merged = merge_spki_pins([
            RSA_EXPECTED_PIN.to_owned(),
            EC_EXPECTED_PIN.to_owned(),
            RSA_EXPECTED_PIN.to_owned(),
        ])
        .expect("valid merge");
        assert_eq!(merged, vec![EC_EXPECTED_PIN, RSA_EXPECTED_PIN]);
    }
}
