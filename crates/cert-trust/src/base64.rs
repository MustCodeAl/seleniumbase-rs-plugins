//! Standard Base64 encoding and canonical decoding without external dependencies.

use crate::error::CertTrustError;

pub(crate) const BASE64_PAD_BYTE: u8 = b'=';
pub(crate) const BASE64_LAST_CHAR_TRAILING_BITS_MASK: u8 = 0x03;

const BASE64_TRIPLE_BYTES: usize = 3;
const BASE64_QUAD_CHARS: usize = 4;
const BASE64_SEXTET_MASK: u32 = 0x3F;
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
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) const fn decode_base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + BASE64_LOWER_OFFSET),
        b'0'..=b'9' => Some(byte - b'0' + BASE64_DIGIT_OFFSET),
        b'+' => Some(BASE64_PLUS_VALUE),
        b'/' => Some(BASE64_SLASH_VALUE),
        _ => None,
    }
}

pub(crate) fn decode_base64(input: &[u8]) -> Result<Vec<u8>, CertTrustError> {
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

pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    let encoded_len = bytes.len().div_ceil(BASE64_TRIPLE_BYTES) * BASE64_QUAD_CHARS;
    let mut output = String::with_capacity(encoded_len);
    for chunk in bytes.chunks(BASE64_TRIPLE_BYTES) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let combined = (b0 << BASE64_TRIPLE_SHIFT_BYTE0) | (b1 << BASE64_TRIPLE_SHIFT_BYTE1) | b2;

        let sextet = |shift: u32| -> usize {
            usize::try_from((combined >> shift) & BASE64_SEXTET_MASK).unwrap_or(0)
        };
        output.push(char::from(
            BASE64_ALPHABET[sextet(BASE64_SEXTET_SHIFT_CHAR0)],
        ));
        output.push(char::from(
            BASE64_ALPHABET[sextet(BASE64_SEXTET_SHIFT_CHAR1)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                BASE64_ALPHABET[sextet(BASE64_SEXTET_SHIFT_CHAR2)],
            ));
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(BASE64_ALPHABET[sextet(0)]));
        } else {
            output.push('=');
        }
    }
    output
}
