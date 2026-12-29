//! Pure-Rust FIPS 180-4 SHA-256 implementation without external dependencies.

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

/// Initial hash values defined by FIPS 180-4 Section 5.3.3.
const SHA256_INITIAL_HASH: [u32; SHA256_STATE_WORDS] = [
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

pub(crate) fn sha256(message: &[u8]) -> [u8; SHA256_DIGEST_BYTES] {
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
    let bit_len = u64::try_from(message.len())
        .unwrap_or(u64::MAX)
        .wrapping_mul(SHA256_BITS_PER_BYTE);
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
