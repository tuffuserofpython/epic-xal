const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn rotl(v: u32, n: u32) -> u32 {
    v.rotate_left(n)
}

fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = rotl(s[d], 16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = rotl(s[b], 12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = rotl(s[d], 8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = rotl(s[b], 7);
}

fn words_from_key(key: &[u8; 32]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for i in 0..8 {
        w[i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    w
}

pub fn chacha20_xor(key: &[u8; 32], nonce: [u32; 3], data: &[u8], mut counter: u32) -> Vec<u8> {
    let key_words = words_from_key(key);
    let mut out = vec![0u8; data.len()];
    let mut offset = 0usize;
    while offset < data.len() {
        let mut start = [0u32; 16];
        start[0..4].copy_from_slice(&CONSTANTS);
        start[4..12].copy_from_slice(&key_words);
        start[12] = counter;
        start[13] = nonce[0];
        start[14] = nonce[1];
        start[15] = nonce[2];
        let mut working = start;
        for _ in 0..10 {
            quarter_round(&mut working, 0, 4, 8, 12);
            quarter_round(&mut working, 1, 5, 9, 13);
            quarter_round(&mut working, 2, 6, 10, 14);
            quarter_round(&mut working, 3, 7, 11, 15);
            quarter_round(&mut working, 0, 5, 10, 15);
            quarter_round(&mut working, 1, 6, 11, 12);
            quarter_round(&mut working, 2, 7, 8, 13);
            quarter_round(&mut working, 3, 4, 9, 14);
        }
        let mut block = [0u8; 64];
        for i in 0..16 {
            let w = working[i].wrapping_add(start[i]);
            block[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        let n = (data.len() - offset).min(64);
        for i in 0..n {
            out[offset + i] = data[offset + i] ^ block[i];
        }
        offset += n;
        counter = counter.wrapping_add(1);
    }
    out
}
