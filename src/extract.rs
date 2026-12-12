use regex::Regex;
use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExtractError {
    #[error("ChaCha20 constants not found in SDK")]
    NoChaCha,
    #[error("32-byte key array not found near ChaCha20")]
    NoKey,
    #[error("nonce base triplet not found")]
    NoNonce,
    #[error("invalid key byte {0}")]
    BadByte(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct SdkSecrets {
    pub key: [u8; 32],
    pub key_hex: String,
    pub nonce_base: [u32; 3],
    pub nonce_base_hex: String,
    pub nonce_base_words: [String; 3],
}

fn parse_hex_byte(tok: &str) -> Result<u8, ExtractError> {
    let v = i64::from_str_radix(tok.trim().trim_start_matches("0x"), 16)
        .map_err(|_| ExtractError::BadByte(tok.to_string()))?;
    if !(0..=255).contains(&v) {
        return Err(ExtractError::BadByte(tok.to_string()));
    }
    Ok(v as u8)
}

fn parse_i32_literal(tok: &str) -> u32 {
    let t = tok.trim();
    if let Some(rest) = t.strip_prefix("-0x") {
        let v = i64::from_str_radix(rest, 16).unwrap_or(0);
        return (-v) as u32;
    }
    if let Some(rest) = t.strip_prefix("0x") {
        return u32::from_str_radix(rest, 16).unwrap_or(0);
    }
    t.parse::<i64>().unwrap_or(0) as u32
}

/// Pull ChaCha20 key + 96-bit nonce base from any Talon-style bundle.
///
/// Key: last 32-byte `Array(...)([0x.., ...])` within 24 KiB of `expand 32-byte k`.
/// Nonce: `return Array(...)([a,b,c])` with three integer literals near that site,
/// falling back to any 3-word numeric array in the same window.
pub fn extract_secrets(sdk: &str) -> Result<SdkSecrets, ExtractError> {
    let const_at = sdk
        .find("0x61707865")
        .ok_or(ExtractError::NoChaCha)?;
    let start = const_at.saturating_sub(24_000);
    let end = (const_at + 8_000).min(sdk.len());
    let window = &sdk[start..end];

    let key_re = Regex::new(
        r"Array\[[^\]]*\]\(\[((?:0x[0-9a-fA-F]+,){31}0x[0-9a-fA-F]+)\]\)",
    )
    .unwrap();
    let key_raw = key_re
        .captures_iter(window)
        .last()
        .ok_or(ExtractError::NoKey)?;
    let mut key = [0u8; 32];
    for (i, tok) in key_raw[1].split(',').enumerate() {
        key[i] = parse_hex_byte(tok)?;
    }

    let nonce_return = Regex::new(
        r"return Array\[[^\]]*\]\(\[(-?0x[0-9a-fA-F]+),(-?0x[0-9a-fA-F]+),(-?0x[0-9a-fA-F]+)\]\)",
    )
    .unwrap();
    let nonce_any = Regex::new(
        r"Array\[[^\]]*\]\(\[(-?0x[0-9a-fA-F]+),(-?0x[0-9a-fA-F]+),(-?0x[0-9a-fA-F]+)\]\)",
    )
    .unwrap();

    let cap = nonce_return
        .captures(window)
        .or_else(|| nonce_any.captures(window))
        .ok_or(ExtractError::NoNonce)?;
    let nonce_base = [
        parse_i32_literal(&cap[1]),
        parse_i32_literal(&cap[2]),
        parse_i32_literal(&cap[3]),
    ];
    let words = nonce_base.map(|w| format!("{w:08x}"));
    Ok(SdkSecrets {
        key_hex: hex::encode(key),
        nonce_base_hex: words.concat(),
        nonce_base_words: words,
        key,
        nonce_base,
    })
}
