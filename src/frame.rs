use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde_json::Value;
use std::io::{Read, Write};
use thiserror::Error;

use crate::chacha::chacha20_xor;
use crate::mix::mix_hash;
use crate::mt::first_output;

pub const HEADER_SIZE: usize = 16;
pub const FNV_OFFSET: u32 = 0x811c_9dc5;
pub const FNV_PRIME: u32 = 0x0100_0193;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("XAL frame shorter than 16-byte header")]
    ShortHeader,
    #[error("invalid base64")]
    Base64,
    #[error("{0}")]
    Msg(String),
}

pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = FNV_OFFSET;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

pub fn mix_nonce(base: [u32; 3], checksum: u32) -> [u32; 3] {
    [base[0] ^ checksum, base[1] ^ checksum, base[2] ^ checksum]
}

fn le_u32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

pub fn encode_field(value: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec());
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(&le_u32(fnv1a32(&body)));
    out.extend_from_slice(&le_u32(body.len() as u32));
    out.extend_from_slice(&body);
    out
}

pub fn serialize_collector(fields: &[Value], checksum: u32) -> Vec<u8> {
    let mut parts = Vec::new();
    let mut mix_buf = Vec::new();
    for field in fields {
        let encoded = encode_field(field);
        mix_buf.extend_from_slice(&encoded[8..]);
        parts.extend_from_slice(&encoded);
    }
    let mix = mix_hash(&mix_buf, 0) ^ checksum;
    parts.extend_from_slice(&le_u32(mix));
    parts
}

pub fn zlib_deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("deflate write");
    enc.finish().expect("deflate finish")
}

pub fn zlib_inflate(data: &[u8]) -> Result<Vec<u8>, FrameError> {
    let mut dec = ZlibDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| FrameError::Msg(e.to_string()))?;
    Ok(out)
}

pub fn pack_inner(plain: &[u8]) -> Vec<u8> {
    let compressed = zlib_deflate(plain);
    let mut out = Vec::with_capacity(8 + compressed.len());
    out.extend_from_slice(&le_u32(fnv1a32(&compressed)));
    out.extend_from_slice(&le_u32(compressed.len() as u32));
    out.extend_from_slice(&compressed);
    out
}

pub fn unpack_inner(plain: &[u8]) -> Result<Vec<u8>, FrameError> {
    if plain.len() < 8 {
        return Err(FrameError::Msg("plaintext shorter than inner metadata".into()));
    }
    let digest = u32::from_le_bytes(plain[0..4].try_into().unwrap());
    let length = u32::from_le_bytes(plain[4..8].try_into().unwrap()) as usize;
    let blob = &plain[8..];
    if length != blob.len() {
        return Err(FrameError::Msg(format!(
            "inner length mismatch: header {length}, blob {}",
            blob.len()
        )));
    }
    if fnv1a32(blob) != digest {
        return Err(FrameError::Msg("inner FNV-1a checksum mismatch".into()));
    }
    zlib_inflate(blob)
}

#[derive(Debug, Clone)]
pub struct Record {
    pub digest: u32,
    pub length: u32,
    pub value: Value,
}

pub fn parse_records(payload: &[u8]) -> (Vec<Record>, Vec<u8>) {
    let mut records = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= payload.len() {
        let digest = u32::from_le_bytes(payload[offset..offset + 4].try_into().unwrap());
        let length = u32::from_le_bytes(payload[offset + 4..offset + 8].try_into().unwrap()) as usize;
        if offset + 8 + length > payload.len() {
            break;
        }
        let body = &payload[offset + 8..offset + 8 + length];
        if fnv1a32(body) != digest {
            break;
        }
        let value = serde_json::from_slice(body).unwrap_or(Value::String(
            String::from_utf8_lossy(body).into_owned(),
        ));
        records.push(Record {
            digest,
            length: length as u32,
            value,
        });
        offset += 8 + length;
    }
    (records, payload[offset..].to_vec())
}

#[derive(Debug)]
pub struct ParsedFrame {
    pub nonce: [u32; 3],
    pub checksum: u32,
    pub ciphertext: Vec<u8>,
    pub uncompressed: Vec<u8>,
    pub records: Vec<Record>,
    pub tail: Vec<u8>,
}

pub fn parse_base64_frame(encoded: &str) -> Result<( [u32; 3], u32, Vec<u8> ), FrameError> {
    let frame = decode_b64(encoded.trim()).ok_or(FrameError::Base64)?;
    if frame.len() < HEADER_SIZE {
        return Err(FrameError::ShortHeader);
    }
    let n0 = u32::from_le_bytes(frame[0..4].try_into().unwrap());
    let n1 = u32::from_le_bytes(frame[4..8].try_into().unwrap());
    let n2 = u32::from_le_bytes(frame[8..12].try_into().unwrap());
    let checksum = u32::from_le_bytes(frame[12..16].try_into().unwrap());
    Ok(([n0, n1, n2], checksum, frame[16..].to_vec()))
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let d = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | d as u32;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

fn encode_b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | b2 as u32;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if i + 1 < data.len() {
            out.push(T[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(T[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub fn decrypt_frame(key: &[u8; 32], encoded: &str) -> Result<ParsedFrame, FrameError> {
    let (nonce, checksum, ciphertext) = parse_base64_frame(encoded)?;
    let inner = chacha20_xor(key, nonce, &ciphertext, 0);
    let uncompressed = unpack_inner(&inner)?;
    let (records, tail) = parse_records(&uncompressed);
    Ok(ParsedFrame {
        nonce,
        checksum,
        ciphertext,
        uncompressed,
        records,
        tail,
    })
}

pub fn encrypt_frame(
    key: &[u8; 32],
    nonce_base: [u32; 3],
    fields: &[Value],
    unix_seconds: u32,
) -> String {
    let checksum = first_output(unix_seconds);
    let nonce = mix_nonce(nonce_base, checksum);
    let plain = serialize_collector(fields, checksum);
    let inner = pack_inner(&plain);
    let ciphertext = chacha20_xor(key, nonce, &inner, 0);
    let mut frame = Vec::with_capacity(16 + ciphertext.len());
    for w in nonce {
        frame.extend_from_slice(&le_u32(w));
    }
    frame.extend_from_slice(&le_u32(checksum));
    frame.extend_from_slice(&ciphertext);
    encode_b64(&frame)
}
