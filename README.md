# epic-xal

<p align="center">
  <img src="https://img.shields.io/badge/epic--xal-Talon%20XAL%20toolkit-111827?style=for-the-badge" alt="epic-xal" />
</p>

<p align="center">
  <a href="https://github.com/tuffuserofpython/epic-xal"><img src="https://img.shields.io/github/stars/tuffuserofpython/epic-xal?style=flat-square&logo=github" alt="stars" /></a>
  <a href="https://github.com/tuffuserofpython/epic-xal/issues"><img src="https://img.shields.io/github/issues/tuffuserofpython/epic-xal?style=flat-square" alt="issues" /></a>
  <img src="https://img.shields.io/badge/Rust-1.70%2B-dea584?style=flat-square&logo=rust&logoColor=black" alt="Rust" />
  <img src="https://img.shields.io/badge/CLI-extract%20%7C%20decrypt%20%7C%20generate%20%7C%20serve-2088FF?style=flat-square&logo=gnubash&logoColor=white" alt="CLI" />
  <img src="https://img.shields.io/badge/cipher-ChaCha20--256%20IETF-1f6feb?style=flat-square" alt="ChaCha20" />
  <img src="https://img.shields.io/badge/nonce-96--bit%20XOR%20MT19937-a371f7?style=flat-square" alt="nonce" />
  <img src="https://img.shields.io/badge/MAC-none%20(FNV--1a%20%2B%20mixProbe)-red?style=flat-square" alt="MAC" />
  <img src="https://img.shields.io/badge/shuffle-none-3dd68c?style=flat-square" alt="shuffle" />
  <img src="https://img.shields.io/badge/UI-upload%20SDK%20%2B%20XAL-6ea8ff?style=flat-square" alt="UI" />
</p>

Rust toolkit for **Talon / Epic XAL** collector frames: extract keys from `talon_sdk.js`, decrypt `xal.txt`, generate a new frame, and (optional) run a local two-tab UI.

The UI does **not** start unless you run `xal serve --bind HOST:PORT`.

---

## Table of contents

- [What this is](#what-this-is)
- [Quick start](#quick-start)
- [Repository layout](#repository-layout)
- [Findings](#findings)
- [XAL pipeline](#xal-pipeline)
- [Frame layout](#frame-layout)
- [Keys and nonce](#keys-and-nonce)
- [Shuffle (there isn’t one)](#shuffle-there-isnt-one)
- [mixProbe / the 230 KB file](#mixprobe--the-230-kb-file)
- [CLI](#cli)
- [Web UI](#web-ui)
- [HTTP API](#http-api)
- [Generate payload](#generate-payload)
- [Sample snapshot](#sample-snapshot)
- [Extractor (version-flexible)](#extractor-version-flexible)

---

## What this is

Talon packs browser telemetry (pointer events, navigator, canvas, stack, …) into a Base64 blob named **`xal`**. This repo reimplements that packer path in Rust:

| Piece | Role |
| --- | --- |
| IETF **ChaCha20-256** | Stream cipher, 96-bit nonce, counter 0, 20 rounds |
| **MT19937** | First output of `floor(unix_seconds)` mixed into the nonce |
| **FNV-1a-32** | Unkeyed checksum on each JSON record and on zlib |
| **mixProbe** | 32-bit fold over JSON bytes → 4-byte tail |
| **zlib** | DEFLATE with zlib wrapper (`78 9c` on the sample) |

No Poly1305 / HMAC. Integrity is FNV + mixProbe only.

---

## Quick start

```bash
git clone https://github.com/tuffuserofpython/epic-xal.git
cd epic-xal
cargo build --release
```

```bash
./target/release/xal extract
./target/release/xal decrypt
./target/release/xal generate
./target/release/xal serve --bind 127.0.0.1:3000   # optional UI
```

Windows:

```powershell
.\target\release\xal.exe extract
.\target\release\xal.exe decrypt
.\target\release\xal.exe serve --bind 127.0.0.1:3000
```

---

## Repository layout

```
epic-xal/
├── src/                 # Rust (this is the app)
│   ├── main.rs          # CLI: extract, decrypt, generate, serve
│   ├── lib.rs
│   ├── chacha.rs        # IETF ChaCha20
│   ├── mt.rs            # MT19937
│   ├── extract.rs       # dynamic key + nonce-base scan
│   ├── frame.rs         # pack / unpack / Base64
│   ├── schema.rs        # 15 collector fields
│   ├── api.rs           # HTTP UI + /v1/analyze + /v1/generate
│   └── mix.rs           # includes generated mixProbe
├── generated/mix.rs     # bit-sliced 32-bit checksum from the SDK
├── samples/
│   ├── talon_sdk.js     # SDK snapshot (input, not app code)
│   └── xal.txt          # sample Base64 frame
├── docs/app.html        # XAL tab + Docs tab
├── out/                 # CLI output (gitignored except .gitkeep)
├── Cargo.toml
└── README.md
```

---

## Findings

| Question | Answer |
| --- | --- |
| What is `xal.txt`? | One standard Base64 string. This sample decodes to **5,040** bytes. |
| Cipher? | IETF ChaCha20, **256-bit key**, **96-bit nonce**, 32-bit counter starting at **0**. |
| Where is the key? | 32-byte literal in the browser bundle. Extractor finds it next to ChaCha constants `expand 32-byte k` (`0x61707865`). |
| Nonce? | Three baked uint32s **XOR** the first MT19937 output from `Math.floor(Date.now() / 1000)`. Same second ⇒ same nonce/checksum. |
| Shuffle? | **No.** Records stay in `field()` order. JSON keys stay insertion order. |
| Auth tag? | None. FNV-1a-32 + mixProbe tail. Server checks unverified. |

---

## XAL pipeline

```mermaid
flowchart TD
  A[15 collector JSON records] --> B["each: u32le FNV-1a + u32le len + utf8 json"]
  B --> C["append u32le mix_hash XOR MT19937"]
  C --> D[zlib DEFLATE]
  D --> E["u32le FNV-1a + u32le len + zlib"]
  E --> F[ChaCha20 XOR bundled key + mixed nonce]
  F --> G["header: n0 n1 n2 checksum"]
  G --> H[Base64 = xal]
```

Decrypt is the reverse: Base64 → header → ChaCha20 → inflate → parse `{fnv,len,json}*` → leftover 4-byte tail.

---

## Frame layout

**Wire (after Base64 decode)**

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | nonce word 0 (LE) |
| 4 | 4 | nonce word 1 (LE) |
| 8 | 4 | nonce word 2 (LE) |
| 12 | 4 | checksum = first `MT19937(seed)` |
| 16 | rest | ChaCha20 ciphertext |

**Inner plaintext (after ChaCha20)**

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | FNV-1a-32 of zlib blob |
| 4 | 4 | zlib length |
| 8 | rest | zlib (`78 9c` on this sample) |

**Uncompressed collector stream**

Repeating records: `u32le(fnv) || u32le(len) || json_bytes`, then a 4-byte mix tail.

This sample inflates to **15 records** (pointer events, environment, flags, timestamp, navigator, document, canvas, timezone, stack, …).

---

## Keys and nonce

ChaCha20-256 keys are **32 bytes** (64 hex chars). That length is the cipher, not a mistake.

```
nonce[i]  = nonce_base[i] XOR checksum     // i = 0,1,2
checksum  = MT19937(floor(unix_seconds)).next()
```

This snapshot:

| | hex |
| --- | --- |
| Key | `50ec94dcfee2fab7d950daa5e2690708ee39f340dbba6fa647daa217d660204a` |
| Nonce base | `5ab7df00` `66f247cc` `f3d94570` |
| Sample seed | `1797092187` (`2026-12-12T16:16:27Z`) |
| Sample checksum | `3713c437` |
| Sample nonce | `6da41b37` `51e183fb` `c4ca8147` |

`xal extract` writes `out/keys.json` by **scanning** the SDK, not by hardcoding those literals.

---

## Shuffle (there isn’t one)

| Stage | Order |
| --- | --- |
| `field()` | Append in call order |
| `JSON.stringify` | Insertion order |
| mixProbe | Checksum only — **does not write or reorder** the buffer |
| zlib | Compresses the same byte stream |
| ChaCha20 | XOR keystream (looks random; reversible with the key) |

Ciphertext looking “scrambled” is encryption + compression. After decrypt, JSON is the original sequence.

---

## mixProbe / the 230 KB file

[`generated/mix.rs`](generated/mix.rs) is Talon’s `_0x5a68fe` as a native 32-bit circuit:

- Empty input → `0x034AF9D3`
- Loops every byte’s bits + seed
- Output is **one u32**, XOR’d with the MT checksum for the 4-byte tail

**Generate** needs it so the tail matches the SDK. **Decrypt** ignores it. It is large because the SDK bit-sliced a small hash, not because it permutes payload.

---

## CLI

| Command | Default input | Default output |
| --- | --- | --- |
| `xal extract [--sdk] [--out]` | `samples/talon_sdk.js` | `out/keys.json` |
| `xal decrypt [--sdk] [--input] [--out]` | SDK + `samples/xal.txt` | `out/decoded.json` |
| `xal generate [--sdk] [--payload] [--unix] [--out]` | SDK | `out/xal.generated.txt` |
| `xal serve [--sdk] [--bind]` | SDK fallback | HTTP (you choose the port) |

`generate --payload` accepts either the named JSON object below or a raw 15-element array.

---

## Web UI

Start it yourself:

```bash
./target/release/xal serve --bind 127.0.0.1:3000
```

Then open that origin.

| Tab | What you do |
| --- | --- |
| **XAL** | Upload **`talon_sdk.js` and `xal.txt`**. Keys are parsed from the SDK. The frame is decrypted. A report diffs this pair vs the last upload (payload change vs keys/nonce only, or why fetch failed). |
| **Docs** | Format, fields, API. |

Both files are required. Missing SDK, missing XAL, bad Base64, or a key that does not match the frame returns an error plus **why**.

---

## HTTP API

### `POST /v1/analyze`

`multipart/form-data`

| Field | File |
| --- | --- |
| `sdk` | `talon_sdk.js` |
| `xal` | `xal.txt` (Base64) |

```bash
curl -s HOST:PORT/v1/analyze \
  -F sdk=@samples/talon_sdk.js \
  -F xal=@samples/xal.txt
```

Success includes `keys`, `report[]`, `only_keys_changed`, `record_summaries`, `payload`.

### `POST /v1/generate`

`Content-Type: application/json` — body in [Generate payload](#generate-payload).

Uses the last uploaded SDK, or `--sdk` from `serve`.

```bash
curl -s HOST:PORT/v1/generate \
  -H "content-type: application/json" \
  -d @payload.json
```

Response:

```json
{
  "xal": "…base64…",
  "nonce": "6da41b3751e183fbc4ca8147",
  "checksum": "3713c437",
  "unix_seconds": 1797092187,
  "records": 15
}
```

### Other

| Method | Path |
| --- | --- |
| `GET` | `/` UI |
| `GET` | `/health` |

---

## Generate payload

All fields except `unix_seconds` / `reserved` are required. Packer order is fixed.

| # | JSON key | Type |
| ---: | --- | --- |
| 0 | `events` | `mousemove`, `mousedown`, `mouseup`, `wheel`, `touchstart`, `touchend`, `touchmove`, `scroll`, `keydown`, `keyup`, `resize`, `paste` (arrays) |
| 1 | `environment` | `location`, `history`, `screen`, `performance`, `device_pixel_ratio`, `dark_mode`, `chrome`, `property_list` |
| 2 | `probe_true` | bool |
| 3 | `timestamp` | ISO-8601 string |
| 4 | `probe_false` | bool |
| 5 | `navigator` | `user_agent`, `platform`, `language`, `languages`, `hardware_concurrency`, `device_memory`, `product`, `product_sub`, `vendor`, `vendor_sub`, `webdriver`, `max_touch_points`, `cookie_enabled`, `property_list`, `connection_rtt` |
| 6 | `document` | `title`, `referrer` |
| 7 | `sd_recurse` | `{ "sd_recurse": … }` |
| 8 | `session_metric` | number (sample `51`) |
| 9 | `visitor` | `version`, `visitor_id`, `confidence`, `hashes` |
| 10 | `canvas` | `canvas_fingerprint`, `parameters` |
| 11 | `canvas_hash` | string |
| 12 | `reserved` | `null` or any JSON |
| 13 | `timezone` | `timezone_offset`, `format` |
| 14 | `caller_stack_trace` | `{ "caller_stack_trace": "…" }` |
| — | `unix_seconds` | optional u32 nonce seed |

JSON object key order is preserved (`serde_json` `preserve_order`) so generated bytes follow insertion order like the browser `JSON.stringify`.

---

## Sample snapshot

| File | Size | SHA-256 |
| --- | ---: | --- |
| [`samples/talon_sdk.js`](samples/talon_sdk.js) | 678,189 bytes | `27c92f2174e7cbfdf36aa665ee83c73108164bce9bfd98b4162d803e09e675ac` |
| `samples/xal.txt` decoded | 5,040 bytes | `ebceb39689f0c99b50b0175c1b5554cad3b125bebf1beab6aa8a090d87da6849` |
| encoded | 6,720 chars | Base64 of the frame |

SDK is a one-line bundle (fingerprinting, TLSH/MD5 canvas, hCaptcha, `window.talon`). The sample `xal` matches this packer.

---

## Extractor (version-flexible)

[`src/extract.rs`](src/extract.rs) does **not** hardcode this snapshot’s key.

1. Find ChaCha constants `0x61707865`
2. Take the last 32-byte `Array(...)([0x.., …])` in a window around that site
3. Take a nearby `return Array(...)([a, b, c])` as nonce base (signed hex allowed, e.g. `-0xc26ba90`)

If a new Talon build keeps that layout, `extract` / UI analyze still work. If they move the cipher, the scan fails with an explicit error instead of a silent wrong key.
