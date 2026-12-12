# XAL toolkit

Rust CLI and optional local UI for Talon `xal` frames.

```
samples/     SDK snapshot + sample frame
src/         CLI, crypto, extractor, HTTP
generated/   mixProbe checksum circuit (not a shuffle)
docs/        UI HTML
out/         extract / decrypt / generate output
```

Do not start the UI unless you want it. Pick the bind address yourself.

```bash
cargo build --release
./target/release/xal extract
./target/release/xal decrypt
./target/release/xal generate
./target/release/xal serve --bind 127.0.0.1:3000
```

## Web UI

`xal serve --bind HOST:PORT` then open that origin.

**XAL** tab: upload `talon_sdk.js` **and** `xal.txt`. Keys are parsed from the SDK. The frame is decrypted with those keys. The report diffs this pair against the last upload (payload vs keys-only, or why it failed).

**Docs** tab: format and generate field list.

`POST /v1/analyze` is `multipart/form-data` with fields `sdk` and `xal`.

## Shuffle

No record shuffle. mixProbe is a 32-bit checksum (`generated/mix.rs`). ChaCha20 XOR encrypts the zlib blob. After decrypt, JSON is in packer order.

## CLI defaults

| Command | Reads | Writes |
| --- | --- | --- |
| `extract` | `samples/talon_sdk.js` | `out/keys.json` |
| `decrypt` | SDK + `samples/xal.txt` | `out/decoded.json` |
| `generate` | SDK | `out/xal.generated.txt` |
| `serve` | SDK fallback if nothing uploaded | HTTP |

Extractor scans the bundle for ChaCha constants `0x61707865`, the nearby 32-byte key array, and the 3-word nonce base.

## Generate API

`POST /v1/generate` JSON (after an SDK upload, or using `--sdk`). Required fields: `events`, `environment`, `probe_true`, `timestamp`, `probe_false`, `navigator`, `document`, `sd_recurse`, `session_metric`, `visitor`, `canvas`, `canvas_hash`, `reserved`, `timezone`, `caller_stack_trace`. Optional `unix_seconds`.
