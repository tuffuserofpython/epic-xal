use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use xal::extract::extract_secrets;
use xal::frame::{decrypt_frame, encrypt_frame};
use xal::schema::GenerateRequest;

#[derive(Parser)]
#[command(name = "xal", about = "Talon XAL extract, decrypt, generate, API")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Pull ChaCha20 key + nonce base from a Talon SDK bundle
    Extract {
        #[arg(long, default_value = "samples/talon_sdk.js")]
        sdk: PathBuf,
        #[arg(long, default_value = "out/keys.json")]
        out: PathBuf,
    },
    /// Decrypt an XAL frame to decoded.json
    Decrypt {
        #[arg(long, default_value = "samples/talon_sdk.js")]
        sdk: PathBuf,
        #[arg(long, default_value = "samples/xal.txt")]
        input: PathBuf,
        #[arg(long, default_value = "out/decoded.json")]
        out: PathBuf,
    },
    /// Pack collector fields into an XAL frame
    Generate {
        #[arg(long, default_value = "samples/talon_sdk.js")]
        sdk: PathBuf,
        /// JSON object matching POST /v1/generate, or a 15-element array
        #[arg(long)]
        payload: Option<PathBuf>,
        #[arg(long, default_value = "out/xal.generated.txt")]
        out: PathBuf,
        #[arg(long)]
        unix: Option<u32>,
    },
    /// HTTP generate API
    Serve {
        #[arg(long, default_value = "samples/talon_sdk.js")]
        sdk: PathBuf,
        #[arg(long, default_value = "127.0.0.1:3000")]
        bind: String,
    },
}

fn unix_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

fn default_request(unix: u32) -> GenerateRequest {
    let ts = chrono::DateTime::<chrono::Utc>::from_timestamp(unix as i64, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%S.000Z").to_string())
        .unwrap_or_else(|| unix.to_string());
    serde_json::from_value(json!({
        "events": {
            "mousemove": [{"t": 100, "x": 10, "y": 10}],
            "mousedown": [], "mouseup": [], "wheel": [],
            "touchstart": [], "touchend": [], "touchmove": [],
            "scroll": [], "keydown": [], "keyup": [], "resize": [], "paste": []
        },
        "environment": {
            "location": {"origin": "https://example.invalid", "pathname": "/"},
            "history": {"length": 1},
            "screen": {"width": 1920, "height": 1080, "colorDepth": 24},
            "performance": {"timeOrigin": unix as f64 * 1000.0},
            "device_pixel_ratio": 1,
            "dark_mode": false,
            "chrome": true,
            "property_list": []
        },
        "probe_true": true,
        "timestamp": ts,
        "probe_false": false,
        "navigator": {
            "user_agent": "xal-toolkit/1.0",
            "platform": "Win32",
            "language": "en-US",
            "languages": ["en-US"],
            "hardware_concurrency": 8,
            "device_memory": 8,
            "product": "Gecko",
            "product_sub": "20030107",
            "vendor": "",
            "vendor_sub": "",
            "webdriver": false,
            "max_touch_points": 0,
            "cookie_enabled": true,
            "property_list": [],
            "connection_rtt": 50
        },
        "document": {"title": "xal-toolkit", "referrer": ""},
        "sd_recurse": {"sd_recurse": false},
        "session_metric": 51,
        "visitor": {"version": "local", "visitor_id": "dev", "confidence": 0, "hashes": []},
        "canvas": {"canvas_fingerprint": "0", "parameters": {}},
        "canvas_hash": "00000000000000",
        "reserved": null,
        "timezone": {"timezone_offset": 0, "format": "ISO"},
        "caller_stack_trace": {"caller_stack_trace": "xal generate"},
        "unix_seconds": unix
    }))
    .expect("default payload")
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Extract { sdk, out } => {
            let src = std::fs::read_to_string(&sdk).expect("sdk");
            let secrets = extract_secrets(&src).expect("extract");
            let json = serde_json::json!({
                "key": secrets.key_hex,
                "nonce_base": secrets.nonce_base_hex,
                "nonce_base_words": secrets.nonce_base_words,
                "note": "ChaCha20-256 key is 32 bytes. Nonce is 12 bytes = nonce_base XOR MT19937(floor(unix)). Extractor scans the bundle; it does not hardcode this snapshot's literals."
            });
            std::fs::write(&out, serde_json::to_string_pretty(&json).unwrap() + "\n").unwrap();
            println!("{}", secrets.key_hex);
            println!("wrote {}", out.display());
        }
        Cmd::Decrypt { sdk, input, out } => {
            let src = std::fs::read_to_string(&sdk).expect("sdk");
            let secrets = extract_secrets(&src).expect("extract");
            let encoded = std::fs::read_to_string(&input).expect("xal");
            let parsed = decrypt_frame(&secrets.key, &encoded).expect("decrypt");
            let values: Vec<Value> = parsed.records.iter().map(|r| r.value.clone()).collect();
            let nonce: String = parsed.nonce.iter().map(|w| format!("{w:08x}")).collect();
            let body = serde_json::json!({
                "nonce": nonce,
                "nonce_words": parsed.nonce.iter().map(|w| format!("{w:08x}")).collect::<Vec<_>>(),
                "checksum": format!("{:08x}", parsed.checksum),
                "records": values
            });
            std::fs::write(&out, serde_json::to_string_pretty(&body).unwrap() + "\n").unwrap();
            println!("wrote {} ({} records)", out.display(), parsed.records.len());
        }
        Cmd::Generate { sdk, payload, out, unix } => {
            let src = std::fs::read_to_string(&sdk).expect("sdk");
            let secrets = extract_secrets(&src).expect("extract");
            let unix = unix.unwrap_or_else(unix_now);
            let records = if let Some(path) = payload {
                let raw: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
                if let Some(arr) = raw.as_array() {
                    arr.clone()
                } else {
                    serde_json::from_value::<GenerateRequest>(raw)
                        .expect("payload")
                        .records()
                }
            } else {
                default_request(unix).records()
            };
            let xal = encrypt_frame(&secrets.key, secrets.nonce_base, &records, unix);
            std::fs::write(&out, &xal).unwrap();
            println!("{xal}");
        }
        Cmd::Serve { sdk, bind } => {
            tracing_subscriber::fmt()
                .with_env_filter("info")
                .init();
            let app = xal::api::router(sdk);
            let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
            eprintln!("XAL UI http://{bind}/  (XAL + Docs tabs)");
            axum::serve(listener, app).await.expect("serve");
        }
    }
}
