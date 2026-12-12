use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Multipart, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tower_http::cors::CorsLayer;

use crate::extract::extract_secrets;
use crate::frame::{decrypt_frame, encrypt_frame};
use crate::schema::{ErrorBody, GenerateRequest, GenerateResponse};

#[derive(Clone)]
pub struct AppState {
    pub sdk_path: PathBuf,
    pub uploaded_sdk: Arc<Mutex<Option<String>>>,
    pub last: Arc<Mutex<Option<Snapshot>>>,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub key_hex: String,
    pub nonce: String,
    pub checksum: String,
    pub nonce_base: String,
    pub records: Vec<Value>,
}

pub fn router(sdk_path: PathBuf) -> Router {
    Router::new()
        .route("/", get(ui))
        .route("/health", get(health))
        .route("/v1/generate", post(generate))
        .route("/v1/analyze", post(analyze))
        .layer(CorsLayer::permissive())
        .with_state(Arc::new(AppState {
            sdk_path,
            uploaded_sdk: Arc::new(Mutex::new(None)),
            last: Arc::new(Mutex::new(None)),
        }))
}

async fn health() -> &'static str {
    "ok"
}

async fn ui() -> Html<&'static str> {
    Html(include_str!("../docs/app.html"))
}

fn load_sdk(state: &AppState) -> Result<String, String> {
    if let Ok(guard) = state.uploaded_sdk.lock() {
        if let Some(s) = guard.as_ref() {
            return Ok(s.clone());
        }
    }
    std::fs::read_to_string(&state.sdk_path).map_err(|e| {
        format!(
            "no SDK uploaded and could not read {}: {e}",
            state.sdk_path.display()
        )
    })
}

async fn generate(
    State(state): State<Arc<AppState>>,
    Json(body): Json<GenerateRequest>,
) -> impl IntoResponse {
    let sdk = match load_sdk(&state) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody { error: e }),
            )
                .into_response();
        }
    };
    let secrets = match extract_secrets(&sdk) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrorBody {
                    error: format!("could not extract keys from SDK: {e}"),
                }),
            )
                .into_response();
        }
    };
    let unix = body.unix_seconds.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    });
    let records = body.records();
    let xal = encrypt_frame(&secrets.key, secrets.nonce_base, &records, unix);
    let checksum = crate::mt::first_output(unix);
    let nonce = crate::frame::mix_nonce(secrets.nonce_base, checksum);
    let nonce_hex: String = nonce.iter().map(|w| format!("{w:08x}")).collect();
    (
        StatusCode::OK,
        Json(GenerateResponse {
            xal,
            nonce: nonce_hex,
            checksum: format!("{checksum:08x}"),
            unix_seconds: unix,
            records: records.len(),
        }),
    )
        .into_response()
}

async fn analyze(State(state): State<Arc<AppState>>, mut multipart: Multipart) -> impl IntoResponse {
    let mut sdk_text = None;
    let mut xal_text = None;
    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        let bytes = match field.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return fail(
                    StatusCode::BAD_REQUEST,
                    "could not read upload",
                    &e.to_string(),
                );
            }
        };
        let text = String::from_utf8_lossy(&bytes).into_owned();
        match name.as_str() {
            "sdk" => sdk_text = Some(text),
            "xal" => xal_text = Some(text),
            _ => {}
        }
    }

    let Some(sdk) = sdk_text.filter(|s| !s.trim().is_empty()) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "missing talon_sdk.js",
            "Upload the SDK bundle as form field \"sdk\". Keys are read from that file, not from the XAL frame.",
        );
    };
    let Some(xal) = xal_text.filter(|s| !s.trim().is_empty()) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "missing xal.txt",
            "Upload the Base64 XAL frame as form field \"xal\".",
        );
    };

    let secrets = match extract_secrets(&sdk) {
        Ok(s) => s,
        Err(e) => {
            return fail(
                StatusCode::BAD_REQUEST,
                "could not fetch keys from talon_sdk.js",
                &e.to_string(),
            );
        }
    };

    if let Ok(mut g) = state.uploaded_sdk.lock() {
        *g = Some(sdk);
    }

    let parsed = match decrypt_frame(&secrets.key, xal.trim()) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "error": "could not decrypt this XAL",
                    "why": format!("{e}. Wrong SDK for this frame, truncated Base64, or not an XAL blob."),
                    "keys": {
                        "key": secrets.key_hex,
                        "nonce_base": secrets.nonce_base_hex
                    }
                })),
            )
                .into_response();
        }
    };

    let nonce: String = parsed.nonce.iter().map(|w| format!("{w:08x}")).collect();
    let checksum = format!("{:08x}", parsed.checksum);
    let values: Vec<Value> = parsed.records.iter().map(|r| r.value.clone()).collect();

    let mut changes: Vec<String> = Vec::new();
    let mut only_keys = false;
    let prev = state.last.lock().ok().and_then(|g| g.clone());
    if let Some(prev) = prev {
        if prev.key_hex != secrets.key_hex {
            changes.push(format!(
                "ChaCha20 key changed: {} → {}",
                prev.key_hex, secrets.key_hex
            ));
        }
        if prev.nonce_base != secrets.nonce_base_hex {
            changes.push(format!(
                "Nonce base changed: {} → {}",
                prev.nonce_base, secrets.nonce_base_hex
            ));
        }
        if prev.nonce != nonce {
            changes.push(format!("Frame nonce changed: {} → {}", prev.nonce, nonce));
        }
        if prev.checksum != checksum {
            changes.push(format!(
                "MT19937 checksum changed: {} → {}",
                prev.checksum, checksum
            ));
        }
        if prev.records.len() != values.len() {
            changes.push(format!(
                "Record count changed: {} → {}",
                prev.records.len(),
                values.len()
            ));
        } else {
            for (i, (a, b)) in prev.records.iter().zip(values.iter()).enumerate() {
                if a != b {
                    changes.push(format!("Collector record {i} payload changed"));
                }
            }
        }
        let payload_same = prev.records == values;
        let key_or_nonce = prev.key_hex != secrets.key_hex
            || prev.nonce != nonce
            || prev.checksum != checksum
            || prev.nonce_base != secrets.nonce_base_hex;
        only_keys = payload_same && key_or_nonce;
        if changes.is_empty() {
            changes.push("Nothing changed versus the last upload.".into());
        }
    } else {
        changes.push("First upload this session. No previous pair to compare.".into());
    }

    if let Ok(mut g) = state.last.lock() {
        *g = Some(Snapshot {
            key_hex: secrets.key_hex.clone(),
            nonce: nonce.clone(),
            checksum: checksum.clone(),
            nonce_base: secrets.nonce_base_hex.clone(),
            records: values.clone(),
        });
    }

    let summaries: Vec<Value> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            json!({
                "index": i,
                "kind": value_kind(v),
                "keys": object_keys(v),
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "shuffle": false,
            "shuffle_note": "The SDK does not permute records or JSON keys. mixProbe is a 32-bit checksum. ChaCha20 XORs the zlib blob.",
            "keys": {
                "key": secrets.key_hex,
                "nonce": nonce,
                "nonce_words": parsed.nonce.iter().map(|w| format!("{w:08x}")).collect::<Vec<_>>(),
                "nonce_base": secrets.nonce_base_hex,
                "checksum": checksum
            },
            "records": values.len(),
            "record_summaries": summaries,
            "only_keys_changed": only_keys,
            "report": changes,
            "payload": values
        })),
    )
        .into_response()
}

fn fail(status: StatusCode, error: &str, why: &str) -> axum::response::Response {
    (
        status,
        Json(json!({
            "ok": false,
            "error": error,
            "why": why
        })),
    )
        .into_response()
}

fn value_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn object_keys(v: &Value) -> Vec<String> {
    match v {
        Value::Object(m) => m.keys().cloned().collect(),
        _ => Vec::new(),
    }
}
