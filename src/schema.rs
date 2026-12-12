use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PointerEvents {
    pub mousemove: Vec<Value>,
    pub mousedown: Vec<Value>,
    pub mouseup: Vec<Value>,
    pub wheel: Vec<Value>,
    pub touchstart: Vec<Value>,
    pub touchend: Vec<Value>,
    pub touchmove: Vec<Value>,
    pub scroll: Vec<Value>,
    pub keydown: Vec<Value>,
    pub keyup: Vec<Value>,
    pub resize: Vec<Value>,
    pub paste: Vec<Value>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct PageEnvironment {
    pub location: Value,
    pub history: Value,
    pub screen: Value,
    pub performance: Value,
    pub device_pixel_ratio: Value,
    pub dark_mode: Value,
    pub chrome: Value,
    pub property_list: Value,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct NavigatorInfo {
    pub user_agent: Value,
    pub platform: Value,
    pub language: Value,
    pub languages: Value,
    pub hardware_concurrency: Value,
    pub device_memory: Value,
    pub product: Value,
    pub product_sub: Value,
    pub vendor: Value,
    pub vendor_sub: Value,
    pub webdriver: Value,
    pub max_touch_points: Value,
    pub cookie_enabled: Value,
    pub property_list: Value,
    pub connection_rtt: Value,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct DocumentInfo {
    pub title: Value,
    pub referrer: Value,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct SdRecurse {
    pub sd_recurse: Value,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Visitor {
    pub version: Value,
    pub visitor_id: Value,
    pub confidence: Value,
    pub hashes: Value,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Canvas {
    pub canvas_fingerprint: Value,
    pub parameters: Value,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct Timezone {
    pub timezone_offset: Value,
    pub format: Value,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CallerStack {
    pub caller_stack_trace: Value,
}

/// All 15 collector records Talon packs, in packer order.
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct GenerateRequest {
    pub events: PointerEvents,
    pub environment: PageEnvironment,
    pub probe_true: bool,
    pub timestamp: String,
    pub probe_false: bool,
    pub navigator: NavigatorInfo,
    pub document: DocumentInfo,
    pub sd_recurse: SdRecurse,
    pub session_metric: i64,
    pub visitor: Visitor,
    pub canvas: Canvas,
    pub canvas_hash: String,
    #[serde(default, deserialize_with = "null_or_value")]
    pub reserved: Option<Value>,
    pub timezone: Timezone,
    pub caller_stack_trace: CallerStack,
    /// Optional unix seconds. Default: now.
    #[serde(default)]
    pub unix_seconds: Option<u32>,
}

fn null_or_value<'de, D>(de: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = Option::<Value>::deserialize(de)?;
    Ok(v)
}

impl GenerateRequest {
    pub fn records(&self) -> Vec<Value> {
        vec![
            serde_json::to_value(&self.events).unwrap(),
            serde_json::to_value(&self.environment).unwrap(),
            json!(self.probe_true),
            json!(self.timestamp),
            json!(self.probe_false),
            serde_json::to_value(&self.navigator).unwrap(),
            serde_json::to_value(&self.document).unwrap(),
            serde_json::to_value(&self.sd_recurse).unwrap(),
            json!(self.session_metric),
            serde_json::to_value(&self.visitor).unwrap(),
            serde_json::to_value(&self.canvas).unwrap(),
            json!(self.canvas_hash),
            self.reserved.clone().unwrap_or(Value::Null),
            serde_json::to_value(&self.timezone).unwrap(),
            serde_json::to_value(&self.caller_stack_trace).unwrap(),
        ]
    }
}

#[derive(Debug, Serialize)]
pub struct GenerateResponse {
    pub xal: String,
    pub nonce: String,
    pub checksum: String,
    pub unix_seconds: u32,
    pub records: usize,
}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub error: String,
}
