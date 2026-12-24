//! U1b rpc-helper policy core.
//!
//! Invariants (DESIGN2 B3, v1 I1/I2):
//! - Only `AllowedRequest` variants can be constructed from stdin JSON.
//!   There is no generic/passthrough request, no raw property map, and no
//!   way to name clipboard/rdpdr/rail/now/gw-forward/cert-trust operations:
//!   unknown `op` values fail deserialization/validation.
//! - Connect properties are built from a fixed template in this file.
//!   Caller supplies only validated target identity fields; redirection
//!   properties are hard-off and cert pin is mandatory.
//! - Screenshot bytes return over stdout pipe (framed), never to a file path
//!   supplied by the caller. Typed text arrives on stdin, never argv.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;

pub const MAX_COORD: u32 = 8192;
pub const MAX_TYPE_CHARS: usize = 4096;
pub const MAX_WAIT_MS: u64 = 60_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    UnknownOp(String),
    BadField(&'static str),
    ForbiddenKey(String),
}
impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Never echo caller text beyond a bounded op name; typed text and
            // secrets must not reach logs via error messages.
            Self::UnknownOp(_) => write!(f, "unknown op"),
            Self::BadField(n) => write!(f, "bad field: {n}"),
            Self::ForbiddenKey(_) => write!(f, "forbidden key"),
        }
    }
}
impl std::error::Error for PolicyError {}

fn coord(v: u32) -> Result<u32, PolicyError> {
    if v > MAX_COORD { Err(PolicyError::BadField("coordinate")) } else { Ok(v) }
}
fn clean(s: &str, field: &'static str, max: usize) -> Result<String, PolicyError> {
    if s.is_empty() || s.len() > max || s.chars().any(|c| c.is_control() || c == ';' || c == ':') {
        return Err(PolicyError::BadField(field));
    }
    Ok(s.to_owned())
}

/// Validated connect identity. No password field exists here by design:
/// credentials live in the daemon overlay owned by deskgw (DESIGN2 B1/I3).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectParams {
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub domain: String,
    /// SHA-256 cert fingerprint, 64 lowercase hex. Mandatory pin.
    pub cert_sha256: String,
    pub width: u32,
    pub height: u32,
}

impl ConnectParams {
    pub fn validate(self) -> Result<Self, PolicyError> {
        clean(&self.host, "host", 253)?;
        clean(&self.username, "username", 128)?;
        if !self.domain.is_empty() { clean(&self.domain, "domain", 128)?; }
        if self.port == 0 { return Err(PolicyError::BadField("port")); }
        if self.cert_sha256.len() != 64
            || !self.cert_sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(PolicyError::BadField("cert_sha256"));
        }
        if !(320..=MAX_COORD).contains(&self.width) || !(240..=MAX_COORD).contains(&self.height) {
            return Err(PolicyError::BadField("desktop size"));
        }
        Ok(self)
    }

    /// Fixed positive property template. This is the ONLY property set the
    /// helper can emit; there is no caller-supplied property map.
    pub fn properties(&self) -> BTreeMap<&'static str, String> {
        let mut p = BTreeMap::new();
        p.insert("full address", format!("{}:{}", self.host, self.port));
        p.insert("username", self.username.clone());
        if !self.domain.is_empty() { p.insert("domain", self.domain.clone()); }
        p.insert("desktopwidth", self.width.to_string());
        p.insert("desktopheight", self.height.to_string());
        p.insert("redirectclipboard", "0".into());
        p.insert("ironrdp_rdpdr", "0".into());
        p.insert("redirectdrives", "0".into());
        p.insert("redirectprinters", "0".into());
        p.insert("redirectsmartcards", "0".into());
        p.insert("audiomode", "2".into()); // no audio
        p.insert("ironrdp_cert_sha256", self.cert_sha256.clone());
        p
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Button { Left, Right, Middle }

/// The complete constructible request set. Adding a variant is a design
/// change requiring review (U8); forbidden upstream ops have no variant.
#[derive(Debug, Clone, PartialEq)]
pub enum AllowedRequest {
    Connect(ConnectParams),
    Disconnect,
    Status,
    Screenshot,
    Move { x: u32, y: u32 },
    Click { x: u32, y: u32, button: Button, count: u8 },
    Drag { x1: u32, y1: u32, x2: u32, y2: u32 },
    Scroll { x: u32, y: u32, dx: i32, dy: i32 },
    Type { text: String },
    Key { chord: String },
    WaitFrame { timeout_ms: u64 },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    op: String,
    #[serde(default)] connect: Option<ConnectParams>,
    #[serde(default)] x: Option<u32>,
    #[serde(default)] y: Option<u32>,
    #[serde(default)] x2: Option<u32>,
    #[serde(default)] y2: Option<u32>,
    #[serde(default)] button: Option<Button>,
    #[serde(default)] count: Option<u8>,
    #[serde(default)] dx: Option<i32>,
    #[serde(default)] dy: Option<i32>,
    #[serde(default)] text: Option<String>,
    #[serde(default)] chord: Option<String>,
    #[serde(default)] timeout_ms: Option<u64>,
}

const ALLOWED_KEYS: &[&str] = &[
    "ctrl", "alt", "shift", "enter", "esc", "tab", "space", "backspace",
    "delete", "home", "end", "pageup", "pagedown", "up", "down", "left", "right",
];

fn validate_chord(chord: &str) -> Result<String, PolicyError> {
    let parts: Vec<&str> = chord.split('+').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(PolicyError::ForbiddenKey(chord.into()));
    }
    for p in &parts {
        let ok = ALLOWED_KEYS.contains(p)
            || (p.len() == 1 && p.bytes().all(|b| b.is_ascii_alphanumeric()));
        // win/meta/super deliberately absent: no Start/Run shortcuts.
        if !ok { return Err(PolicyError::ForbiddenKey((*p).into())); }
    }
    Ok(chord.to_owned())
}

/// Parse one stdin JSON line into an allowed request. Unknown ops, unknown
/// fields, and forbidden keys are errors; nothing is passed through raw.
pub fn parse_request(line: &str) -> Result<AllowedRequest, PolicyError> {
    let r: Raw = serde_json::from_str(line).map_err(|_| PolicyError::BadField("json"))?;
    let need = |v: Option<u32>| v.ok_or(PolicyError::BadField("missing coordinate")).and_then(coord);
    Ok(match r.op.as_str() {
        "connect" => AllowedRequest::Connect(
            r.connect.ok_or(PolicyError::BadField("connect"))?.validate()?,
        ),
        "disconnect" => AllowedRequest::Disconnect,
        "status" => AllowedRequest::Status,
        "screenshot" => AllowedRequest::Screenshot,
        "move" => AllowedRequest::Move { x: need(r.x)?, y: need(r.y)? },
        "click" => {
            let count = r.count.unwrap_or(1);
            if !(1..=3).contains(&count) { return Err(PolicyError::BadField("count")); }
            AllowedRequest::Click {
                x: need(r.x)?, y: need(r.y)?,
                button: r.button.unwrap_or(Button::Left), count,
            }
        }
        "drag" => AllowedRequest::Drag {
            x1: need(r.x)?, y1: need(r.y)?, x2: need(r.x2)?, y2: need(r.y2)?,
        },
        "scroll" => {
            let (dx, dy) = (r.dx.unwrap_or(0), r.dy.unwrap_or(0));
            if dx.abs() > 10_000 || dy.abs() > 10_000 {
                return Err(PolicyError::BadField("scroll delta"));
            }
            AllowedRequest::Scroll { x: need(r.x)?, y: need(r.y)?, dx, dy }
        }
        "type" => {
            let text = r.text.ok_or(PolicyError::BadField("text"))?;
            if text.chars().count() > MAX_TYPE_CHARS
                || text.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(PolicyError::BadField("text"));
            }
            AllowedRequest::Type { text }
        }
        "key" => AllowedRequest::Key {
            chord: validate_chord(&r.chord.ok_or(PolicyError::BadField("chord"))?)?,
        },
        "wait-frame" => {
            let t = r.timeout_ms.ok_or(PolicyError::BadField("timeout_ms"))?;
            if t > MAX_WAIT_MS { return Err(PolicyError::BadField("timeout_ms")); }
            AllowedRequest::WaitFrame { timeout_ms: t }
        }
        other => return Err(PolicyError::UnknownOp(other.into())),
    })
}

/// Transport boundary. Real impl (feature `ironrdp`) maps AllowedRequest to
/// ironrdp_rpc::ipc::Request and calls transport::send_request; screenshot
/// PNG bytes come back in Response and are framed to stdout by main.
/// Mapping is intentionally not guessed here: exact 0.4.0 variant shapes
/// are verified in U0 before enabling the feature (see README).
pub trait Transport {
    fn send(&mut self, req: &AllowedRequest) -> Result<Response, String>;
}

#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    Ok,
    Status(String),
    ScreenshotPng(Vec<u8>),
    Frame(u64),
}

/// Mock transport for tests/U0 harness development. Records requests.
/// Gated so a deployed binary cannot return fake success.
#[cfg(any(test, feature = "mock"))]
#[derive(Default)]
pub struct MockTransport {
    pub seen: Vec<AllowedRequest>,
}
#[cfg(any(test, feature = "mock"))]
impl Transport for MockTransport {
    fn send(&mut self, req: &AllowedRequest) -> Result<Response, String> {
        self.seen.push(req.clone());
        Ok(match req {
            AllowedRequest::Screenshot => {
                Response::ScreenshotPng(b"\x89PNG\r\n\x1a\nmock".to_vec())
            }
            AllowedRequest::Status => Response::Status("mock".into()),
            AllowedRequest::WaitFrame { .. } => Response::Frame(1),
            _ => Response::Ok,
        })
    }
}
