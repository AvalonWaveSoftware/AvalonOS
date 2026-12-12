#![forbid(unsafe_code)]
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    env, fmt,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Transform names accepted by kanshi.
pub const TRANSFORMS: [&str; 8] = ["normal", "90", "180", "270", "flipped", "flipped-90", "flipped-180", "flipped-270"];

/// Scale factors presented by the monitor menu.
pub const SCALE_PRESETS: [&str; 5] = ["auto", "1", "1.25", "1.5", "2"];

const MAX: usize = 1_000_000;

/// A user-visible layout, command, or configuration error.
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutError(pub String);

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LayoutError {}

fn err(s: impl Into<String>) -> LayoutError {
    LayoutError(s.into())
}

fn ioerr(e: impl fmt::Display) -> LayoutError {
    err(e.to_string())
}

/// A niri mode, retaining all fields supplied by the compositor.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Mode(pub Value);

/// Parsed niri output state using the reference JSON field names.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Output {
    pub name: String,
    pub make: String,
    pub model: String,
    pub serial: Option<String>,
    pub modes: Vec<Mode>,
    pub current_mode: Option<Mode>,
    pub current_mode_index: Option<Value>,
    pub enabled: bool,
    pub scale: Option<f64>,
    pub transform: Option<String>,
    pub x: Option<i64>,
    pub y: Option<i64>,
    pub logical_width: Option<i64>,
    pub logical_height: Option<i64>,
}

fn python_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn python_casefold(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ſ' => out.push('s'),
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            _ => out.extend(c.to_lowercase())
        }
    }
    out
}

fn controls(s: &str) -> bool {
    s.chars().any(|c| c <= '\u{1f}' || ('\u{7f}'..='\u{9f}').contains(&c))
}

fn pystr(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(), Value::Null => "None".into(), Value::Bool(b) => if *b {
            "True"
        } else {
            "False"
        }.into(), Value::Array(a) => format!("[{}]",a.iter().map(pyrepr).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter().map(|(k, v)| format!("{}: {}", repr(k), pyrepr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Number(n) => n.to_string()
    }
}

fn pyrepr(v: &Value) -> String {
    if let Value::String(s)=v {
        repr(s)
    } else {
        pystr(v)
    }
}

// Python repr escapes Unicode control and separator categories, except ASCII space.
fn python_nonprintable(c: char) -> bool {
    static NONPRINTABLE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    if c == ' ' {
        return false;
    }
    let mut buffer = [0; 4];
    NONPRINTABLE
        .get_or_init(|| Regex::new(r"^[\p{C}\p{Z}]$").unwrap())
        .is_match(c.encode_utf8(&mut buffer))
}

fn repr(s: &str) -> String {
    let delimiter = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(delimiter);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == delimiter => {
                out.push('\\');
                out.push(c);
            }
            c if python_nonprintable(c) => {
                let code = c as u32;
                if code <= 0xff {
                    out.push_str(&format!("\\x{code:02x}"));
                } else if code <= 0xffff {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    out.push_str(&format!("\\U{code:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push(delimiter);
    out
}

fn truth(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        Value::Number(n) => n.as_f64().unwrap_or(0.0) != 0.0
    }
}

/// Translate a niri transform into a kanshi transform.
pub fn kanshi_transform(raw: &str) -> Result<String, LayoutError> {
    if raw.is_empty() {
        return Ok("normal".into());
    }
    let t = raw.trim_matches(python_space);
    let result = match python_casefold(t).as_str() {
        "normal" => "normal",
        "90" | "90° counter-clockwise" => "90",
        "180" | "180°" => "180",
        "270" | "270° counter-clockwise" => "270",
        "flipped" | "flipped horizontally" => "flipped",
        "flipped-90" | "flipped90" | "90° counter-clockwise, flipped horizontally" => "flipped-90",
        "flipped-180" | "flipped180" | "flipped vertically" => "flipped-180",
        "flipped-270" | "flipped270" | "270° counter-clockwise, flipped horizontally" => "flipped-270",
        _ => return Err(err(format!("unsupported output transform {}", repr(t))))
    };
    Ok(result.into())
}

fn test_hooks_enabled() -> bool {
    env::var("AVALONOS_TEST").as_deref() == Ok("1")
}

/// Return the niri executable, honoring the gated test override.
pub fn niri_bin() -> String {
    if test_hooks_enabled() {
        env::var("AVALONOS_NIRI").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/usr/bin/niri".into())
    } else {
        "/usr/bin/niri".into()
    }
}

/// Return the kanshictl executable, honoring the gated test override.
pub fn kanshictl_bin() -> String {
    if test_hooks_enabled() {
        env::var("AVALONOS_KANSHICTL").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/usr/bin/kanshictl".into())
    } else {
        "/usr/bin/kanshictl".into()
    }
}

/// Resolve the user’s kanshi configuration path.
pub fn kanshi_config_path() -> Result<PathBuf, LayoutError> {
    if test_hooks_enabled() {
        if let Ok(p) = env::var("AVALONOS_KANSHI_CONFIG") {
            if !p.is_empty() {
                return Ok(p.into());
            }
        }
    }
    if let Ok(p) = env::var("XDG_CONFIG_HOME") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p).join("kanshi/config"));
        }
    }
    let home = env::var("HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("HOME is not set; cannot write ~/.config/kanshi/config"))?;
    Ok(PathBuf::from(home).join(".config/kanshi/config"))
}

/// Format a refresh rate in hertz with three fractional digits.
pub fn hz_from_millihertz(milli: i64) -> String {
    format!("{:.3}", milli as f64 / 1000.0)
}

/// Validate mode fields and format a mode, returning conversion failures.
pub fn try_format_mode(mode: &Mode, kanshi: bool) -> Result<String, LayoutError> {
    let obj = mode.0.as_object().ok_or_else(|| err("mode is not an object"))?;
    let field = |key: &str| -> Result<i64, LayoutError> {
        let value = obj.get(key).ok_or_else(|| err(format!("'{}'", key)))?;
        integer(value).ok_or_else(|| {
            if let Some(text) = value.as_str() {
                err(format!("invalid literal for int() with base 10: {}", repr(text)))
            } else if value.is_null() {
                err("int() argument must be a string, a bytes-like object or a real number, not 'NoneType'")
            } else {
                err("malformed mode field")
            }
        })
    };
    let width = field("width")?;
    let height = field("height")?;
    let rate = field("refresh_rate")?;
    Ok(format!("{}x{}@{}{}", width, height, hz_from_millihertz(rate), if kanshi { "Hz" } else { "" }))
}

/// Format a mode for niri or kanshi.
pub fn format_mode(mode: &Mode, kanshi: bool) -> String {
    format!(
        "{}x{}@{}{}",
        integer(&mode.0["width"]).unwrap_or_default(),
        integer(&mode.0["height"]).unwrap_or_default(),
        hz_from_millihertz(integer(&mode.0["refresh_rate"]).unwrap_or_default()),
        if kanshi { "Hz" } else { "" },
    )
}

fn edid_field_usable(value: &Value) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let text = pystr(value);
    if controls(&text) {
        return None;
    }
    let text = text.trim_matches(python_space);
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn sanitize_edid_fields(values: [&Value; 3]) -> (String, String, Option<String>) {
    if values.iter().any(|v| !v.is_null() && controls(&pystr(v))) {
        return (String::new(), String::new(), None);
    }
    (
        edid_field_usable(values[0]).unwrap_or_default(),
        edid_field_usable(values[1]).unwrap_or_default(),
        edid_field_usable(values[2]),
    )
}

fn python_digit(ch: char) -> Option<u32> {
    const ZEROES: &[u32] = &[
        0x30, 0x660, 0x6f0, 0x7c0, 0x966, 0x9e6, 0xa66, 0xae6,
        0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xde6, 0xe50, 0xed0,
        0xf20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80,
        0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900,
        0xa9d0, 0xa9f0, 0xaa50, 0xabf0, 0xff10, 0x104a0, 0x10d30, 0x11066,
        0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0, 0x11650, 0x116c0,
        0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x16a60, 0x16b50,
        0x1d7ce, 0x1d7d8, 0x1d7e2, 0x1d7ec, 0x1d7f6, 0x1e140, 0x1e2f0, 0x1e950,
        0x1fbf0,
    ];
    let cp = ch as u32;
    ZEROES.iter().find_map(|zero| {
        if cp >= *zero && cp < *zero + 10 {
            Some(cp - *zero)
        } else {
            None
        }
    })
}

fn python_integer_string(text: &str) -> Option<String> {

    let text = text.trim_matches(python_space);
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    if matches!(chars.peek(), Some('+' | '-')) {
        out.push(chars.next()?);
    }
    let mut digits = 0;
    let mut previous_digit = false;
    for ch in chars {
        if ch == '_' {
            if !previous_digit {
                return None;
            }
            previous_digit = false;
            continue;
        }
        let digit = python_digit(ch)?;
        out.push(char::from_digit(digit, 10)?);
        digits += 1;
        previous_digit = true;
    }
    if digits == 0 || !previous_digit {
        None
    } else {
        Some(out)
    }
}

fn integer(v: &Value) -> Option<i64> {
    if let Some(value) = v.as_i64() {
        return Some(value);
    }
    if let Some(value) = v.as_u64() {
        return i64::try_from(value).ok();
    }
    if let Some(value) = v.as_f64() {
        if value.is_finite() && value >= i64::MIN as f64 && value < 9223372036854775808.0 {
            return Some(value as i64);
        }
        return None;
    }
    if let Some(value) = v.as_str() {
        return python_integer_string(value)?.parse().ok();
    }
    v.as_bool().map(i64::from)
}

fn float(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| {
        let s = s.trim_matches(python_space);
        if s.contains('_') {
            let chars: Vec<char> = s.chars().collect();
            for (i, c) in chars.iter().enumerate() {
                if *c == '_'
                    && (i == 0 || i + 1 == chars.len()
                        || python_digit(chars[i - 1]).is_none()
                        || python_digit(chars[i + 1]).is_none())
                {
                    return None;
                }
            }
        }
        let normalized: String = s.chars().filter(|c| *c != '_').map(|c| {
            python_digit(c).and_then(|digit| char::from_digit(digit, 10)).unwrap_or(c)
        }).collect();
        normalized.parse().ok()
    })).or_else(|| v.as_bool().map(|b| if b { 1.0 } else { 0.0 }))
}

/// Parse a UTF-8 niri JSON response supplied as bytes.
pub fn parse_outputs_bytes(blob: &[u8]) -> Result<Vec<Output>, LayoutError> {
    if blob.len() > MAX {
        return Err(err("niri outputs JSON is too large"));
    }
    let text = std::str::from_utf8(blob).map_err(|_|err("malformed niri outputs"))?;
    parse_outputs(&Value::String(text.into()))
}

/// Parse a niri JSON outputs response.
pub fn parse_outputs(blob: &Value) -> Result<Vec<Output>, LayoutError> {
    let data = if let Value::String(s) = blob {
        if s.chars().count() > MAX {
            return Err(err("niri outputs JSON is too large"));
        }
        serde_json::from_str::<Value>(s).map_err(|_| err("niri msg --json outputs is not valid JSON"))?
    } else {
        blob.clone()
    };

    let obj = data.as_object().ok_or_else(|| err("niri msg --json outputs did not return an object"))?;
    if obj.len() > 64 {
        return Err(err("niri reported too many outputs"));
    }

    let mut out = Vec::new();
    for (key, v) in obj {
        let raw = v.as_object().ok_or_else(|| err(format!("output {} is not an object", repr(key))))?;
        let get = |k: &str| raw.get(k).unwrap_or(&Value::Null);
        let name = if truth(get("name")) {
            pystr(get("name"))
        } else {
            key.clone()
        };
        if name.is_empty() || controls(&name) {
            return Err(err("invalid output name"));
        }

        let mr = get("modes");
        if let (Some(i), Some(a)) = (
            get("current_mode").as_i64().or_else(|| get("current_mode").as_bool().map(i64::from)),
            mr.as_array(),
        ) {
            if let Some(v) = usize::try_from(i).ok().and_then(|n| a.get(n)) {
                if !v.is_object() {
                    return Err(err(format!("output {name}: current mode is not an object")));
                }
            }
        }
        let modes: Vec<Mode> = if !truth(mr) {
            vec![]
        } else {
            let a = mr.as_array().ok_or_else(|| err(format!("output {name}: modes is not a list")))?;
            a.iter()
                .map(|v| serde_json::from_value(v.clone()).map_err(|_| err("malformed niri outputs")))
                .collect::<Result<_, _>>()?
        };

        let ci = get("current_mode").as_i64().or_else(|| get("current_mode").as_bool().map(i64::from));
        let current = ci.and_then(|i| usize::try_from(i).ok()).and_then(|i| modes.get(i)).cloned();
        let logical = get("logical");
        let enabled = !logical.is_null();
        let mut scale = None;
        let mut x = None;
        let mut y = None;
        let mut lw = None;
        let mut lh = None;
        let mut transform = None;

        if enabled {
            let l = logical.as_object().ok_or_else(|| err(format!("output {name}: logical is not an object")))?;
            let bad = || err(format!("output {name}: malformed logical geometry"));
            scale = Some(float(l.get("scale").ok_or_else(bad)?).ok_or_else(bad)?);
            x = Some(integer(l.get("x").ok_or_else(bad)?).ok_or_else(bad)?);
            y = Some(integer(l.get("y").ok_or_else(bad)?).ok_or_else(bad)?);
            lw = Some(integer(l.get("width").ok_or_else(bad)?).ok_or_else(bad)?);
            lh = Some(integer(l.get("height").ok_or_else(bad)?).ok_or_else(bad)?);
            let t = l.get("transform").filter(|v| truth(v)).map(pystr).unwrap_or_else(|| "normal".into());
            transform = Some(kanshi_transform(&t)?);
        }

        let (make, model, serial) = sanitize_edid_fields([get("make"),get("model"),get("serial")]);
        out.push(Output {
            name,
            make,
            model,
            serial,
            modes,
            current_mode: current,
            current_mode_index: ci.map(|_| get("current_mode").clone()),
            enabled,
            scale,
            transform,
            x,
            y,
            logical_width: lw,
            logical_height: lh,
        });
    }
    out.sort_by(|a,b| a.name.cmp(&b.name));
    Ok(out)
}

/// Parse the human-readable niri outputs fallback.
pub fn parse_outputs_text(blob: &str) -> Result<Vec<Output>, LayoutError> {
    if blob.chars().count() > MAX {
        return Err(err("niri outputs text is too large"));
    }

    let mut blocks: Vec<Vec<&str>> = vec![];
    for line in blob.split(|c| matches!(c, '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}')) {
        if line.starts_with("Output ") {
            blocks.push(vec![line]);
        } else if let Some(b) = blocks.last_mut() {
            b.push(line);
        }
    }
    if blocks.is_empty() {
        return Err(err("niri msg outputs returned no Output stanzas"));
    }

    let head = Regex::new(r#"^Output\s+"(.+)"\s+\(([^)]+)\)\s*$"#).unwrap();
    let connector = Regex::new(r"^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+$").unwrap();
    let mode_re = Regex::new(r"^\s+(\d+)x(\d+)@([0-9.]+)(.*)$").unwrap();
    let cm_re = Regex::new(r"^(\d+)x(\d+)\s*@\s*([0-9.]+)").unwrap();
    let mut result = vec![];

    for block in blocks {
        let h = head.captures(block[0].trim_matches(python_space)).ok_or_else(|| {
            err(format!("unrecognized niri output header: {}", repr(block[0])))
        })?;
        let quoted = &h[1];
        let paren = &h[2];
        let mut make = String::new();
        let mut model = String::new();
        let mut serial = None;
        let name = if connector.is_match(paren.trim_matches(python_space)) {
            paren.trim_matches(python_space).to_string()
        } else if connector.is_match(quoted.trim_matches(python_space)) {
            let bits: Vec<_> = paren.split(" - ").map(|s| s.trim_matches(python_space)).collect();
            if bits.len() >= 3 {
                make = bits[0].into();
                model = bits[1..bits.len()-1].join(" - ");
                serial = Some(bits[bits.len()-1].to_string());
            } else if bits.len() == 2 {
                make = bits[0].into();
                model = bits[1].into();
            } else {
                make = bits[0].into();
            }
            quoted.trim_matches(python_space).to_string()
        } else {
            paren.trim_matches(python_space).to_string()
        };

        let mut fields = std::collections::HashMap::new();
        let mut modes = vec![];
        let mut current = None;
        let mut index = None;
        let mut in_modes = false;
        for line in &block[1..] {
            let raw = line.trim_end_matches(python_space);
            if raw.trim_matches(python_space) == "Available modes:" {
                in_modes = true;
                continue;
            }
            if in_modes {
                if let Some(m) = mode_re.captures(raw) {
                    let mode = Mode(json!({
                        "width": python_integer_string(&m[1]).and_then(|v| v.parse::<i64>().ok()).ok_or_else(|| err("malformed niri outputs"))?,
                        "height": python_integer_string(&m[2]).and_then(|v| v.parse::<i64>().ok()).ok_or_else(|| err("malformed niri outputs"))?,
                        "refresh_rate": (m[3].parse::<f64>().map_err(ioerr)? * 1000.0).round_ties_even() as i64,
                        "is_preferred": m[4].contains("preferred")
                    }));
                    if m[4].contains("current") {
                        index = Some(json!(modes.len()));
                        current = Some(mode.clone());
                    }
                    modes.push(mode);
                }
            } else if let Some((k,v)) = raw.trim_matches(python_space).split_once(':') {
                fields.insert(python_casefold(k.trim_matches(python_space)), v.trim_matches(python_space).to_string());
            }
        }

        let enabled = !block.iter().any(|s| s.trim_matches(python_space) == "Disabled")
            && fields.contains_key("logical position");
        let (mut x, mut y, mut lw, mut lh, mut scale, mut transform) =
            (None, None, None, None, None, None);
        if enabled {
            let parse_pair = |s: &str, sep: char| -> Option<(i64,i64)> {
                let mut p = s.split(sep);
                let a = python_integer_string(p.next()?)?.parse().ok()?;
                let b = python_integer_string(p.next()?)?.parse().ok()?;
                if p.next().is_some() {
                    return None;
                }
                Some((a,b))
            };
            let (a, b) = parse_pair(
                fields.get("logical position").map(String::as_str).unwrap_or("0, 0"),
                ',',
            ).ok_or_else(|| err(format!("output {name}: bad logical position")))?;
            x = Some(a);
            y = Some(b);
            let (a, b) = parse_pair(
                fields.get("logical size").map(String::as_str).unwrap_or(""),
                'x',
            ).ok_or_else(|| err(format!("output {name}: bad logical size")))?;
            lw = Some(a);
            lh = Some(b);
            scale = Some(
                float(&Value::String(fields.get("scale").cloned().unwrap_or_else(|| "1".into())))
                    .ok_or_else(|| err(format!("output {name}: bad scale")))?,
            );
            transform = Some(kanshi_transform(fields.get("transform").map(String::as_str).filter(|s| !s.is_empty()).unwrap_or("normal"))?);

            if current.is_none() {
                let cm = fields.get("current mode").map(String::as_str).unwrap_or("");
                if let Some(m) = cm_re.captures(cm) {
                    let mode = Mode(json!({
                        "width": python_integer_string(&m[1]).and_then(|v| v.parse::<i64>().ok()).ok_or_else(|| err("malformed niri outputs"))?,
                        "height": python_integer_string(&m[2]).and_then(|v| v.parse::<i64>().ok()).ok_or_else(|| err("malformed niri outputs"))?,
                        "refresh_rate": (m[3].parse::<f64>().map_err(ioerr)? * 1000.0).round_ties_even() as i64,
                        "is_preferred": cm.contains("preferred")
                    }));
                    if let Some((i, existing)) = modes.iter().enumerate().find(|(_, v)| {
                        v.0["width"] == mode.0["width"]
                            && v.0["height"] == mode.0["height"]
                            && v.0["refresh_rate"] == mode.0["refresh_rate"]
                    }) {
                        index = Some(json!(i));
                        current = Some(existing.clone());
                    } else {
                        current = Some(mode);
                    }
                }
            }
        }

        let (make, model, serial) = sanitize_edid_fields([
            &Value::String(make),
            &Value::String(model),
            &serial.filter(|s| s != "Unknown").map(Value::String).unwrap_or(Value::Null),
        ]);
        result.push(Output {
            name,
            make,
            model,
            serial,
            modes,
            current_mode: current,
            current_mode_index: index,
            enabled,
            scale,
            transform,
            x,
            y,
            logical_width: lw,
            logical_height: lh,
        });
    }

    result.sort_by(|a,b| a.name.cmp(&b.name));
    Ok(result)
}

/// Return the names of enabled outputs in their original order.
pub fn enabled_names(outputs: &[Output]) -> Vec<String> {
    outputs.iter().filter(|o| o.enabled).map(|o| o.name.clone()).collect()
}

/// Return whether an enabled output may be turned off safely.
pub fn can_turn_off(name: &str, outputs: &[Output]) -> bool {
    let enabled = enabled_names(outputs);
    enabled.len() > 1 && enabled.iter().any(|n| n == name)
}

/// Build a niri output command without shell interpolation.
pub fn apply_argv(name: &str, action: &str, args: &[String]) -> Result<Vec<String>, LayoutError> {
    if name.is_empty() || name.starts_with('-') {
        return Err(err("invalid output name"));
    }
    let act = action.to_lowercase();
    let mut cmd = vec![niri_bin(),"msg".into(),"output".into(),name.into()];
    match act.as_str() {
        "on" | "off" => {
            if !args.is_empty() {
                return Err(err(format!("{act} takes no extra arguments")));
            }
            cmd.push(act);
        }, "mode" | "scale" => {
            if args.len()!=1 || args[0].is_empty() {
                return Err(err(if act == "mode" {
                    "mode requires a mode string or 'auto'"
                } else {
                    "scale requires a factor or 'auto'"
                }));
            }
            cmd.push(act);
            cmd.push(args[0].clone());
        }, "transform" => {
            let error = || err(format!("transform must be one of: {}", TRANSFORMS.join(", ")));
            if args.len()!=1 || args[0].is_empty() {
                return Err(error());
            }
            cmd.push(act);
            cmd.push(kanshi_transform(&args[0]).map_err(|_| error())?);
        }, "position" => {
            cmd.push(act);
            if args.len()==1 && args[0]=="auto" {
                cmd.push("auto".into());
            } else if args.len()==2 {
                if args.iter().any(|s| python_integer_string(s).is_none()) {
                    return Err(err("position coordinates must be integers"));
                }
                cmd.push("set".into());
                cmd.extend_from_slice(args);
            } else {
                return Err(err("position requires 'auto' or two integers"));
            }
        }, _ => return Err(err(format!("unknown action {}",repr(action))))
    }
    Ok(cmd)
}

/// Convert a JSON output dictionary to the typed API, retaining Python EDID coercion.
pub fn output_from_value(mut value: Value) -> Result<Output, LayoutError> {
    if let Some(obj) = value.as_object_mut() {
        for key in ["make", "model", "serial"] {
            if let Some(v) = obj.get_mut(key) {
                if !v.is_null() && !v.is_string() {
                    *v = Value::String(pystr(v));
                }
            }
        }
        for key in ["make", "model"] {
            if obj.get(key).is_some_and(Value::is_null) {
                obj.insert(key.into(), Value::String(String::new()));
            }
        }
    }
    serde_json::from_value(value).map_err(ioerr)
}

/// Choose an EDID identifier or fall back to the connector.
pub fn output_criteria(out: &Output) -> String {
    let (make, model, serial) = sanitize_edid_fields([
        &Value::String(out.make.clone()),
        &Value::String(out.model.clone()),
        &out.serial.clone().map(Value::String).unwrap_or(Value::Null),
    ]);
    if !make.is_empty() && !model.is_empty() && make.to_lowercase() != "unknown" {
        format!("{} {} {}",make,model,serial.unwrap_or_else(|| "Unknown".into()))
    } else {
        out.name.clone()
    }
}

fn scale_text(value: f64) -> String {
    if !value.is_finite() {
        return value.to_string().to_lowercase();
    }
    let sci = format!("{value:.3e}");
    let (mantissa, exponent) = sci.split_once('e').unwrap();
    let exp: i32 = exponent.parse().unwrap_or(0);
    if !(-4..4).contains(&exp) {
        let m = mantissa.trim_end_matches('0').trim_end_matches('.');
        format!("{m}e{}{:02}", if exp < 0 {
            "-"
        } else {
            "+"
        }, exp.abs())
    } else {
        let precision = (3 - exp).max(0) as usize;
        let text = format!("{value:.precision$}");
        if text.contains('.') {
            text.trim_end_matches('0').trim_end_matches('.').to_string()
        } else {
            text
        }
    }
}

fn quote(s: &str) -> Result<String, LayoutError> {
    if controls(s) {
        return Err(err("kanshi value contains a control character"));
    }
    if Regex::new(r"^[A-Za-z0-9_.:-]+$").unwrap().is_match(s) {
        Ok(s.into())
    } else {
        Ok(format!("\"{}\"",s.replace('\\',"\\\\").replace('"',"\\\"")))
    }
}

/// Build a deterministic profile name from connector names.
pub fn default_profile_name(outputs: &[Output]) -> String {
    let re = Regex::new(r"[^A-Za-z0-9._-]+").unwrap();
    let parts: Vec<String> = outputs.iter().map(|o| {
        let p = re.replace_all(&o.name,"-");
        let p = p.trim_matches('-');
        if p.is_empty() {
            "output".into()
        } else {
            p.into()
        }
    }).collect();
    format!("avalonos-{}",parts.join("-")).chars().take(80).collect()
}

/// Render a kanshi profile from the output state.
pub fn kanshi_profile_body(profile: &str, outputs: &[Output]) -> Result<String, LayoutError> {
    if !Regex::new(r"^[A-Za-z0-9._-]+$").unwrap().is_match(profile) {
        return Err(err("profile name must be letters, digits, dot, underscore or hyphen"));
    }
    if outputs.is_empty() {
        return Err(err("no outputs to save"));
    }
    let mut lines = vec![format!("profile {profile} {{")];
    for out in outputs {
        let c = quote(&output_criteria(out))?;
        if !out.enabled {
            lines.push(format!("\toutput {c} disable"));
            continue;
        }
        lines.push(format!("\toutput {c} {{"));
        if let Some(m) = &out.current_mode {
            if truth(&m.0) {
                lines.push(format!("\t\tmode {}", try_format_mode(m, true)?));
            }
        }
        lines.push(format!("\t\tposition {},{}",out.x.map_or("None".into(),|v|v.to_string()),out.y.map_or("None".into(),|v|v.to_string())));
        if let Some(s) = out.scale {
            lines.push(format!("\t\tscale {}",scale_text(s)));
        }
        lines.push(format!("\t\ttransform {}",kanshi_transform(out.transform.as_deref().filter(|s| !s.is_empty()).unwrap_or("normal"))?));
        lines.push("\t\tenable".into());
        lines.push("\t}".into());
    }
    lines.push("}".into());
    Ok(lines.join("\n")+"\n")
}

/// Replace the last matching profile or append a new profile.
pub fn merge_kanshi_config(
    existing: &str,
    profile: &str,
    body: &str,
) -> Result<String, LayoutError> {
    // Replace quoted text and comments with spaces without changing byte offsets.
    let mut masked = existing.as_bytes().to_vec();
    let (mut quoted, mut escaped, mut comment) = (false, false, false);
    for (i, byte) in existing.bytes().enumerate() {
        if comment {
            if byte == b'\n' {
                comment = false;
            } else {
                masked[i] = b' ';
            }
        } else if quoted {
            if byte != b'\n' {
                masked[i] = b' ';
            }
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'#' {
            comment = true;
            masked[i] = b' ';
        } else if byte == b'"' {
            quoted = true;
            masked[i] = b' ';
        }
    }
    let code = String::from_utf8(masked).map_err(ioerr)?;
    let re = Regex::new(r"(?m)^profile\s+([A-Za-z0-9._-]+)\s*\{").unwrap();
    let heads: std::collections::HashMap<usize, (usize, String)> = re
        .captures_iter(&code)
        .map(|capture| {
            let whole = capture.get(0).unwrap();
            (whole.end() - 1, (whole.start(), capture[1].to_string()))
        })
        .collect();
    let (mut depth, mut current, mut matches) = (0usize, None, vec![]);
    for (i, byte) in code.bytes().enumerate() {
        if byte == b'{' {
            if depth == 0 {
                current = heads.get(&i).cloned();
            }
            depth += 1;
        } else if byte == b'}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                if let Some((start, name)) = current.take() {
                    if name == profile {
                        matches.push((start, i + 1));
                    }
                }
            }
        }
    }
    if let Some((_, name)) = current {
        return Err(err(format!("kanshi config: profile {} has no closing brace", repr(&name))));
    }
    if let Some((start, mut end)) = matches.pop() {
        if existing.as_bytes().get(end) == Some(&b'\n') {
            end += 1;
        }
        Ok(format!("{}{}{}", &existing[..start], body, &existing[end..]))
    } else {
        let text = existing.trim_end_matches(python_space);
        Ok(if text.is_empty() {
            body.into()
        } else {
            format!("{text}\n\n{body}")
        })
    }
}

/// Check braces, quoted strings, and NUL bytes before writing.
pub fn validate_kanshi_config(text: &str) -> Result<(), LayoutError> {
    if text.contains('\0') {
        return Err(err("kanshi config contains a NUL byte"));
    }
    let (mut quoted,mut escaped,mut comment,mut depth)=(false,false,false,0usize);
    for c in text.chars() {
        if comment {
            if c=='\n' {
                comment=false;
            }
            continue;
        }
        if quoted {
            if c=='\n' {
                return Err(err("kanshi config: unterminated double-quoted string"));
            }
            if escaped {
                escaped=false;
            } else if c=='\\' {
                escaped=true;
            } else if c=='"' {
                quoted=false;
            }
            continue;
        }
        match c {
            '#' => comment=true, '"' => quoted=true, '{' => depth+=1, '}' => {
                if depth==0 {
                    return Err(err("kanshi config: unmatched closing brace"));
                }
                depth-=1;
            }, _=>()
        }
    }
    if quoted {
        return Err(err("kanshi config: unterminated double-quoted string"));
    }
    if depth>0 {
        return Err(err("kanshi config: profile has no closing brace"));
    }
    Ok(())
}

// Do not follow a final-component symlink swapped in after the locked check.
fn read_kanshi_file(path: &Path) -> Result<String, LayoutError> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => {
            return Err(err(format!("kanshi config: refusing symlink {}", path.display())));
        }
        Err(e) => return Err(ioerr(e)),
    };
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(ioerr)?;
    Ok(text)
}

/// Atomically merge and write a profile under an exclusive lock.
pub fn write_kanshi_profile(
    profile: &str,
    outputs: &[Output],
    path: Option<&Path>,
) -> Result<PathBuf, LayoutError> {
    let mut path = match path {
        Some(path) => path.to_path_buf(),
        None => kanshi_config_path()?,
    };
    let body = kanshi_profile_body(profile, outputs)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.exists() {
        if let Some(ancestor) = parent.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(ancestor).map_err(ioerr)?;
        }
        match fs::DirBuilder::new().mode(0o700).create(parent) {
            Ok(()) => (),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && parent.is_dir() => (),
            Err(error) => return Err(ioerr(error)),
        }
    }
    // Resolve an existing link before acquiring the target's lock, like Python.
    if path.is_symlink() {
        path = path.canonicalize().map_err(|_| {
            err(format!("kanshi config: unsafe symlink {}", path.display()))
        })?;
    }
    let lock_path = path.with_file_name(format!(
        "{}.lock",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .open(lock_path)
        .map_err(ioerr)?;
    let _lock = nix::fcntl::Flock::lock(lock, nix::fcntl::FlockArg::LockExclusive)
        .map_err(|(_, error)| ioerr(error))?;
    if path.is_symlink() {
        return Err(err(format!("kanshi config: refusing symlink {}", path.display())));
    }
    let existing = read_kanshi_file(&path)?;
    let merged = merge_kanshi_config(&existing, profile, &body)?;
    validate_kanshi_config(&merged)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".kanshi.")
        .suffix(".tmp")
        .tempfile_in(
            path.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )
        .map_err(ioerr)?;
    tmp.write_all(merged.as_bytes()).map_err(ioerr)?;
    tmp.flush().map_err(ioerr)?;
    tmp.as_file().sync_all().map_err(ioerr)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(ioerr)?;
    tmp.persist(&path).map_err(ioerr)?;
    Ok(path)
}

/// Injectable command execution used by the layout operations.
pub trait Runner {
    /// Run an argument vector with a timeout and return status, stdout, and stderr.
    fn run(&self, argv: &[String], timeout_s: u64) -> Result<(i32, String, String), LayoutError>;
}

/// Executes commands directly with bounded output and a timeout.
pub struct SystemRunner;

impl Runner for SystemRunner {
    fn run(&self, argv: &[String], timeout_s: u64) -> Result<(i32, String, String), LayoutError> {
        use nix::fcntl::{
            fcntl, FcntlArg, OFlag
        };

        use std::os::unix::process::ExitStatusExt;

        if argv.is_empty() {
            return Err(err("empty command"));
        }

        let mut child = match Command::new(&argv[0]).args(&argv[1..]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn() {
            Ok(c)=>c,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound => return Ok((127,String::new(),format!("{} not found",argv[0]))),
            Err(e)=>return Err(ioerr(e))
        };

        // Reap the child on every early error path as well as on timeout.
        struct Reap(std::process::Child);
        impl Drop for Reap {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }
        let mut child = Reap(child);
        let mut stdout = child.0.stdout.take().ok_or_else(||err("missing stdout pipe"))?;

        let mut stderr = child.0.stderr.take().ok_or_else(||err("missing stderr pipe"))?;

        for fd in [std::os::fd::AsFd::as_fd(&stdout), std::os::fd::AsFd::as_fd(&stderr)] {
            let flags = fcntl(fd,FcntlArg::F_GETFL).map_err(ioerr)?;
            fcntl(fd,FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags)|OFlag::O_NONBLOCK)).map_err(ioerr)?;
        }

        fn drain<R: Read>(reader:&mut R, out:&mut Vec<u8>) -> Result<(), LayoutError> {
            let mut buf = [0; 8192];
            for _ in 0..8 {
                match reader.read(&mut buf) {
                    Ok(0)=>return Ok(()), Ok(n)=>{
                        let take = (MAX+1).saturating_sub(out.len()).min(n);
                        out.extend_from_slice(&buf[..take]);
                    }, Err(e) if e.kind()==std::io::ErrorKind::WouldBlock => return Ok(()),
                    Err(e) if e.kind()==std::io::ErrorKind::Interrupted => continue,
                    Err(e)=>return Err(ioerr(e))
                }
            }
            Ok(())
        }

        let (mut out,mut errors)=(vec![],vec![]);
        let start = Instant::now();

        loop {
            drain(&mut stdout,&mut out)?;
            drain(&mut stderr,&mut errors)?;
            if let Some(status)=child.0.try_wait().map_err(ioerr)? {
                for _ in 0..16 {
                    drain(&mut stdout,&mut out)?;
                    drain(&mut stderr,&mut errors)?;
                }
                return Ok((
                    status.code().unwrap_or_else(|| -status.signal().unwrap_or(1)),
                    String::from_utf8(out).map_err(ioerr)?,
                    String::from_utf8(errors).map_err(ioerr)?,
                ));
            }
            if start.elapsed()>=Duration::from_secs(timeout_s) {
                let _ = child.0.kill();
                let _ = child.0.wait();
                return Ok((124,String::new(),"timed out".into()));
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Query niri using the system runner.
pub fn query_outputs() -> Result<Vec<Output>,LayoutError> {
    query_outputs_with(&SystemRunner)
}

/// Query niri using an injected runner.
pub fn query_outputs_with(runner:&dyn Runner) -> Result<Vec<Output>,LayoutError> {
    let (rc,out,stderr)=runner.run(&[niri_bin(),"msg".into(),"--json".into(),"outputs".into()],10)?;
    if rc!=0 {
        return Err(err(if stderr.trim_matches(python_space).is_empty() {
            "niri msg --json outputs failed"
        } else {
            stderr.trim_matches(python_space)
        }));
    }
    if out.trim_matches(python_space).is_empty() {
        return Err(err("niri msg --json outputs returned no data"));
    }
    parse_outputs(&Value::String(out))
}

/// Apply an output action using the system runner.
pub fn apply_output(name:&str,action:&str,args:&[String],outputs:Option<&[Output]>) -> Result<(), LayoutError> {
    apply_output_with(name,action,args,outputs,&SystemRunner)
}

/// Apply an output action using an injected runner.
pub fn apply_output_with(
    name: &str,
    action: &str,
    args: &[String],
    outputs: Option<&[Output]>,
    runner: &dyn Runner,
) -> Result<(), LayoutError> {
    if action.eq_ignore_ascii_case("off") {
        let queried;
        let outputs = match outputs {
            Some(o)=>o,None=>{
                queried=query_outputs_with(runner)?;
                &queried
            }
        };
        if !can_turn_off(name,outputs) {
            return Err(err("refusing to turn off the last enabled monitor"));
        }
    }
    let argv = apply_argv(name,action,args)?;
    let (rc,_,stderr)=runner.run(&argv,15)?;
    if rc!=0 {
        return Err(err(if stderr.trim_matches(python_space).is_empty() {
            format!("{} failed",argv.join(" "))
        } else {
            stderr.trim_matches(python_space).into()
        }));
    }
    Ok(())
}

fn config_has_profile(text: &str) -> bool {
    text.lines().any(|l| l.split('#').next().unwrap_or("").trim_matches(python_space).starts_with("profile"))
}

fn reload_is_empty_profile(stderr: &str, text: Option<&str>) -> bool {
    stderr.contains("Profile does not match the current output configuration") && text.is_some_and(|s| !config_has_profile(s))
}

/// Reload kanshi using the system runner.
pub fn reload_kanshi(path:Option<&Path>) -> Result<(), LayoutError> {
    let ctl = kanshictl_bin();
    if !ctl.contains('/')
        && !env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|p| {
            fs::metadata(p.join(&ctl))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    {
        return Ok(());
    }
    reload_kanshi_with(path,&SystemRunner)
}

/// Reload kanshi using an injected runner.
pub fn reload_kanshi_with(path:Option<&Path>,runner:&dyn Runner) -> Result<(), LayoutError> {
    let (rc,_,stderr)=runner.run(&[kanshictl_bin(),"reload".into()],10)?;
    if rc!=0 {
        let cfg = match path {
            Some(p)=>p.to_path_buf(),None=>kanshi_config_path()?
        };
        let text = fs::read_to_string(cfg).ok();
        if reload_is_empty_profile(&stderr,text.as_deref()) {
            return Ok(());
        }
        return Err(err(if stderr.trim_matches(python_space).is_empty() {
            "kanshictl reload failed"
        } else {
            stderr.trim_matches(python_space)
        }));
    }
    Ok(())
}

/// Save and optionally reload a profile using the system runner.
pub fn save_current_profile(
    profile: &str,
    outputs: Option<&[Output]>,
    path: Option<&Path>,
    reload: bool,
) -> Result<PathBuf, LayoutError> {
    let queried;
    let outputs = match outputs {
        Some(o)=>o,None=>{
            queried=query_outputs()?;
            &queried
        }
    };
    let dest = write_kanshi_profile(profile,outputs,path)?;
    if reload {
        reload_kanshi(Some(&dest)).map_err(|e|err(format!("wrote {} but kanshi reload failed: {e}",dest.display())))?;
    }
    Ok(dest)
}

/// Save and optionally reload a profile with an injected runner.
pub fn save_current_profile_with(
    profile: &str,
    outputs: Option<&[Output]>,
    path: Option<&Path>,
    reload: bool,
    runner: &dyn Runner,
) -> Result<PathBuf, LayoutError> {
    let queried;
    let outputs = match outputs {
        Some(o)=>o,None=>{
            queried=query_outputs_with(runner)?;
            &queried
        }
    };
    let dest = write_kanshi_profile(profile,outputs,path)?;
    if reload {
        reload_kanshi_with(Some(&dest),runner).map_err(|e|err(format!("wrote {} but kanshi reload failed: {e}",dest.display())))?;
    }
    Ok(dest)
}

#[cfg(test)]
mod path_tests {
    use super::read_kanshi_file;
    use std::os::unix::fs::symlink;

    #[test]
    fn nofollow_read_rejects_symlink_swapped_after_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let target = dir.path().join("target");
        std::fs::write(&target, "# private target\n").unwrap();
        assert!(!path.is_symlink());
        symlink(&target, &path).unwrap();
        let error = read_kanshi_file(&path).unwrap_err();
        assert!(error.0.contains("kanshi config: refusing symlink"));
        assert_eq!(std::fs::read_to_string(target).unwrap(), "# private target\n");
    }
}
