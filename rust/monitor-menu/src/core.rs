//! Presentation decisions shared by the GTK menu and offline parity checks.
use std::path::Path;

const APP_ID: &str = "AvalonOS-mon";

/// Accept only a command-line argument naming one of the menu executables.
pub fn pid_matches(raw: &[u8]) -> bool {
    raw.split(|b| *b == 0).any(|part| {
        let text = String::from_utf8_lossy(part);
        matches!(
            Path::new(text.as_ref()).file_name().and_then(|s| s.to_str()),
            Some("monitor-menu" | "avalonos-monitor-menu" | APP_ID)
        )
    })
}

/// Python's `.4g` representation used by the scale selector.
pub fn scale_text(scale: Option<f64>) -> String {
    let Some(value) = scale else {
        return "auto".into();
    };
    if !value.is_finite() {
        return value.to_string();
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0" } else { "0" }.into();
    }
    // The rounded exponent also handles a carry into the next decade.
    let scientific = format!("{value:.3e}");
    let (mantissa, exponent) = scientific.split_once('e').expect("scientific format");
    let exp: i32 = exponent.parse().expect("scientific exponent");
    if !(-4..4).contains(&exp) {
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        format!(
            "{mantissa}e{}{abs:02}",
            if exp < 0 { '-' } else { '+' },
            abs = exp.abs()
        )
    } else {
        let decimals = (3 - exp).max(0) as usize;
        let fixed = format!("{value:.decimals$}");
        if fixed.contains('.') {
            fixed.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            fixed
        }
    }
}

/// Combine EDID fields, falling back to the output's power state.
pub fn description(make: &str, model: &str, serial: Option<&str>, enabled: bool) -> String {
    let text = [make, model, serial.unwrap_or("")]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if text.is_empty() {
        if enabled { "on" } else { "off" }.into()
    } else {
        text
    }
}

/// Include a current scale even when it is not one of the presets.
pub fn choices(current: &str, presets: &[&str]) -> Vec<String> {
    let mut result: Vec<String> = presets.iter().map(|v| (*v).to_owned()).collect();
    if !result.iter().any(|v| v == current) {
        result.insert(0, current.to_owned());
    }
    result
}

/// Deduplicate mode labels while keeping their original order.
pub fn unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut result = Vec::new();
    for value in values {
        if !result.contains(&value) {
            result.push(value);
        }
    }
    result
}
