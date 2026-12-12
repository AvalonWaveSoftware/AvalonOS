use std::io::{self, Read};
use serde_json::{json, Value};
use software_center::{palette, restart, sanitize};
fn python_value(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "True".into() } else { "False".into() },
        other => other.to_string(),
    }
}
fn main() {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() { std::process::exit(2); }
    let Ok(v) = serde_json::from_str::<Value>(&input) else { std::process::exit(2); };
    let result = match v["op"].as_str().unwrap_or("") {
        "strip_controls" => json!(sanitize::strip_controls(&python_value(&v["value"]))),
        "sanitize_text" => json!(sanitize::sanitize_text(&python_value(&v["value"]), v["keep_newlines"].as_bool().unwrap_or(true))),
        "summary" => json!(sanitize::rpm_summary_text(v["updates"].as_u64().unwrap_or(0) as usize, v["security"].as_u64().unwrap_or(0) as usize, v["selected"].as_u64().unwrap_or(0) as usize, v["advisory_error"].as_str().unwrap_or(""))),
        "palette" => match palette::load_palette(std::path::Path::new(v["path"].as_str().unwrap_or(""))) { Ok(p) => json!({"ok": p}), Err(e) => json!({"error": e}) },
        "restart" => json!(restart::parse_restart(v["stdout"].as_str().unwrap_or(""), v["rc"].as_i64().unwrap_or(0) as i32)),
        _ => { std::process::exit(2); }
    };
    println!("{result}");
}
