//! Do not report a clean scan until provenance inventory is implemented.
fn main() {
    println!("{}", serde_json::json!({"id":"inventory", "severity":"FAIL", "file":"", "key":"static_inventory", "expected":"complete provenance inventory", "actual":"unavailable"}));
    println!("{}", serde_json::json!({"SCAN_RESULT":"FAIL"}));
    std::process::exit(2);
}
