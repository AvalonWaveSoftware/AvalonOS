use std::{collections::BTreeMap, fs, io::Read, path::Path};
use regex::Regex;
pub const PALETTE_ENV: &str = "/usr/share/AvalonOS/palette.env";
pub const THEME_NAME: &str = "avalonos";
pub const REQUIRED: [&str; 7] = ["AVALONOS_BG", "AVALONOS_BG_ALT", "AVALONOS_BORDER_IDLE", "AVALONOS_FG", "AVALONOS_NEON", "AVALONOS_ACCENT", "AVALONOS_ACCENT_DIM"];
pub fn palette_path() -> String {
    #[cfg(any(test, feature = "test-hooks", avalonos_test_hooks))]
    if crate::test_hooks_enabled() { if let Ok(path) = std::env::var("AVALONOS_PALETTE_ENV") { if !path.is_empty() { return path; } } }
    PALETTE_ENV.into()
}
pub fn load_palette(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let display = path.display();
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot read {display}: {e}"))?;
    if meta.file_type().is_symlink() { return Err(format!("{display} is a symlink")); }
    let file = fs::File::open(path).map_err(|e| format!("cannot read {display}: {e}"))?;
    let mut data = String::new();
    file.take(262_148).read_to_string(&mut data).map_err(|e| format!("cannot read {display}: {e}"))?;
    if data.chars().count() > 65536 { return Err(format!("{display} is too large")); }
    let re = Regex::new(r"^(AVALONOS_[A-Z0-9_]+)=(#[0-9A-Fa-f]{6})\s*$").map_err(|e| format!("cannot compile palette pattern: {e}"))?;
    let mut out = BTreeMap::new();
    for (n, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let caps = re.captures(line).ok_or_else(|| format!("{display}:{}: not KEY=#RRGGBB", n + 1))?;
        out.insert(caps[1].to_string(), caps[2].to_uppercase());
    }
    let missing: Vec<_> = REQUIRED.iter().filter(|k| !out.contains_key(**k)).copied().collect();
    if !missing.is_empty() { return Err(format!("{display} lacks {}", missing.join(", "))); }
    Ok(out)
}
/// Palette token mapping for the terminal UI. Values always come from the file.
pub fn make_theme(pal: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let pairs = [("primary", "AVALONOS_NEON"), ("secondary", "AVALONOS_ACCENT_DIM"), ("accent", "AVALONOS_ACCENT"), ("foreground", "AVALONOS_FG"), ("background", "AVALONOS_BG"), ("surface", "AVALONOS_BG_ALT"), ("panel", "AVALONOS_BORDER_IDLE"), ("boost", "AVALONOS_BG_ALT"), ("success", "AVALONOS_NEON"), ("warning", "AVALONOS_ACCENT_DIM"), ("error", "AVALONOS_ACCENT"), ("avalonos-security", "AVALONOS_ACCENT"), ("avalonos-neon", "AVALONOS_NEON"), ("avalonos-border", "AVALONOS_BORDER_IDLE"), ("footer-key-foreground", "AVALONOS_NEON"), ("block-cursor-background", "AVALONOS_NEON"), ("block-cursor-foreground", "AVALONOS_BG")];
    pairs.into_iter().filter_map(|(name, key)| pal.get(key).map(|v| (name.to_owned(), v.clone()))).collect()
}
pub fn install_theme() -> std::result::Result<BTreeMap<String, String>, String> {
    load_palette(Path::new(&palette_path())).map(|p| make_theme(&p)).map_err(|e| format!("AvalonOS palette unavailable ({e}); using the default theme."))
}
