use std::{fs, os::unix::fs::symlink};
use software_center::palette::*;
#[test]
fn palette_file_validation_and_theme() {
    let dir = tempfile_dir();
    let path = dir.join("palette.env");
    let content = "AVALONOS_BG=#0a1628\nAVALONOS_BG_ALT=#102445\nAVALONOS_BORDER_IDLE=#1a3a5c\nAVALONOS_FG=#d4ffd4\nAVALONOS_NEON=#39ff14\nAVALONOS_ACCENT=#c2185b\nAVALONOS_ACCENT_DIM=#8b1450\n";
    fs::write(&path, content).unwrap();
    let pal = load_palette(&path).unwrap(); assert_eq!(pal["AVALONOS_NEON"], "#39FF14");
    assert!(make_theme(&pal).values().all(|v| pal.values().any(|p| p == v)));
    let link = dir.join("link"); symlink(&path, &link).unwrap(); assert!(load_palette(&link).unwrap_err().contains("symlink"));
    for bad in ["#".repeat(65537), "AVALONOS_BG=$(rm -rf /)\n".into(), "AVALONOS_BG=#000000\n".into()] { fs::write(&path, bad).unwrap(); assert!(load_palette(&path).is_err()); }
    fs::remove_dir_all(dir).unwrap();
}
fn tempfile_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("uc-palette-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap(); dir
}
