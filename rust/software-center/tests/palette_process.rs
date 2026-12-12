use std::process::Command;
use software_center::palette::{install_theme, palette_path, PALETTE_ENV};

#[test]
fn palette_hook_requires_test_mode_and_missing_file_has_visible_error() {
    if let Ok(mode) = std::env::var("UC_PALETTE_CHILD") {
        if mode == "production" {
            assert_eq!(palette_path(), PALETTE_ENV);
        } else {
            let error = install_theme().unwrap_err();
            assert!(error.contains("AvalonOS palette unavailable"));
            assert!(error.contains("using the default theme"));
        }
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let missing = std::env::temp_dir().join(format!("uc-absent-palette-{}", std::process::id()));
    let _ = std::fs::remove_file(&missing);
    for mode in ["production", "test"] {
        let mut command = Command::new(&exe);
        command.args(["--exact", "palette_hook_requires_test_mode_and_missing_file_has_visible_error"])
            .env("UC_PALETTE_CHILD", mode)
            .env("AVALONOS_PALETTE_ENV", &missing);
        if mode == "production" { command.env_remove("AVALONOS_TEST_HOOKS"); }
        else { command.env("AVALONOS_TEST_HOOKS", "1"); }
        assert!(command.status().unwrap().success());
    }
}

#[test]
fn changed_palette_drives_theme_and_terminal_arguments() {
    use std::{fs, os::unix::fs::PermissionsExt};
    use software_center::palette::{load_palette, make_theme};
    let dir = std::env::temp_dir().join(format!("uc-palette-launch-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let palette = dir.join("palette.env");
    let term = dir.join("term");
    let out = dir.join("argv");
    fs::write(&palette, "AVALONOS_BG=#111111\nAVALONOS_BG_ALT=#222222\nAVALONOS_BORDER_IDLE=#333333\nAVALONOS_FG=#444444\nAVALONOS_NEON=#555555\nAVALONOS_ACCENT=#666666\nAVALONOS_ACCENT_DIM=#777777\n").unwrap();
    fs::write(&term, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$OUT\"\n").unwrap();
    fs::set_permissions(&term, fs::Permissions::from_mode(0o755)).unwrap();
    let theme = make_theme(&load_palette(&palette).unwrap());
    assert_eq!(theme["background"], "#111111");
    let launcher = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../overlay/usr/bin/avalonos-update-center-launch");
    let status = Command::new(launcher).env("AVALONOS_TEST_HOOKS", "1").env("AVALONOS_PALETTE_ENV", &palette).env("AVALONOS_TERM", &term).env("OUT", &out).env_remove("NIRI_SOCKET").status().unwrap();
    assert!(status.success());
    let args = fs::read_to_string(out).unwrap();
    let args: Vec<_> = args.lines().collect();
    assert_eq!(&args[..2], ["--class", "avalonos-update-center"]);
    assert_eq!(&args[args.len()-2..], ["-e", "/usr/bin/avalonos-update-center"]);
    assert!(args.contains(&"colors.primary.background=\"#111111\""));
    assert!(args.contains(&"colors.primary.foreground=\"#444444\""));
    assert!(args.contains(&"font.size=13.0"), "Update Center terminal font must be 13pt (0.3.0 A2)");
    assert_eq!(args.iter().filter(|arg| **arg == "-o").count(), 23);
    fs::remove_dir_all(dir).unwrap();
}
