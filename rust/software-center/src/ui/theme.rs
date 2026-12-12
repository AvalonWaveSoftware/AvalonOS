//! Convert the shared AvalonOS palette into terminal colors.
use ratatui::style::Color;
use software_center::palette;

/// Colors used by the terminal and the optional fallback warning.
pub struct Theme {
    pub fg: Color,
    pub bg: Color,
    pub accent: Color,
    pub primary: Color,
    pub warning: Option<String>,
}

fn color(hex: &str) -> Color {
    let n = u32::from_str_radix(hex.trim_start_matches('#'), 16).unwrap_or(0);
    Color::Rgb((n >> 16) as u8, (n >> 8) as u8, n as u8)
}

/// Use the same file and validation as the backend's palette implementation.
pub fn load() -> Theme {
    match palette::install_theme() {
        Ok(tokens) => Theme {
            fg: color(&tokens["foreground"]),
            bg: color(&tokens["background"]),
            accent: color(&tokens["accent"]),
            primary: color(&tokens["primary"]),
            warning: None,
        },
        Err(warning) => Theme {
            fg: Color::Reset,
            bg: Color::Reset,
            accent: Color::Reset,
            primary: Color::Reset,
            warning: Some(warning),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn converts_palette_tokens() {
        assert_eq!(color("#123456"), Color::Rgb(0x12, 0x34, 0x56));
    }
}
