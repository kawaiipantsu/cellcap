//! Colours and symbols of the terminal interface, and the user's choice of them.
//!
//! The palettes and layout follow THUGSred TorrentDigger, so the tools look
//! alike.

use ratatui::style::Color;
use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct Theme {
    pub name: &'static str,
    pub bg: Color,
    pub panel: Color,
    pub fg: Color,
    pub dim: Color,
    pub border: Color,
    pub accent: Color,
    pub accent2: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
    pub info: Color,
    pub sel_bg: Color,
    pub sel_fg: Color,
}

// name, bg, panel, fg, dim, border, accent, accent2, ok, warn, err, info, sel_bg, sel_fg
const BUILTIN: &[[&str; 14]] = &[
    [
        "styx", "#0b0e14", "#10141c", "#c9d1d9", "#5c6773", "#273142", "#39d0d8", "#c678dd",
        "#7ee787", "#e3b341", "#ff6b6b", "#58a6ff", "#1c2a3d", "#ffffff",
    ],
    [
        "thugsred", "#0d0b0c", "#151112", "#d6cdcd", "#75666a", "#3a2a2e", "#ff4655", "#ffb454",
        "#78dc82", "#e3b341", "#ff7b72", "#6fb3d2", "#38191e", "#ffffff",
    ],
    [
        "tokyonight",
        "#1a1b26",
        "#1f2335",
        "#c0caf5",
        "#565f89",
        "#3b4261",
        "#7aa2f7",
        "#bb9af7",
        "#9ece6a",
        "#e0af68",
        "#f7768e",
        "#7dcfff",
        "#283457",
        "#ffffff",
    ],
    [
        "catppuccin",
        "#1e1e2e",
        "#181825",
        "#cdd6f4",
        "#6c7086",
        "#45475a",
        "#89b4fa",
        "#f5c2e7",
        "#a6e3a1",
        "#f9e2af",
        "#f38ba8",
        "#94e2d5",
        "#313244",
        "#ffffff",
    ],
    [
        "gruvbox", "#282828", "#32302f", "#ebdbb2", "#928374", "#504945", "#fabd2f", "#d3869b",
        "#b8bb26", "#fe8019", "#fb4934", "#83a598", "#3c3836", "#fbf1c7",
    ],
    [
        "nord", "#2e3440", "#3b4252", "#d8dee9", "#616e88", "#4c566a", "#88c0d0", "#b48ead",
        "#a3be8c", "#ebcb8b", "#bf616a", "#81a1c1", "#434c5e", "#eceff4",
    ],
    [
        "dracula", "#282a36", "#21222c", "#f8f8f2", "#6272a4", "#44475a", "#bd93f9", "#ff79c6",
        "#50fa7b", "#f1fa8c", "#ff5555", "#8be9fd", "#44475a", "#ffffff",
    ],
    [
        "matrix", "#000000", "#020a02", "#33ff66", "#1f7a33", "#0f5f24", "#00ff41", "#b6ff00",
        "#00ff41", "#d0ff00", "#ff3333", "#66ffaa", "#0a3d16", "#ccffcc",
    ],
    [
        "ember", "#120c0a", "#1a110e", "#e8d5c4", "#7a6255", "#3d2a22", "#ff7a3d", "#ffb454",
        "#a8cc8c", "#ffcf6e", "#ff4d4d", "#6fb3d2", "#33201a", "#ffffff",
    ],
    [
        "daylight", "#fafafa", "#f0f0f0", "#383a42", "#a0a1a7", "#c8c8c8", "#0184bc", "#a626a4",
        "#50a14f", "#c18401", "#e45649", "#4078f2", "#dcdcdc", "#000000",
    ],
    [
        "terminal", "reset", "reset", "reset", "darkgray", "darkgray", "cyan", "magenta", "green",
        "yellow", "red", "blue", "darkgray", "white",
    ],
];

fn color(s: &str) -> Option<Color> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix('#') {
        if h.len() == 6 {
            let v = u32::from_str_radix(h, 16).ok()?;
            return Some(Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8));
        }
        return None;
    }
    Some(match s.to_ascii_lowercase().as_str() {
        "reset" => Color::Reset,
        "red" => Color::Red,
        "green" => Color::Green,
        "yellow" => Color::Yellow,
        "blue" => Color::Blue,
        "magenta" => Color::Magenta,
        "cyan" => Color::Cyan,
        "darkgray" => Color::DarkGray,
        "white" => Color::White,
        _ => return None,
    })
}

/// The names of all themes, the default first.
pub fn names() -> impl Iterator<Item = &'static str> {
    BUILTIN.iter().map(|r| r[0])
}

/// A theme by name; the default if there is none of that name.
pub fn load(name: &str) -> Theme {
    let r = BUILTIN.iter().find(|r| r[0] == name).unwrap_or(&BUILTIN[0]);
    let c = |i: usize| color(r[i]).unwrap_or(Color::Reset);
    Theme {
        name: r[0],
        bg: c(1),
        panel: c(2),
        fg: c(3),
        dim: c(4),
        border: c(5),
        accent: c(6),
        accent2: c(7),
        ok: c(8),
        warn: c(9),
        err: c(10),
        info: c(11),
        sel_bg: c(12),
        sel_fg: c(13),
    }
}

/// Icon set: Nerd Font glyphs, or plain Unicode that every font has.
#[derive(Clone, Copy)]
pub struct Glyphs {
    pub nerd: bool,
}

macro_rules! glyph {
    ($($name:ident => $nerd:expr, $plain:expr;)*) => {
        impl Glyphs {
            $(pub fn $name(&self) -> &'static str { if self.nerd { $nerd } else { $plain } })*
        }
    };
}

glyph! {
    logo => "\u{f012} ", "◈ ";
    overview => "\u{f0e4} ", "";
    live => "\u{f0e7} ", "";
    cell => "\u{f012} ", "";
    radio => "\u{f2db} ", "";
    files => "\u{f07b} ", "";
    log => "\u{f120} ", "";
    settings => "\u{f013} ", "";
    ok => "\u{f00c}", "✓";
    err => "\u{f00d}", "✗";
    warn => "\u{f071}", "!";
    info => "\u{f05a}", "•";
    clock => "\u{f017} ", "";
    shield => "\u{f132} ", "";
    search => "\u{f002} ", "> ";
    cap_l => "\u{e0b6}", "";
    cap_r => "\u{e0b4}", "";
}

/// What the user picked, kept in `~/.config/cellcap/ui.conf`.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub theme: String,
    pub nerd: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: BUILTIN[0][0].to_string(),
            nerd: false,
        }
    }
}

impl Settings {
    fn path() -> Option<PathBuf> {
        let dir = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| Some(PathBuf::from(std::env::var_os("HOME")?).join(".config")))?;
        Some(dir.join("cellcap/ui.conf"))
    }

    fn parse(text: &str) -> Self {
        let mut s = Self::default();
        for (key, value) in text.lines().filter_map(|l| l.split_once('=')) {
            let value = value.trim();
            match key.trim() {
                "theme" if names().any(|n| n == value) => s.theme = value.to_string(),
                "nerd_fonts" => s.nerd = value == "true",
                _ => {}
            }
        }
        s
    }

    pub fn load() -> Self {
        Self::path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|t| Self::parse(&t))
            .unwrap_or_default()
    }

    /// Remember the choice. Failing to is not worth an interruption.
    pub fn save(&self) {
        if let Some(p) = Self::path() {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(
                p,
                format!("theme = {}\nnerd_fonts = {}\n", self.theme, self.nerd),
            );
        }
    }

    /// Move to the next or previous theme.
    pub fn cycle(&mut self, back: bool) {
        let all: Vec<&str> = names().collect();
        let at = all.iter().position(|n| *n == self.theme).unwrap_or(0);
        let step = if back { all.len() - 1 } else { 1 };
        self.theme = all[(at + step) % all.len()].to_string();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_theme_colour_is_valid() {
        for r in BUILTIN {
            assert!(r[1..].iter().all(|c| color(c).is_some()), "{}", r[0]);
        }
        assert_eq!(load("no such theme").name, "styx");
    }

    #[test]
    fn settings_are_read_back() {
        let s = Settings::parse("theme = nord\nnerd_fonts = true\nother = 1\n");
        assert_eq!((s.theme.as_str(), s.nerd), ("nord", true));
        assert_eq!(Settings::parse("theme = gone"), Settings::default());
        let mut s = Settings::default();
        s.cycle(true);
        s.cycle(false);
        assert_eq!(s, Settings::default());
    }
}
