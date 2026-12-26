//! Building blocks shared by the dashboard and the control panel.

use crate::theme::{self, Glyphs, Settings, Theme};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Clear, Padding, Paragraph};
use ratatui::Frame;

pub const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const WAVE: [&str; 12] = ["⣀", "⣄", "⣤", "⣦", "⣶", "⣷", "⣿", "⣷", "⣶", "⣦", "⣤", "⣄"];
const VENDOR: &str = "THUGSred Hacking Community";
/// Below this the layouts no longer make sense.
const MIN_SIZE: (u16, u16) = (60, 16);

/// How everything looks at this moment.
pub struct Look {
    pub theme: Theme,
    pub g: Glyphs,
    /// Counts drawn frames, for animation.
    pub tick: u64,
    pub settings: Settings,
}

impl Look {
    pub fn new(settings: Settings) -> Self {
        Self {
            theme: theme::load(&settings.theme),
            g: Glyphs {
                nerd: settings.nerd,
            },
            tick: 0,
            settings,
        }
    }

    /// Change the settings, apply them and remember them.
    pub fn change(&mut self, change: impl FnOnce(&mut Settings)) {
        change(&mut self.settings);
        self.settings.save();
        self.theme = theme::load(&self.settings.theme);
        self.g.nerd = self.settings.nerd;
    }

    pub fn spinner(&self) -> &'static str {
        SPINNER[self.tick as usize % SPINNER.len()]
    }
}

pub fn s(fg: Color) -> Style {
    Style::default().fg(fg)
}

pub fn bold(fg: Color) -> Style {
    s(fg).add_modifier(Modifier::BOLD)
}

/// Shorten text to `width` columns, marking the cut.
pub fn truncate(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_string();
    }
    let mut t: String = text.chars().take(width.saturating_sub(1)).collect();
    if width > 0 {
        t.push('…');
    }
    t
}

/// 1234 -> "1,234".
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out
}

/// "1 cell", "2 cells".
pub fn count(n: usize, what: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{} {what}{s}", grouped(n as u64))
}

pub fn panel<'a>(look: &Look, title: &str) -> Block<'a> {
    let t = &look.theme;
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(s(t.border))
        .style(Style::default().bg(t.panel).fg(t.fg))
        .title(Span::styled(format!(" {title} "), bold(t.accent)))
        .padding(Padding::horizontal(1))
}

/// Draw a panel and return the area inside it.
pub fn framed(f: &mut Frame, look: &Look, title: &str, area: Rect) -> Rect {
    let block = panel(look, title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    inner
}

/// A label and its value.
pub fn kv<'a>(look: &Look, k: &str, v: impl Into<String>) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{k:<13}"), s(look.theme.dim)),
        Span::styled(v.into(), s(look.theme.fg)),
    ])
}

/// A label and a value that matters.
pub fn kvc<'a>(look: &Look, k: &str, v: impl Into<String>, c: Color) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{k:<13}"), s(look.theme.dim)),
        Span::styled(v.into(), bold(c)),
    ])
}

/// Animated braille wave, `n` cells wide.
pub fn wave(tick: u64, n: usize) -> String {
    (0..n)
        .map(|i| WAVE[(tick as usize + i * 2) % WAVE.len()])
        .collect()
}

pub fn lerp(a: Color, b: Color, t: f64) -> Color {
    match (a, b) {
        (Color::Rgb(r1, g1, b1), Color::Rgb(r2, g2, b2)) => {
            let m =
                |x: u8, y: u8| (x as f64 + (y as f64 - x as f64) * t.clamp(0.0, 1.0)).round() as u8;
            Color::Rgb(m(r1, r2), m(g1, g2), m(b1, b2))
        }
        _ if t < 0.5 => a,
        _ => b,
    }
}

/// Bar whose filled part runs from one colour to another.
pub fn gradient_bar<'a>(
    look: &Look,
    share: f64,
    width: usize,
    from: Color,
    to: Color,
) -> Vec<Span<'a>> {
    let filled = (share.clamp(0.0, 1.0) * width as f64).round() as usize;
    (0..width)
        .map(|i| {
            if i < filled {
                Span::styled("━", s(lerp(from, to, i as f64 / width as f64)))
            } else {
                Span::styled("─", s(look.theme.border))
            }
        })
        .collect()
}

/// Solid bar in eighths of a cell.
pub fn mini_bar(share: f64, width: usize) -> String {
    const B: [&str; 9] = [" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"];
    let total = (share.clamp(0.0, 1.0) * width as f64 * 8.0).round() as usize;
    (0..width)
        .map(|i| B[total.saturating_sub(i * 8).min(8)])
        .collect()
}

pub fn pill<'a>(look: &Look, text: &str, bg: Color) -> Vec<Span<'a>> {
    let fg = match look.theme.bg {
        Color::Reset => Color::Black,
        c => c,
    };
    vec![
        Span::styled(look.g.cap_l(), s(bg)),
        Span::styled(format!(" {text} "), bold(fg).bg(bg)),
        Span::styled(look.g.cap_r(), s(bg)),
    ]
}

/// A number with its meaning under it.
pub fn tile(
    f: &mut Frame,
    look: &Look,
    area: Rect,
    label: &str,
    value: String,
    sub: String,
    color: Color,
) {
    let t = &look.theme;
    let lines = vec![
        Line::from(Span::styled(value, bold(color))),
        Line::from(Span::styled(label.to_string(), s(t.fg))),
        Line::from(Span::styled(sub, s(t.dim))),
    ];
    f.render_widget(
        Paragraph::new(lines).alignment(Alignment::Center).block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(s(t.border))
                .style(Style::default().bg(t.panel)),
        ),
        area,
    );
}

/// Counts as bars, each with its share of the total.
pub fn bar_list<'a>(look: &Look, items: &[(&str, u64, Color)], width: usize) -> Vec<Line<'a>> {
    let t = &look.theme;
    let max = items.iter().map(|x| x.1).max().unwrap_or(1).max(1);
    let total = items.iter().map(|x| x.1).sum::<u64>().max(1);
    let label = (width / 2).clamp(6, 22);
    let bar = width.saturating_sub(label + 17).max(4);
    items
        .iter()
        .map(|(k, n, color)| {
            Line::from(vec![
                Span::styled(format!("{:<label$} ", truncate(k, label)), s(t.fg)),
                Span::styled(mini_bar(*n as f64 / max as f64, bar), s(*color)),
                Span::styled(
                    format!(
                        " {:>9} {:>3.0}%",
                        grouped(*n),
                        *n as f64 * 100.0 / total as f64
                    ),
                    s(t.dim),
                ),
            ])
        })
        .collect()
}

pub fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let (w, h) = (w.min(area.width), h.min(area.height));
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

/// Visible window [start, end) that keeps `sel` on screen.
pub fn window(sel: usize, len: usize, height: usize) -> (usize, usize) {
    if len <= height {
        return (0, len);
    }
    let start = sel.saturating_sub(height / 2).min(len - height);
    (start, start + height)
}

/// The two-row header: logo, context and state, then the tabs.
pub struct Header<'a> {
    pub context: String,
    /// The state, as pills on the right.
    pub pills: Vec<(String, Color)>,
    /// Icon and name of each tab, and which one is open.
    pub tabs: Option<(&'a [(&'a str, &'a str)], usize)>,
}

/// The footer: what is going on, and figures on the right.
pub struct Footer {
    /// Shows the animated wave.
    pub working: bool,
    pub icon: (String, Style),
    pub text: String,
    pub chips: Vec<(String, Color)>,
}

/// Paint the background, header and footer. Returns the area between them, or
/// `None` if the terminal is too small to show anything useful.
pub fn frame(f: &mut Frame, look: &Look, header: Header, footer: Footer) -> Option<Rect> {
    let t = &look.theme;
    let area = f.area();
    f.render_widget(
        Block::default().style(Style::default().bg(t.bg).fg(t.fg)),
        area,
    );
    if area.width < MIN_SIZE.0 || area.height < MIN_SIZE.1 {
        let text = format!(
            "Terminal too small: cellcap needs {}×{}",
            MIN_SIZE.0, MIN_SIZE.1
        );
        f.render_widget(
            Paragraph::new(text)
                .alignment(Alignment::Center)
                .style(s(t.warn)),
            centered(area, area.width, 1),
        );
        return None;
    }
    let [top, bar, body, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);

    let mut right = Vec::new();
    for (text, color) in &header.pills {
        right.extend(pill(look, text, *color));
        right.push(Span::raw(" "));
    }
    if area.width >= 100 {
        right.push(Span::styled(format!("{VENDOR} "), s(t.dim)));
    }
    right.push(Span::styled(
        concat!("v", env!("CARGO_PKG_VERSION"), " "),
        bold(t.accent2),
    ));
    let used: usize = right.iter().map(Span::width).sum();
    let room = (area.width as usize).saturating_sub(used + 14);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!(" {}", look.g.logo()), bold(t.accent)),
            Span::styled("CELL", bold(t.accent)),
            Span::styled("CAP", bold(t.accent2)),
            Span::raw("  "),
            Span::styled(truncate(&header.context, room), s(t.fg)),
        ])),
        top,
    );
    f.render_widget(
        Paragraph::new(Line::from(right)).alignment(Alignment::Right),
        top,
    );

    match header.tabs {
        Some((tabs, open)) => {
            let compact = area.width < 90;
            let mut spans = vec![Span::raw(" ")];
            for (i, (icon, name)) in tabs.iter().enumerate() {
                let name = if compact && i != open && !icon.is_empty() {
                    ""
                } else {
                    name
                };
                let label = format!("{} {icon}{name}", i + 1);
                if i == open {
                    spans.extend(pill(look, label.trim_end(), t.accent));
                } else {
                    let gap = if compact { " " } else { "  " };
                    spans.push(Span::styled(
                        format!("{gap}{}{gap}", label.trim_end()),
                        s(t.dim),
                    ));
                }
            }
            f.render_widget(Paragraph::new(Line::from(spans)), bar);
        }
        None => f.render_widget(
            Paragraph::new(Span::styled("─".repeat(area.width as usize), s(t.border))),
            bar,
        ),
    }

    let mut right: Vec<Span> = Vec::new();
    for (text, color) in &footer.chips {
        right.push(Span::styled(" │ ", s(t.border)));
        right.push(Span::styled(text.clone(), s(*color)));
    }
    right.push(Span::raw(" "));
    let used = right.iter().map(Span::width).sum::<usize>() as u16;
    let mut left = vec![
        Span::raw(" "),
        Span::styled(footer.icon.0, footer.icon.1),
        Span::raw(" "),
    ];
    if footer.working {
        left.push(Span::styled(
            format!("{} ", wave(look.tick, 4)),
            s(t.accent2),
        ));
    }
    let room = area.width.saturating_sub(used + 9) as usize;
    left.push(Span::styled(truncate(&footer.text, room), s(t.fg)));
    f.render_widget(
        Paragraph::new(Line::from(left)).style(Style::default().bg(t.panel)),
        foot,
    );
    let used = used.min(area.width);
    f.render_widget(
        Paragraph::new(Line::from(right)).alignment(Alignment::Right),
        Rect {
            x: foot.x + foot.width - used,
            width: used,
            ..foot
        },
    );
    Some(body)
}

/// A framed box over the rest of the screen; returns the area inside it.
pub fn popup(f: &mut Frame, look: &Look, title: &str, hint: &str, w: u16, h: u16) -> Rect {
    let t = &look.theme;
    let area = centered(f.area(), w, h);
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(s(t.accent))
        .style(Style::default().bg(t.panel).fg(t.fg))
        .title(Span::styled(format!(" {title} "), bold(t.accent)))
        .title_bottom(
            Line::from(Span::styled(format!(" {hint} "), s(t.dim))).alignment(Alignment::Right),
        )
        .padding(Padding::new(2, 2, 1, 0));
    let inner = block.inner(area);
    f.render_widget(Clear, area);
    f.render_widget(block, area);
    inner
}

/// Keys and what they do, under headings. An empty key makes a heading.
pub fn help(f: &mut Frame, look: &Look, rows: &[(&str, &str)], scroll: u16) {
    let t = &look.theme;
    let lines: Vec<Line> = rows
        .iter()
        .enumerate()
        .flat_map(|(i, (key, text))| {
            if key.is_empty() {
                let gap = (i > 0).then(Line::default);
                gap.into_iter()
                    .chain([Line::from(Span::styled(text.to_string(), bold(t.accent2)))])
                    .collect::<Vec<_>>()
            } else {
                vec![Line::from(vec![
                    Span::styled(format!("{key:<18}"), bold(t.accent)),
                    Span::styled(text.to_string(), s(t.fg)),
                ])]
            }
        })
        .collect();
    let h = (lines.len() as u16 + 3).min(f.area().height);
    let most = (lines.len() as u16).saturating_sub(h.saturating_sub(3));
    let inner = popup(
        f,
        look,
        concat!("Help: cellcap ", env!("CARGO_PKG_VERSION")),
        "↑↓ scroll · any other key closes",
        f.area().width.saturating_sub(4).min(96),
        h,
    );
    f.render_widget(Paragraph::new(lines).scroll((scroll.min(most), 0)), inner);
}

/// The settings box: theme and icons.
pub fn settings(f: &mut Frame, look: &Look, sel: usize) {
    let t = &look.theme;
    let title = format!("{}Settings", look.g.settings());
    let inner = popup(f, look, &title, "↑↓ select · ←→ change · Esc close", 64, 9);
    let icons = if look.g.nerd {
        "Nerd Font"
    } else {
        "plain Unicode"
    };
    let rows = [
        ("Colour theme", look.theme.name, "saved for next time"),
        (
            "Icons",
            icons,
            "Nerd Font icons need such a font in the terminal",
        ),
    ];
    let mut lines: Vec<Line> = rows
        .iter()
        .enumerate()
        .map(|(i, (label, value, _))| {
            let row = if i == sel {
                Style::default().bg(t.sel_bg).fg(t.sel_fg)
            } else {
                s(t.fg)
            };
            Line::from(vec![
                Span::styled(if i == sel { "▌ " } else { "  " }, s(t.accent)),
                Span::styled(format!("{label:<20}"), row),
                Span::styled(format!(" ‹ {value} ›"), bold(t.accent2)),
            ])
        })
        .collect();
    lines.push(Line::default());
    lines.push(Line::from(Span::styled(
        format!("  {}", rows[sel.min(1)].2),
        s(t.dim),
    )));
    f.render_widget(Paragraph::new(lines), inner);
}

/// A short message in the top right corner.
pub fn toast(f: &mut Frame, look: &Look, text: &str, color: Color) {
    let area = f.area();
    let w = (text.chars().count() as u16 + 4).min(area.width.saturating_sub(4));
    let r = Rect {
        x: area.width.saturating_sub(w + 2),
        y: 2.min(area.height),
        width: w,
        height: 3.min(area.height.saturating_sub(2)),
    };
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(truncate(text, w.saturating_sub(4) as usize))
            .style(Style::default().fg(look.theme.fg).bg(look.theme.panel))
            .block(
                Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(s(color))
                    .padding(Padding::horizontal(1)),
            ),
        r,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_helpers() {
        assert_eq!(truncate("cellcap", 7), "cellcap");
        assert_eq!(truncate("cellcap", 4), "cel…");
        assert_eq!(truncate("cellcap", 0), "");
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(1234567), "1,234,567");
        assert_eq!(mini_bar(0.5, 4), "██  ");
        assert_eq!(wave(3, 5).chars().count(), 5);
    }

    #[test]
    fn window_keeps_the_selection_visible() {
        assert_eq!(window(3, 5, 10), (0, 5));
        for sel in 0..50 {
            let (a, b) = window(sel, 50, 8);
            assert!((a..b).contains(&sel) && b - a == 8);
        }
    }
}
