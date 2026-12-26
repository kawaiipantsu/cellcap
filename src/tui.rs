//! The interactive terminal dashboard (ratatui).
//!
//! The capture loop runs on another thread and fills the shared [`Model`];
//! this draws a snapshot of it several times a second and handles the keyboard.
//! It only reads: quitting here asks the capture loop to stop, it does not touch
//! the radio directly. The look is shared with the control panel through
//! [`crate::widgets`].

use crate::live::Tone;
use crate::model::{CellStat, FeedLine, Level, Model, Phase, RadioState, Snapshot, Tech};
use crate::theme::Settings;
use crate::widgets::*;
use crate::{e212, freq, inspect, request_rescan, request_stop, stopping};
use anyhow::Result;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::Frame;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const TABS: [&str; 6] = ["Overview", "Live", "Cells", "Radios", "Captures", "Log"];
const LIVE: usize = 1;
const CELLS: usize = 2;
const CAPTURES: usize = 4;
const LOG: usize = 5;
const SORTS: [&str; 3] = ["frames", "signal", "ARFCN"];
/// Seconds of reception history to keep.
const HISTORY: usize = 600;

const HELP: &[(&str, &str)] = &[
    ("", "Navigation"),
    ("1-6  Tab  ←→", "switch tab"),
    ("↑↓ j k  PgUp/Dn", "move or scroll"),
    ("g / G", "top / bottom; G also follows new lines again"),
    ("q  Esc  Ctrl-C", "stop capturing and quit"),
    ("", "Capture"),
    ("r", "scan again for cells, on every radio that scans"),
    ("", "Live"),
    ("/", "show only lines containing a text; Enter keeps it"),
    ("c", "clear the filter"),
    ("", "Cells and captures"),
    ("s", "Cells: sort by frames, signal or ARFCN"),
    ("Enter", "Captures: summarise the selected file"),
    ("", "Appearance"),
    ("t", "next colour theme"),
    (",  F2", "settings: theme and icons"),
];

/// Redirects this process's stderr into the dashboard log for as long as it is
/// held, so lines the capture loop and its helpers print do not corrupt the
/// terminal. Restores the original stderr when dropped.
pub struct StderrGuard {
    saved: i32,
    write_fd: i32,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Drop for StderrGuard {
    fn drop(&mut self) {
        // SAFETY: these are our own file descriptors; dup2/close on them is
        // valid and restores stderr to what it was before.
        unsafe {
            libc::dup2(self.saved, libc::STDERR_FILENO);
            libc::close(self.saved);
            libc::close(self.write_fd);
        }
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
    }
}

/// Send everything written to stderr to the model's log instead. The reader
/// thread ends when the guard is dropped and the write end is closed.
pub fn capture_stderr(model: Arc<Model>) -> StderrGuard {
    use std::io::{BufRead, BufReader};
    use std::os::fd::FromRawFd;

    let mut fds = [0i32; 2];
    // SAFETY: pipe() fills the two-element array; failure leaves stderr as is.
    let (read_fd, write_fd, saved) = unsafe {
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            // Could not set up the pipe: leave stderr alone.
            return StderrGuard {
                saved: -1,
                write_fd: -1,
                reader: None,
            };
        }
        let saved = libc::dup(libc::STDERR_FILENO);
        libc::dup2(fds[1], libc::STDERR_FILENO);
        (fds[0], fds[1], saved)
    };
    let reader = std::thread::spawn(move || {
        // SAFETY: read_fd is a valid fd this thread now owns.
        let file = unsafe { std::fs::File::from_raw_fd(read_fd) };
        let mut lines = BufReader::new(file);
        let mut line = String::new();
        loop {
            line.clear();
            match lines.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let t = line.trim_end();
                    let (level, text) = if let Some(s) = t.strip_prefix("warning: ") {
                        (Level::Warn, s)
                    } else if let Some(s) = t.strip_prefix("info: ") {
                        (Level::Info, s)
                    } else {
                        (Level::Info, t)
                    };
                    if !text.is_empty() {
                        model.log(level, text);
                    }
                }
            }
        }
    });
    StderrGuard {
        saved,
        write_fd,
        reader: Some(reader),
    }
}

/// A capture file on disk, for the Captures tab.
struct FileRow {
    name: String,
    bytes: u64,
    modified: Option<SystemTime>,
}

fn human_bytes(n: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn human_dur(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
}

/// List this tool's capture files in a directory, newest first.
fn capture_files(dir: &str) -> (Vec<FileRow>, u64) {
    let mut rows: Vec<FileRow> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !(name.starts_with("cellcap-gsm-") && name.ends_with(".pcapng")) {
                continue;
            }
            let meta = e.metadata().ok();
            rows.push(FileRow {
                name,
                bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                modified: meta.and_then(|m| m.modified().ok()),
            });
        }
    }
    let total = rows.iter().map(|r| r.bytes).sum();
    rows.sort_by_key(|a| std::cmp::Reverse(a.modified));
    (rows, total)
}

enum Popup {
    None,
    Help {
        scroll: u16,
    },
    Settings {
        sel: usize,
    },
    /// Summary of a capture file, once it is ready.
    Report {
        name: String,
        text: Arc<Mutex<Option<String>>>,
        scroll: u16,
    },
}

/// Frames per second of each radio.
#[derive(Default)]
struct Rates {
    last: Vec<u64>,
    at: Option<Instant>,
    history: Vec<VecDeque<u64>>,
}

impl Rates {
    /// Add a reading once a second.
    fn update(&mut self, radios: &[RadioState]) {
        let now: Vec<u64> = radios.iter().map(|r| r.counts.frames()).collect();
        if self
            .at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        if self.at.is_some() {
            for (h, (now, last)) in self.history.iter_mut().zip(now.iter().zip(&self.last)) {
                h.push_back(now.saturating_sub(*last));
                if h.len() > HISTORY {
                    h.pop_front();
                }
            }
        } else {
            self.history = vec![VecDeque::new(); now.len()];
        }
        self.last = now;
        self.at = Some(Instant::now());
    }

    /// The last `n` seconds of one radio, or of all together.
    fn recent(&self, radio: Option<usize>, n: usize) -> Vec<u64> {
        let of = |h: &VecDeque<u64>| -> Vec<u64> {
            h.iter().skip(h.len().saturating_sub(n)).copied().collect()
        };
        match radio {
            Some(i) => self.history.get(i).map(of).unwrap_or_default(),
            None => {
                let all: Vec<Vec<u64>> = self.history.iter().map(of).collect();
                let len = all.first().map_or(0, Vec::len);
                (0..len).map(|i| all.iter().map(|h| h[i]).sum()).collect()
            }
        }
    }

    /// Frames per second over the last few seconds.
    fn now(&self, radio: Option<usize>) -> u64 {
        let r = self.recent(radio, 3);
        r.iter().sum::<u64>() / r.len().max(1) as u64
    }
}

struct App {
    look: Look,
    tab: usize,
    /// First line shown (Live, Log) or row selected (Cells, Captures), by tab.
    cursor: [usize; TABS.len()],
    /// Live and Log keep up with new lines.
    follow: [bool; TABS.len()],
    /// The selected cell stays selected when the order changes.
    cell: Option<(u16, u16, u16)>,
    sort: usize,
    filter: String,
    editing: bool,
    popup: Popup,
    toast: Option<(String, Instant, Color)>,
    rates: Rates,
    files: Vec<FileRow>,
    files_total: u64,
    files_at: Option<Instant>,
    /// Rows the open list can show, for paging.
    page: usize,
}

fn key_of(c: &CellStat) -> (u16, u16, u16) {
    (c.arfcn, c.cell.lac, c.cell.cid)
}

impl App {
    fn new(settings: Settings) -> Self {
        Self {
            look: Look::new(settings),
            tab: 0,
            cursor: [0; TABS.len()],
            follow: [true; TABS.len()],
            cell: None,
            sort: 0,
            filter: String::new(),
            editing: false,
            popup: Popup::None,
            toast: None,
            rates: Rates::default(),
            files: Vec::new(),
            files_total: 0,
            files_at: None,
            page: 10,
        }
    }

    /// Take in what changed since the last frame.
    fn update(&mut self, snap: &mut Snapshot) {
        self.look.tick = self.look.tick.wrapping_add(1);
        self.rates.update(&snap.radios);
        match self.sort {
            1 => snap.cells.sort_by_key(|c| std::cmp::Reverse(c.signal_dbm)),
            2 => snap.cells.sort_by_key(|c| c.arfcn),
            _ => {}
        }
        let at = self
            .cell
            .and_then(|k| snap.cells.iter().position(|c| key_of(c) == k));
        self.cursor[CELLS] = at
            .unwrap_or(self.cursor[CELLS])
            .min(snap.cells.len().saturating_sub(1));
        self.cell = snap.cells.get(self.cursor[CELLS]).map(key_of);
        if let Some(dir) = &snap.output {
            if self
                .files_at
                .is_none_or(|t| t.elapsed() > Duration::from_secs(1))
            {
                (self.files, self.files_total) = capture_files(dir);
                self.files_at = Some(Instant::now());
            }
        }
        self.cursor[CAPTURES] = self.cursor[CAPTURES].min(self.files.len().saturating_sub(1));
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.1.elapsed() > Duration::from_secs(4))
        {
            self.toast = None;
        }
    }

    fn toast(&mut self, text: impl Into<String>, color: Color) {
        self.toast = Some((text.into(), Instant::now(), color));
    }

    /// Move the cursor of the open tab.
    fn step(&mut self, by: isize) {
        let c = &mut self.cursor[self.tab];
        *c = c.saturating_add_signed(by);
        self.follow[self.tab] = false;
        if self.tab == CELLS {
            self.cell = None;
        }
    }

    /// Summarise the selected capture file on another thread.
    fn open_report(&mut self, dir: Option<&str>) {
        let (Some(dir), Some(file)) = (dir, self.files.get(self.cursor[CAPTURES])) else {
            return;
        };
        let path = std::path::Path::new(dir).join(&file.name);
        let text = Arc::new(Mutex::new(None));
        let slot = text.clone();
        self.popup = Popup::Report {
            name: file.name.clone(),
            text,
            scroll: 0,
        };
        std::thread::spawn(move || {
            let r = inspect::report(&path).unwrap_or_else(|e| format!("{e:#}"));
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
        });
    }

    /// Handle a key. Returns true to quit.
    fn key(&mut self, k: KeyEvent, output: Option<&str>) -> bool {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return true;
        }
        let scrolled = |scroll: u16| match k.code {
            KeyCode::Up | KeyCode::Char('k') => Some(scroll.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Some(scroll.saturating_add(1)),
            KeyCode::PageUp => Some(scroll.saturating_sub(10)),
            KeyCode::PageDown => Some(scroll.saturating_add(10)),
            _ => None,
        };
        match &mut self.popup {
            Popup::None => {}
            Popup::Help { scroll } | Popup::Report { scroll, .. } => {
                match scrolled(*scroll) {
                    Some(to) => *scroll = to,
                    None => self.popup = Popup::None,
                }
                return false;
            }
            Popup::Settings { sel } => {
                match k.code {
                    KeyCode::Up | KeyCode::Down | KeyCode::Tab => *sel = 1 - *sel,
                    KeyCode::Left | KeyCode::Right | KeyCode::Enter | KeyCode::Char(' ') => {
                        let (theme, back) = (*sel == 0, k.code == KeyCode::Left);
                        self.look.change(|s| match theme {
                            true => s.cycle(back),
                            false => s.nerd = !s.nerd,
                        });
                    }
                    _ => self.popup = Popup::None,
                }
                return false;
            }
        }
        if self.editing {
            match k.code {
                KeyCode::Enter => self.editing = false,
                KeyCode::Esc => {
                    self.editing = false;
                    self.filter.clear();
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            return false;
        }
        let page = self.page.max(1) as isize;
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.tab = (self.tab + 1) % TABS.len()
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.tab = (self.tab + TABS.len() - 1) % TABS.len()
            }
            KeyCode::Char(c @ '1'..='6') => self.tab = c as usize - '1' as usize,
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::PageUp => self.step(-page),
            KeyCode::PageDown => self.step(page),
            KeyCode::Home | KeyCode::Char('g') => self.step(isize::MIN),
            KeyCode::End | KeyCode::Char('G') => {
                self.step(isize::MAX);
                self.follow[self.tab] = true;
            }
            KeyCode::Char('r') => {
                request_rescan();
                self.toast("Scanning again", self.look.theme.info);
            }
            KeyCode::Char('/') => {
                self.tab = LIVE;
                self.editing = true;
            }
            KeyCode::Char('c') => self.filter.clear(),
            KeyCode::Char('s') if self.tab == CELLS => {
                self.sort = (self.sort + 1) % SORTS.len();
            }
            KeyCode::Enter if self.tab == CAPTURES => self.open_report(output),
            KeyCode::Char('t') => {
                self.look.change(|s| s.cycle(false));
                self.toast(
                    format!("Theme: {}", self.look.theme.name),
                    self.look.theme.accent,
                );
            }
            KeyCode::Char(',') | KeyCode::F(2) => self.popup = Popup::Settings { sel: 0 },
            KeyCode::Char('?') | KeyCode::F(1) => self.popup = Popup::Help { scroll: 0 },
            _ => {}
        }
        false
    }
}

/// Run the dashboard until the user quits or the capture loop finishes.
pub fn run(model: Arc<Model>, finished: Arc<AtomicBool>) -> Result<()> {
    let mut terminal = ratatui::init();
    let mut app = App::new(Settings::load());
    let result = (|| -> Result<()> {
        'draw: loop {
            let mut snap = model.snapshot();
            app.update(&mut snap);
            terminal.draw(|f| draw(f, &mut app, &snap))?;
            if finished.load(Ordering::Relaxed) || stopping() {
                break;
            }
            let next = Instant::now() + Duration::from_millis(100);
            while event::poll(next.saturating_duration_since(Instant::now()))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press && app.key(k, snap.output.as_deref()) {
                        break 'draw;
                    }
                }
            }
        }
        Ok(())
    })();
    ratatui::restore();
    // Leaving the dashboard means the operator wants to stop capturing.
    request_stop();
    result
}

/// A human description of what the capture loop is doing, for the footer.
fn status_text(phase: Phase, channel: &str) -> String {
    match phase {
        Phase::Starting => "Starting the radio".into(),
        Phase::Scanning => "Scanning for cells".into(),
        Phase::Capturing if channel.is_empty() => "Listening".into(),
        Phase::Capturing => format!("Listening on {channel}"),
        Phase::Stalled => "No frames; restarting the decoder".into(),
        Phase::Stopping => "Stopping".into(),
    }
}

fn phase_color(look: &Look, phase: Phase) -> Color {
    let t = &look.theme;
    match phase {
        Phase::Capturing => t.ok,
        Phase::Scanning | Phase::Starting => t.warn,
        Phase::Stalled => t.err,
        Phase::Stopping => t.dim,
    }
}

fn tone_color(look: &Look, tone: Tone) -> Color {
    let t = &look.theme;
    match tone {
        Tone::SystemInfo => t.info,
        Tone::Assignment => t.fg,
        Tone::Paging => t.warn,
        Tone::Alert => t.err,
        Tone::Signalling => t.accent,
        Tone::Security => t.accent2,
        Tone::Sms | Tone::Call => t.ok,
    }
}

/// The colour that stands for each technology in the feed's TECH column.
fn tech_color(look: &Look, tech: Tech) -> Color {
    let t = &look.theme;
    match tech {
        Tech::Gsm => t.accent,
        Tech::Umts => t.info,
        Tech::Lte => t.accent2,
        Tech::Nr => t.ok,
    }
}

/// The colour that stands for a radio throughout.
fn radio_color(look: &Look, radio: usize) -> Color {
    let t = &look.theme;
    [t.accent, t.accent2, t.info, t.ok, t.warn][radio % 5]
}

/// Signal strength from -110 to -40 dBm as a share, and its colour.
fn signal(look: &Look, dbm: i8) -> (f64, Color) {
    let share = ((dbm as f64 + 110.0) / 70.0).clamp(0.0, 1.0);
    let t = &look.theme;
    let color = match dbm {
        -65.. => t.ok,
        -88.. => t.warn,
        _ => t.err,
    };
    (share, color)
}

fn network(c: &CellStat) -> String {
    let n = e212::short(&c.cell.mcc, &c.cell.mnc);
    match n.is_empty() {
        true => format!("{}/{}", c.cell.mcc, c.cell.mnc),
        false => n,
    }
}

fn band(arfcn: u16) -> &'static str {
    match arfcn {
        128..=251 => "GSM 850",
        512..=885 => "DCS 1800",
        _ => "GSM 900",
    }
}

fn draw(f: &mut Frame, app: &mut App, snap: &Snapshot) {
    let look = &app.look;
    let t = &look.theme;
    let icons = [
        look.g.overview(),
        look.g.live(),
        look.g.cell(),
        look.g.radio(),
        look.g.files(),
        look.g.log(),
    ];
    let tabs: Vec<(&str, &str)> = icons.into_iter().zip(TABS).collect();
    let working = snap.phase != Phase::Stopping;
    let color = phase_color(look, snap.phase);
    let footer = if app.editing || (app.tab == LIVE && !app.filter.is_empty()) {
        let caret = if app.editing { "▏" } else { "" };
        Footer {
            working: false,
            icon: ("/".into(), bold(t.accent)),
            text: format!("{}{caret}", app.filter),
            chips: vec![if app.editing {
                ("Enter keep · Esc clear".into(), t.dim)
            } else {
                ("c clear".into(), t.dim)
            }],
        }
    } else {
        let rate = format!("{}{} fr/s", look.g.live(), app.rates.now(None));
        let mut chips = vec![
            (rate, t.ok),
            (
                format!("{}{}", look.g.cell(), count(snap.cells.len(), "cell")),
                t.fg,
            ),
            (
                format!("{}{}", look.g.clock(), human_dur(snap.uptime)),
                t.dim,
            ),
            ("? help".into(), t.dim),
        ];
        if f.area().width < 80 {
            chips.remove(1);
        }
        Footer {
            working,
            icon: match working {
                true => (look.spinner().into(), bold(color)),
                false => ("⠿".into(), s(t.dim)),
            },
            text: status_text(snap.phase, &snap.channel),
            chips,
        }
    };
    let names: Vec<&str> = snap.radios.iter().map(|r| r.name.as_str()).collect();
    let live = snap.phase == Phase::Capturing;
    let header = Header {
        context: names.join(" + "),
        pills: vec![(
            format!(
                "{} {}",
                if live { "●" } else { "○" },
                snap.phase.label().to_uppercase()
            ),
            color,
        )],
        tabs: Some((&tabs, app.tab)),
    };
    let Some(body) = frame(f, look, header, footer) else {
        return;
    };
    match app.tab {
        0 => overview(f, app, snap, body),
        LIVE => live_tab(f, app, snap, body),
        CELLS => cells(f, app, snap, body),
        3 => radios(f, app, snap, body),
        CAPTURES => captures(f, app, snap, body),
        _ => log(f, app, snap, body),
    }
    match &app.popup {
        Popup::None => {}
        Popup::Help { scroll } => help(f, &app.look, HELP, *scroll),
        Popup::Settings { sel } => settings(f, &app.look, *sel),
        Popup::Report { name, text, scroll } => report(f, &app.look, name, text, *scroll),
    }
    if let Some((text, _, color)) = &app.toast {
        toast(f, &app.look, text, *color);
    }
}

// ---- overview --------------------------------------------------------------

fn overview(f: &mut Frame, app: &App, snap: &Snapshot, area: Rect) {
    let look = &app.look;
    let t = &look.theme;
    // Side by side only where both halves stay readable.
    let (left, right) = if area.width >= 100 {
        let [l, r] = Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)])
            .areas(area);
        (Some(l), r)
    } else {
        (None, area)
    };

    if let Some(left) = left {
        let capture = if snap.output.is_some() { 6 } else { 3 };
        let [cells, file] =
            Layout::vertical([Constraint::Min(4), Constraint::Length(capture)]).areas(left);
        cell_bars(f, look, snap, cells);
        let inner = framed(f, look, &format!("{}Capture", look.g.files()), file);
        let lines = match &snap.output {
            Some(dir) => vec![
                kvc(
                    look,
                    "Written",
                    format!("{} frames", grouped(snap.counts.written)),
                    t.ok,
                ),
                kv(
                    look,
                    "Files",
                    format!("{}, {}", app.files.len(), human_bytes(app.files_total)),
                ),
                kv(look, "Directory", dir.clone()),
                kv(
                    look,
                    "Left out",
                    format!("{} paging frames", grouped(snap.counts.dropped)),
                ),
            ],
            None => vec![Line::from(Span::styled(
                "Nothing is saved (--no-write)",
                s(t.warn),
            ))],
        };
        f.render_widget(Paragraph::new(lines), inner);
    }

    let radio_rows = (snap.radios.len() as u16 * 2 + 2).min(area.height / 3);
    let [tiles, rate, messages, radios] = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(4),
        Constraint::Length(6),
        Constraint::Length(radio_rows.max(4)),
    ])
    .areas(right);
    let c = &snap.counts;
    let row: [Rect; 4] = Layout::horizontal([Constraint::Ratio(1, 4); 4]).areas(tiles);
    let networks: std::collections::BTreeSet<(&str, &str)> = snap
        .cells
        .iter()
        .map(|c| (c.cell.mcc.as_str(), c.cell.mnc.as_str()))
        .collect();
    let per_second = app.rates.now(None);
    tile(
        f,
        look,
        row[0],
        "Cells",
        snap.cells.len().to_string(),
        count(networks.len(), "network"),
        t.accent2,
    );
    tile(
        f,
        look,
        row[1],
        "Frames",
        grouped(c.frames()),
        format!("{per_second} per second"),
        t.ok,
    );
    tile(
        f,
        look,
        row[2],
        "Paging",
        grouped(c.paging),
        "messages".into(),
        t.warn,
    );
    tile(
        f,
        look,
        row[3],
        "Assignments",
        grouped(c.assignments),
        "granted".into(),
        t.info,
    );

    rate_panel(f, app, None, "Reception", rate);

    let inner = framed(f, look, "Messages", messages);
    let kinds = [
        ("System Information", c.system_info, t.info),
        ("Paging", c.paging, t.warn),
        ("Immediate Assignment", c.assignments, t.accent2),
        ("Other", c.other, t.dim),
    ];
    f.render_widget(
        Paragraph::new(bar_list(look, &kinds, inner.width as usize)),
        inner,
    );

    let inner = framed(f, look, &format!("{}Radios", look.g.radio()), radios);
    let lines: Vec<Line> = snap
        .radios
        .iter()
        .enumerate()
        .flat_map(|(i, r)| {
            let rate = app.rates.now(Some(i));
            [
                Line::from(vec![
                    Span::styled(format!("{:<10}", r.name), bold(radio_color(look, i))),
                    Span::styled(
                        format!("{} {:<10}", state_dot(look, r.phase), r.phase.label()),
                        s(phase_color(look, r.phase)),
                    ),
                    Span::styled(
                        format!("{:>9} frames {rate:>4}/s", grouped(r.counts.frames())),
                        s(t.fg),
                    ),
                ]),
                Line::from(vec![
                    Span::raw(" ".repeat(10)),
                    Span::styled(
                        match r.channel.is_empty() {
                            true => r.device.clone(),
                            false => r.channel.clone(),
                        },
                        s(t.dim),
                    ),
                ]),
            ]
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

fn state_dot(look: &Look, phase: Phase) -> &'static str {
    match phase {
        Phase::Capturing => "●",
        Phase::Scanning | Phase::Starting => look.spinner(),
        _ => "○",
    }
}

/// The cells with their signal, as many as fit.
fn cell_bars(f: &mut Frame, look: &Look, snap: &Snapshot, area: Rect) {
    let t = &look.theme;
    let title = format!("{}Cells: {}", look.g.cell(), snap.cells.len());
    let inner = framed(f, look, &title, area);
    if snap.cells.is_empty() {
        f.render_widget(Paragraph::new(waiting(look, snap)), inner);
        return;
    }
    let mut cells: Vec<&CellStat> = snap.cells.iter().collect();
    cells.sort_by_key(|c| std::cmp::Reverse(c.signal_dbm));
    let width = inner.width as usize;
    let bar = width.saturating_sub(48).max(6);
    let rows = if inner.height as usize >= cells.len() * 3 {
        3
    } else {
        2
    };
    let lines: Vec<Line> = cells
        .iter()
        .take(inner.height as usize / 2)
        .flat_map(|c| {
            let (share, color) = signal(look, c.signal_dbm);
            let mut first = vec![Span::styled(
                format!("{:<28} ", truncate(&network(c), 28)),
                bold(t.fg),
            )];
            first.extend(gradient_bar(look, share, bar, t.border, color));
            first.push(Span::styled(
                format!(" {:>4} dBm", c.signal_dbm),
                bold(color),
            ));
            let mut v = vec![
                Line::from(first),
                Line::from(Span::styled(
                    format!(
                        "ARFCN {:<5} {}/{}  LAC {}  CID {}",
                        c.arfcn, c.cell.mcc, c.cell.mnc, c.cell.lac, c.cell.cid
                    ),
                    s(t.dim),
                )),
            ];
            if rows == 3 {
                v.push(Line::default());
            }
            v
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

/// What to say while there is nothing to show yet.
fn waiting(look: &Look, snap: &Snapshot) -> Line<'static> {
    let t = &look.theme;
    Line::from(vec![
        Span::styled(format!("{} ", look.spinner()), bold(t.accent)),
        Span::styled(
            match snap.phase {
                Phase::Scanning => "Scanning; cells appear here once they are identified",
                _ => "Waiting for the first frames",
            },
            s(t.dim),
        ),
    ])
}

/// Frames per second over time.
fn rate_panel(f: &mut Frame, app: &App, radio: Option<usize>, title: &str, area: Rect) {
    let look = &app.look;
    let t = &look.theme;
    let color = radio.map_or(t.accent, |r| radio_color(look, r));
    let title = format!("{title}: {} frames per second", app.rates.now(radio));
    let inner = framed(f, look, &title, area);
    let data = app.rates.recent(radio, inner.width as usize);
    if data.iter().all(|n| *n == 0) {
        f.render_widget(
            Paragraph::new(Span::styled("No frames yet", s(t.dim))),
            inner,
        );
        return;
    }
    f.render_widget(Sparkline::default().data(&data).style(s(color)), inner);
}

// ---- lists -----------------------------------------------------------------

/// First line to show of a scrolled list, which may be following its end.
fn scroll_top(app: &mut App, tab: usize, len: usize, height: usize) -> usize {
    let most = len.saturating_sub(height);
    if app.follow[tab] || app.cursor[tab] >= most {
        app.cursor[tab] = most;
        app.follow[tab] = true;
    }
    app.page = height;
    app.cursor[tab]
}

fn row_style(look: &Look, selected: bool) -> Style {
    let t = &look.theme;
    match selected {
        true => Style::default().bg(t.sel_bg).fg(t.sel_fg),
        false => s(t.fg),
    }
}

fn feed_line(
    look: &Look,
    l: &FeedLine,
    show_radio: bool,
    show_tech: bool,
    radios: &[RadioState],
) -> Line<'static> {
    let t = &look.theme;
    let mut v = vec![Span::styled(format!("{}  ", l.time), s(t.dim))];
    // Which radio heard it matters only when there are several.
    if show_radio {
        let name = radios.get(l.radio).map_or("", |r| r.name.as_str());
        v.push(Span::styled(
            format!("{:<9}", truncate(name, 8)),
            s(radio_color(look, l.radio)),
        ));
    }
    if show_tech {
        v.push(Span::styled(
            format!("{:<5}", l.tech.label()),
            s(tech_color(look, l.tech)),
        ));
    }
    let (sig_txt, sig_col) = match l.dbm {
        Some(d) => (format!("{d:>4}"), signal(look, d).1),
        None => ("   -".to_string(), t.dim),
    };
    v.extend([
        Span::styled(format!("{:>5}  ", truncate(&l.ident, 5)), s(t.fg)),
        Span::styled(format!("{sig_txt}  "), s(sig_col)),
        Span::styled(format!("{:<13} ", truncate(&l.channel, 13)), s(t.dim)),
        Span::styled(
            format!("{:<26} ", truncate(&l.label, 26)),
            s(tone_color(look, l.tone)),
        ),
        Span::styled(l.detail.clone(), s(t.fg)),
    ]);
    Line::from(v)
}

/// Does a line of the feed contain the filter text?
fn matches(l: &FeedLine, radios: &[RadioState], needle: &str) -> bool {
    let radio = radios.get(l.radio).map_or("", |r| r.name.as_str());
    [
        l.label.as_str(),
        l.detail.as_str(),
        radio,
        l.ident.as_str(),
        l.channel.as_str(),
        l.tech.label(),
    ]
    .iter()
    .any(|s| s.to_lowercase().contains(needle))
}

fn live_tab(f: &mut Frame, app: &mut App, snap: &Snapshot, area: Rect) {
    let needle = app.filter.to_lowercase();
    let feed: Vec<&FeedLine> = snap
        .feed
        .iter()
        .filter(|l| needle.is_empty() || matches(l, &snap.radios, &needle))
        .collect();
    let height = area.height.saturating_sub(3) as usize;
    let top = scroll_top(app, LIVE, feed.len(), height);
    let look = &app.look;
    let t = &look.theme;
    let title = format!(
        "{}Live: {} messages · {} repeats hidden{}",
        look.g.live(),
        grouped(feed.len() as u64),
        grouped(snap.hidden),
        if app.follow[LIVE] {
            " · following"
        } else {
            " · G to follow"
        }
    );
    let inner = framed(f, look, &title, area);
    let show_radio = snap.radios.len() > 1;
    let show_tech = snap.radios.iter().any(|r| r.tech != Tech::Gsm);
    let radio = if show_radio { "RADIO    " } else { "" };
    let tech = if show_tech { "TECH " } else { "" };
    let mut lines = vec![Line::from(Span::styled(
        format!(
            "{:<14}{radio}{tech}{:>5}  {:>4}  {:<13} {:<26} DETAIL",
            "TIME", "ID", "dBm", "CHANNEL", "MESSAGE"
        ),
        bold(t.dim),
    ))];
    if feed.is_empty() {
        lines.push(match needle.is_empty() {
            true => waiting(look, snap),
            false => Line::from(Span::styled("No message contains this text", s(t.dim))),
        });
    }
    lines.extend(
        feed.iter()
            .skip(top)
            .take(height)
            .map(|l| feed_line(look, l, show_radio, show_tech, &snap.radios)),
    );
    f.render_widget(Paragraph::new(lines), inner);
}

fn cells(f: &mut Frame, app: &mut App, snap: &Snapshot, area: Rect) {
    let wide = area.width >= 120;
    let [list, detail] = if wide {
        Layout::horizontal([Constraint::Min(60), Constraint::Length(44)]).areas(area)
    } else {
        Layout::vertical([Constraint::Min(5), Constraint::Length(10)]).areas(area)
    };
    app.page = list.height.saturating_sub(3) as usize;
    let look = &app.look;
    let t = &look.theme;
    let title = format!(
        "{}Cells: {} · sorted by {}",
        look.g.cell(),
        snap.cells.len(),
        SORTS[app.sort]
    );
    let inner = framed(f, look, &title, list);
    let selected = app.cursor[CELLS];
    if snap.cells.is_empty() {
        f.render_widget(Paragraph::new(waiting(look, snap)), inner);
    } else {
        let (a, b) = window(selected, snap.cells.len(), app.page);
        let rows = snap.cells[a..b].iter().enumerate().map(|(i, c)| {
            let sel = a + i == selected;
            let (share, color) = signal(look, c.signal_dbm);
            Row::new(vec![
                Cell::from(if sel { "▌" } else { "" }).style(s(t.accent)),
                Cell::from(c.arfcn.to_string()),
                Cell::from(network(c)),
                Cell::from(format!("{}/{}", c.cell.mcc, c.cell.mnc)).style(s(t.dim)),
                Cell::from(c.cell.lac.to_string()),
                Cell::from(c.cell.cid.to_string()),
                Cell::from(mini_bar(share, 8)).style(s(color)),
                Cell::from(format!("{:>4}", c.signal_dbm)).style(s(color)),
                Cell::from(format!("{:>9}", grouped(c.frames))),
            ])
            .style(row_style(look, sel))
        });
        let widths = [
            Constraint::Length(1),
            Constraint::Length(5),
            Constraint::Min(16),
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Length(5),
            Constraint::Length(8),
            Constraint::Length(4),
            Constraint::Length(9),
        ];
        let head = Row::new([
            "",
            "ARFCN",
            "NETWORK",
            "MCC/MNC",
            "LAC",
            "CID",
            "SIGNAL",
            "dBm",
            "   FRAMES",
        ]);
        f.render_widget(
            Table::new(rows, widths).header(head.style(bold(t.dim))),
            inner,
        );
    }

    let inner = framed(f, look, "Selected cell", detail);
    let Some(c) = snap.cells.get(selected) else {
        return;
    };
    let (share, color) = signal(look, c.signal_dbm);
    let mut bar = vec![Span::styled(format!("{:<13}", "Signal"), s(t.dim))];
    bar.extend(gradient_bar(
        look,
        share,
        (inner.width as usize).saturating_sub(23),
        t.border,
        color,
    ));
    bar.push(Span::styled(format!(" {} dBm", c.signal_dbm), bold(color)));
    let country = e212::country(&c.cell.mcc).unwrap_or("unknown");
    let operator = e212::operator(&c.cell.mcc, &c.cell.mnc).unwrap_or("unknown");
    let heard_by: Vec<&str> = c
        .radios
        .iter()
        .filter_map(|r| snap.radios.get(*r).map(|r| r.name.as_str()))
        .collect();
    let mut lines = vec![
        kvc(look, "Operator", operator, t.accent),
        kv(look, "Country", format!("{country} ({})", c.cell.mcc)),
        kv(
            look,
            "Channel",
            format!(
                "ARFCN {}, {}, {}",
                c.arfcn,
                freq::arfcn_to_hz(c.arfcn)
                    .map(freq::mhz)
                    .unwrap_or_default(),
                band(c.arfcn)
            ),
        ),
        kv(
            look,
            "Identity",
            format!("LAC {}  CID {}", c.cell.lac, c.cell.cid),
        ),
        Line::from(bar),
        kv(look, "Broadcasts", grouped(c.frames)),
        kv(look, "Heard by", heard_by.join(", ")),
    ];
    if wide {
        lines.extend([
            Line::default(),
            Line::from(Span::styled("Check whether it is genuine:", s(t.dim))),
            Line::from(Span::styled(
                format!("cellcap audit-cell --arfcn {}", c.arfcn),
                s(t.accent2),
            )),
        ]);
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn radios(f: &mut Frame, app: &mut App, snap: &Snapshot, area: Rect) {
    let look = &app.look;
    let t = &look.theme;
    // As many as fit at a readable height; the cursor picks the first.
    let fits = (area.height / 9).max(1) as usize;
    let most = snap.radios.len().saturating_sub(fits);
    let first = app.cursor[3].min(most);
    let shown: Vec<usize> = (first..snap.radios.len()).take(fits).collect();
    let rows = Layout::vertical(shown.iter().map(|_| Constraint::Fill(1))).split(area);
    for (i, area) in shown.iter().zip(rows.iter()) {
        let r = &snap.radios[*i];
        let c = &r.counts;
        let [info, rate] =
            Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)])
                .areas(*area);
        let inner = framed(f, look, &format!("{}{}", look.g.radio(), r.name), info);
        let cells = snap.cells.iter().filter(|c| c.radios.contains(i)).count();
        let lines = vec![
            kvc(
                look,
                "State",
                format!("{} {}", state_dot(look, r.phase), r.phase.label()),
                phase_color(look, r.phase),
            ),
            kv(look, "Listening on", r.channel.clone()),
            kv(look, "Cells", cells.to_string()),
            kv(
                look,
                "Frames",
                format!(
                    "{} ({} written, {} left out)",
                    grouped(c.frames()),
                    grouped(c.written),
                    grouped(c.dropped)
                ),
            ),
            kv(
                look,
                "Messages",
                format!(
                    "{} system info, {} paging, {} assignments",
                    grouped(c.system_info),
                    grouped(c.paging),
                    grouped(c.assignments)
                ),
            ),
            Line::from(vec![
                Span::styled(format!("{:<13}", "Device"), s(t.dim)),
                Span::styled(r.device.clone(), s(t.dim)),
            ]),
        ];
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        rate_panel(f, app, Some(*i), "Reception", rate);
    }
    app.cursor[3] = first;
}

fn captures(f: &mut Frame, app: &mut App, snap: &Snapshot, area: Rect) {
    app.page = area.height.saturating_sub(3) as usize;
    let look = &app.look;
    let t = &look.theme;
    let title = match &snap.output {
        Some(_) => format!(
            "{}Captures: {} · {} · Enter to summarise",
            look.g.files(),
            count(app.files.len(), "file"),
            human_bytes(app.files_total)
        ),
        None => format!("{}Captures", look.g.files()),
    };
    let inner = framed(f, look, &title, area);
    let Some(dir) = &snap.output else {
        f.render_widget(
            Paragraph::new(Span::styled("Nothing is saved (--no-write)", s(t.warn))),
            inner,
        );
        return;
    };
    let selected = app.cursor[CAPTURES];
    let largest = app.files.iter().map(|r| r.bytes).max().unwrap_or(1).max(1);
    let (a, b) = window(selected, app.files.len(), app.page);
    let rows = app.files[a..b].iter().enumerate().map(|(i, r)| {
        let sel = a + i == selected;
        // The newest is the one being written.
        let state = if a + i == 0 { "● writing" } else { "" };
        Row::new(vec![
            Cell::from(if sel { "▌" } else { "" }).style(s(t.accent)),
            Cell::from(r.name.clone()),
            Cell::from(format!("{:>10}", human_bytes(r.bytes))),
            Cell::from(mini_bar(r.bytes as f64 / largest as f64, 10)).style(s(t.accent2)),
            Cell::from(modified(r)).style(s(t.dim)),
            Cell::from(state).style(s(t.ok)),
        ])
        .style(row_style(look, sel))
    });
    let widths = [
        Constraint::Length(1),
        Constraint::Min(24),
        Constraint::Length(10),
        Constraint::Length(10),
        Constraint::Length(19),
        Constraint::Length(9),
    ];
    let folder = format!("FILE in {dir}");
    let head = Row::new(["", folder.as_str(), "      SIZE", "", "CHANGED", ""]);
    f.render_widget(
        Table::new(rows, widths).header(head.style(bold(t.dim))),
        inner,
    );
}

fn modified(r: &FileRow) -> String {
    r.modified
        .map(|m| {
            chrono::DateTime::<chrono::Local>::from(m)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_default()
}

fn log(f: &mut Frame, app: &mut App, snap: &Snapshot, area: Rect) {
    let height = area.height.saturating_sub(2) as usize;
    let top = scroll_top(app, LOG, snap.log.len(), height);
    let look = &app.look;
    let t = &look.theme;
    let title = format!(
        "{}Log: {} entries{}",
        look.g.log(),
        snap.log.len(),
        if app.follow[LOG] {
            " · following"
        } else {
            " · G to follow"
        }
    );
    let inner = framed(f, look, &title, area);
    let lines: Vec<Line> = snap
        .log
        .iter()
        .skip(top)
        .take(height)
        .map(|l| {
            let (icon, color, text) = match l.level {
                Level::Info => (look.g.info(), t.info, t.fg),
                Level::Warn => (look.g.warn(), t.warn, t.warn),
            };
            Line::from(vec![
                Span::styled(format!("{} ", l.time), s(t.dim)),
                Span::styled(format!("{icon} "), bold(color)),
                Span::styled(l.text.clone(), s(text)),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

fn report(f: &mut Frame, look: &Look, name: &str, text: &Mutex<Option<String>>, scroll: u16) {
    let t = &look.theme;
    let area = f.area();
    let inner = popup(
        f,
        look,
        name,
        "↑↓ scroll · any other key closes",
        area.width.saturating_sub(8).min(110),
        area.height.saturating_sub(4),
    );
    let text = text.lock().unwrap_or_else(|e| e.into_inner());
    let lines: Vec<Line> = match text.as_deref() {
        None => vec![Line::from(vec![
            Span::styled(format!("{} ", look.spinner()), bold(t.accent)),
            Span::styled("Reading the file", s(t.fg)),
        ])],
        Some(r) => r
            .lines()
            .map(|l| Line::from(Span::styled(l.to_string(), s(t.fg))))
            .collect(),
    };
    let most = (lines.len() as u16).saturating_sub(inner.height);
    f.render_widget(Paragraph::new(lines).scroll((scroll.min(most), 0)), inner);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gsmtap;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    /// A model as it looks a while into a capture with two radios.
    fn busy() -> Model {
        let radios = ["usrp", "hackrf"].map(|n| (n.to_string(), format!("{n}=0")));
        let m = Model::new(radios.to_vec(), Some("/nonexistent".into()));
        let p = crate::gsmtap::tests::si3();
        let mut h = gsmtap::header(&p).unwrap();
        for arfcn in [7, 11, 1016] {
            h.arfcn = arfcn;
            m.frame(arfcn as usize % 2, &h, &p);
        }
        m.set_channel(0, "3 channels (ARFCN 7, 11, 1016)");
        m.set_phase(1, Phase::Scanning);
        m.log(Level::Warn, "usrp: something to note");
        m
    }

    fn screen(app: &mut App, model: &Model, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        let mut snap = model.snapshot();
        app.update(&mut snap);
        terminal.draw(|f| draw(f, app, &snap)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buffer[(x, y)].symbol()).collect::<String>() + "\n")
            .collect()
    }

    fn press(app: &mut App, code: KeyCode) -> bool {
        app.key(KeyEvent::new(code, KeyModifiers::NONE), None)
    }

    #[test]
    fn every_tab_draws_at_every_size() {
        let empty = Model::new(vec![("rtl".into(), "rtl=0".into())], None);
        for model in [busy(), empty] {
            for (w, h) in [(20, 5), (60, 16), (80, 24), (130, 34), (240, 70)] {
                let mut app = App::new(Settings::default());
                for (tab, name) in TABS.iter().enumerate() {
                    app.tab = tab;
                    let text = screen(&mut app, &model, w, h);
                    assert!(w < 60 || text.contains(name), "{name} at {w}x{h}");
                }
                for popup in [Popup::Help { scroll: 99 }, Popup::Settings { sel: 1 }] {
                    app.popup = popup;
                    screen(&mut app, &model, w, h);
                }
            }
        }
    }

    #[test]
    fn shows_radios_cells_and_messages() {
        let (m, mut app) = (busy(), App::new(Settings::default()));
        let text = screen(&mut app, &m, 130, 34);
        for part in [
            "CELLCAP",
            "usrp + hackrf",
            "CAPTURING",
            "ARFCN 1016",
            "scanning",
        ] {
            assert!(text.contains(part), "{part} missing from\n{text}");
        }
        app.tab = LIVE;
        assert!(screen(&mut app, &m, 130, 34).contains("System Information"));
        app.tab = LOG;
        assert!(screen(&mut app, &m, 130, 34).contains("something to note"));
    }

    #[test]
    fn filter_narrows_the_live_tab() {
        let (m, mut app) = (busy(), App::new(Settings::default()));
        press(&mut app, KeyCode::Char('/'));
        assert_eq!(app.tab, LIVE);
        for c in "1016q".chars() {
            assert!(!press(&mut app, KeyCode::Char(c)), "typing must not quit");
        }
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Enter);
        let text = screen(&mut app, &m, 130, 34);
        assert!(text.contains("Live: 1 messages"), "{text}");
        press(&mut app, KeyCode::Char('c'));
        assert!(screen(&mut app, &m, 130, 34).contains("Live: 3 messages"));
        assert!(press(&mut app, KeyCode::Char('q')));
    }

    #[test]
    fn the_selected_cell_stays_selected() {
        let (m, mut app) = (busy(), App::new(Settings::default()));
        app.tab = CELLS;
        app.sort = 2;
        screen(&mut app, &m, 130, 34);
        press(&mut app, KeyCode::Down);
        screen(&mut app, &m, 130, 34);
        let chosen = app.cell;
        assert_eq!(chosen.map(|c| c.0), Some(11));
        app.sort = 0;
        screen(&mut app, &m, 130, 34);
        assert_eq!(app.cell, chosen);
        // Far past the end stays on the last one.
        press(&mut app, KeyCode::End);
        screen(&mut app, &m, 130, 34);
        assert_eq!(app.cursor[CELLS], 2);
    }

    #[test]
    fn status_text_describes_each_phase() {
        assert_eq!(status_text(Phase::Scanning, ""), "Scanning for cells");
        assert_eq!(status_text(Phase::Stopping, ""), "Stopping");
        // Capturing names the channel it is listening to when there is one.
        assert_eq!(status_text(Phase::Capturing, ""), "Listening");
        assert_eq!(
            status_text(Phase::Capturing, "937.2 MHz (ARFCN 11)"),
            "Listening on 937.2 MHz (ARFCN 11)"
        );
    }
}
