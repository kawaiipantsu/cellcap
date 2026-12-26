//! The interactive control panel: `cellcap` with no arguments (or `cellcap ui`).
//!
//! A home menu lists every cellcap mode; choosing one opens a form of its
//! options; running it streams the output into a scrollable pane — all without
//! leaving the UI. Rather than re-enter each command in-process, the panel runs
//! the *same cellcap binary* as a child, one subcommand at a time, and shows its
//! output live. The live dashboard, a full-screen program itself, gets the
//! terminal until it ends. Every feature is therefore reachable from here with
//! nothing special to wire up per command. The look is shared with the dashboard
//! through [`crate::widgets`].

use crate::theme::Settings;
use crate::widgets::*;
use anyhow::{Context, Result};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HELP: &[(&str, &str)] = &[
    ("", "Menu"),
    ("↑↓  Enter", "choose a mode and open its options"),
    ("q  Esc", "quit"),
    ("", "Options"),
    ("↑↓  Tab", "move between options"),
    ("←→  Space", "change a choice or a switch; type to edit text"),
    ("Enter", "run the command shown at the bottom"),
    ("", "Output"),
    ("↑↓  PgUp/Dn", "scroll; End follows new lines again"),
    ("s", "stop the command"),
    ("Esc", "stop it and go back"),
    ("", "Anywhere"),
    ("^T", "next colour theme"),
    ("F2", "settings: theme and icons"),
    ("F1", "this help"),
    ("^C", "quit"),
];

/// How a field turns into command-line arguments.
#[derive(Clone)]
enum Kind {
    /// Free text. A flag plus the value, or just the value when `flag` is empty
    /// (a positional argument). Nothing is added when the text is empty.
    Text,
    /// A boolean. The flag is added when on, nothing when off.
    Flag,
    /// One of a fixed set, cycled with ←/→. The flag plus the chosen value.
    Choice(Vec<&'static str>),
}

#[derive(Clone)]
struct Field {
    flag: &'static str,
    label: &'static str,
    kind: Kind,
    value: String,
    help: &'static str,
}

impl Field {
    fn text(flag: &'static str, label: &'static str, default: &str, help: &'static str) -> Self {
        Field { flag, label, kind: Kind::Text, value: default.to_string(), help }
    }
    fn flag(flag: &'static str, label: &'static str, on: bool, help: &'static str) -> Self {
        Field { flag, label, kind: Kind::Flag, value: if on { "on" } else { "off" }.into(), help }
    }
    fn choice(flag: &'static str, label: &'static str, opts: Vec<&'static str>, help: &'static str) -> Self {
        let value = opts[0].to_string();
        Field { flag, label, kind: Kind::Choice(opts), value, help }
    }

    /// The value shown in the form.
    fn shown(&self) -> String {
        match &self.kind {
            Kind::Flag => if self.value == "on" { "● on".into() } else { "○ off".into() },
            Kind::Choice(_) => format!("‹ {} ›", self.value),
            _ => if self.value.is_empty() { "—".into() } else { self.value.clone() },
        }
    }

    /// Append this field's contribution to an argument list.
    fn push_args(&self, out: &mut Vec<String>) {
        match &self.kind {
            Kind::Flag => {
                if self.value == "on" && !self.flag.is_empty() {
                    out.push(self.flag.into());
                }
            }
            _ => {
                if self.value.trim().is_empty() {
                    return;
                }
                if self.flag.is_empty() {
                    out.push(self.value.trim().into());
                } else {
                    out.push(self.flag.into());
                    out.push(self.value.trim().into());
                }
            }
        }
    }
}

struct Action {
    cmd: &'static str,
    title: &'static str,
    blurb: &'static str,
    /// Arguments always added, hidden from the form (e.g. `--stream`).
    baked: Vec<&'static str>,
    fields: Vec<Field>,
    /// Shown in the form as a reminder (e.g. that root is needed).
    note: &'static str,
}

impl Action {
    /// The arguments that the form currently stands for.
    fn args(&self) -> Vec<String> {
        let mut args: Vec<String> = vec![self.cmd.into()];
        args.extend(self.baked.iter().map(|b| b.to_string()));
        for f in &self.fields {
            f.push_args(&mut args);
        }
        args
    }

    /// Draws on the whole terminal itself.
    fn fullscreen(&self) -> bool {
        self.baked.contains(&"--interactive")
    }
}

/// A command line as one would type it.
fn typed(args: &[String]) -> String {
    let quoted = args.iter().map(|a| match a.contains(' ') {
        true => format!("\"{a}\""),
        false => a.clone(),
    });
    std::iter::once("cellcap".to_string()).chain(quoted).collect::<Vec<_>>().join(" ")
}

fn actions() -> Vec<Action> {
    let dev = |d| Field::text("--device", "SDR device", d, "gr-osmosdr args: rtl=0, hackrf=0, uhd");
    let modem = Field::text("", "Modem device", "/dev/ttyUSB0", "serial port of the GSM modem (positional)");
    let baud = Field::text("--baud", "Baud", "115200", "serial baud rate");
    vec![
        Action {
            cmd: "run", title: "Live dashboard", blurb: "Capture GSM with one or two SDRs and watch it live.",
            baked: vec!["--interactive"], note: "",
            fields: vec![
                Field::text("--radio", "Radio", "uhd cells=4", "device and settings, e.g. uhd cells=4 or hackrf=0 arfcn=7,11"),
                Field::text("--radio", "Second radio", "", "blank for none, e.g. hackrf=0 band=DCS1800"),
                Field::choice("--band", "Band", vec!["GSM900", "DCS1800", "GSM850"], "band to scan, unless the radio names one"),
                Field::text("--gain", "Gain (dB)", "40", "unless the radio names one"),
                Field::text("--output-dir", "Output dir", "/var/lib/cellcap/captures", "where pcapng files go"),
                Field::flag("--no-write", "Watch only (don't save)", false, "watch without writing files"),
                Field::flag("--drop-paging", "Drop paging", false, "leave others' paging identities out"),
            ],
        },
        Action {
            cmd: "check", title: "Check", blurb: "Preflight: required tools and an SDR, with ✓/✗.",
            baked: vec![], fields: vec![], note: "",
        },
        Action {
            cmd: "scan", title: "Scan", blurb: "Find GSM cells in a band and list them.",
            baked: vec![], note: "",
            fields: vec![
                dev("rtl=0"),
                Field::choice("--band", "Band", vec!["GSM900", "DCS1800", "GSM850"], "band to sweep"),
                Field::text("--scan-top", "Top channels", "8", "probe this many strong channels"),
                Field::text("--probe-seconds", "Probe seconds", "15", "listen time per channel"),
            ],
        },
        Action {
            cmd: "run", title: "Capture (GSM)", blurb: "Capture broadcast/control channels to pcapng.",
            baked: vec!["--stream"], note: "",
            fields: vec![
                dev("rtl=0"),
                Field::text("--arfcn", "ARFCN", "", "channel number, e.g. 11 (or set frequency)"),
                Field::text("--freq", "Frequency", "", "e.g. 937.2M (instead of ARFCN)"),
                Field::text("--plmn", "PLMN filter", "", "after a scan, only this MCCMNC, e.g. 23801"),
                Field::text("--dwell", "Dwell seconds", "120", "time per channel when cycling"),
                Field::text("--output-dir", "Output dir", "/var/lib/cellcap/captures", "where pcapng files go"),
                Field::text("--gsmtap-udp", "Mirror to UDP", "", "live remote Wireshark, e.g. 172.22.22.20:4729"),
                Field::flag("--no-write", "Watch only (don't save)", false, "stream without writing files"),
                Field::flag("--drop-paging", "Drop paging", false, "leave others' paging identities out"),
            ],
        },
        Action {
            cmd: "survey", title: "Survey 3G/4G/5G", blurb: "List the 3G, 4G and 5G cells on air.",
            baked: vec![], note: "needs a USRP or a HackRF",
            fields: vec![
                dev("uhd"),
                Field::text("--band", "Bands", "", "e.g. 7,20,78; blank = those used in Europe"),
                Field::text("--tech", "Technology", "", "3g, 4g or 5g; blank = all"),
                Field::choice("--antennas", "Antennas", vec!["1", "2"], "2 = both inputs of a B210"),
            ],
        },
        Action {
            cmd: "lte", title: "Capture (LTE 4G)", blurb: "Downlink → MAC-LTE pcap (drives LTESniffer).",
            baked: vec!["--verbose"], note: "needs root (SDR + real-time) and a B210-class SDR",
            fields: vec![
                Field::text("--earfcn", "EARFCN", "", "downlink EARFCN (FDD bands 1–66)"),
                Field::text("--freq", "Frequency", "", "e.g. 1842.5M (instead of EARFCN)"),
                Field::choice("--antennas", "Antennas", vec!["2", "1"], "2 = 2×2 MIMO, 1 = single stream"),
                Field::text("--threads", "Threads", "4", "decoder worker threads"),
                Field::text("--gain", "Gain (dB)", "", "fixed RX gain, blank = AGC"),
                Field::text("--rf-args", "RF args", "num_recv_frames=512", "UHD args for LTESniffer -a"),
                Field::text("--cell-id", "Cell id", "", "lock a PCI (needs PRB) instead of searching"),
                Field::text("--prb", "PRB", "", "cell bandwidth in resource blocks"),
                Field::text("--output-dir", "Output dir", "/var/lib/cellcap/captures", "where the pcap goes"),
            ],
        },
        Action {
            cmd: "decode", title: "Decode channel", blurb: "SDCCH/TCH into pcapng, with optional A5 decrypt.",
            baked: vec![], note: "",
            fields: vec![
                dev("rtl=0"),
                Field::text("--arfcn", "ARFCN", "11", "channel number"),
                Field::text("--freq", "Frequency", "", "instead of ARFCN"),
                Field::choice("--mode", "Mode", vec!["sdcch8", "bcch-sdcch4", "bcch", "tchf", "tchh"], "channel to decode"),
                Field::text("--timeslot", "Timeslot", "1", "0–7"),
                Field::text("--subslot", "Subslot", "", "for bcch-sdcch4 / sdcch8"),
                Field::text("--cipher-a5", "A5 version", "", "1, 2 or 3 (with the Kc below)"),
                Field::text("--cipher-kc", "Session key Kc", "", "hex, e.g. 1234567890ABCDEF"),
                Field::text("--cfile", "Input cfile", "", "decode this recording instead of the SDR"),
                Field::text("--output-dir", "Output dir", "/var/lib/cellcap/captures", "where the pcapng goes"),
            ],
        },
        Action {
            cmd: "inspect", title: "Inspect capture", blurb: "Summarise a pcapng file (no SDR needed).",
            baked: vec![], note: "",
            fields: vec![Field::text("", "Capture file", "", "path to a .pcapng (positional)")],
        },
        Action {
            cmd: "sim-info", title: "SIM info", blurb: "IMSI, Kc, GPRS Kc, TMSI/LAI from the SIM.",
            baked: vec![], note: "stop any program holding the modem first",
            fields: vec![modem.clone(), baud.clone()],
        },
        Action {
            cmd: "extract-kc", title: "Extract Kc", blurb: "Read the A5 session key Kc from the SIM.",
            baked: vec![], note: "stop any program holding the modem first",
            fields: vec![modem.clone(), baud.clone()],
        },
        Action {
            cmd: "audit-sim", title: "Audit SIM", blurb: "Toolkit/OTA attack surface (Simjacker/WIB class).",
            baked: vec![], note: "stop any program holding the modem first",
            fields: vec![modem, baud],
        },
        Action {
            cmd: "disclaimer", title: "Disclaimer", blurb: "Legal/ethical notice — read before capturing.",
            baked: vec![], fields: vec![], note: "",
        },
    ]
}

/// A running child and the lines it has produced.
struct RunState {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
    cmdline: String,
    started: Instant,
    exit: Option<String>,
}

impl RunState {
    /// Send SIGINT so the child (our own binary) stops gracefully.
    fn stop(&self) {
        // SAFETY: the pid is a child we spawned and have not reaped.
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, libc::SIGINT);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Home,
    Form,
    Running,
}

enum Popup {
    None,
    Help(u16),
    Settings(usize),
}

struct App {
    look: Look,
    actions: Vec<Action>,
    screen: Screen,
    /// The chosen action, and the field of its form.
    sel: usize,
    field: usize,
    run: Option<RunState>,
    /// Lines from the top to hide; None means follow the tail.
    scroll: Option<usize>,
    popup: Popup,
    toast: Option<(String, Instant, Color)>,
    /// A full-screen action was started and waits for the terminal.
    fullscreen: bool,
}

impl App {
    fn new(settings: Settings) -> Self {
        App {
            look: Look::new(settings),
            actions: actions(),
            screen: Screen::Home,
            sel: 0,
            field: 0,
            run: None,
            scroll: None,
            popup: Popup::None,
            toast: None,
            fullscreen: false,
        }
    }

    fn action(&self) -> &Action {
        &self.actions[self.sel]
    }
}

pub fn run() -> Result<()> {
    let mut app = App::new(Settings::load());
    let mut terminal = ratatui::init();
    let res = event_loop(&mut terminal, &mut app);
    ratatui::restore();
    // Make sure we never leave a child capturing the SDR behind us.
    if let Some(r) = &app.run {
        r.stop();
    }
    res
}

/// Give the terminal to a full-screen command until it ends.
fn run_fullscreen(terminal: &mut ratatui::DefaultTerminal, app: &mut App) {
    ratatui::restore();
    let exe = std::env::current_exe().unwrap_or_else(|_| "cellcap".into());
    // It draws on stdout; what it has to say at the end comes on stderr.
    let result = Command::new(exe)
        .args(app.action().args())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(Child::wait_with_output);
    *terminal = ratatui::init();
    app.look = Look::new(Settings::load());
    let (text, color) = match result {
        Ok(o) if o.status.success() => ("Dashboard closed".to_string(), app.look.theme.ok),
        Ok(o) => {
            let said = String::from_utf8_lossy(&o.stderr);
            let last = said.lines().rev().find(|l| l.contains("rror:")).or(said.lines().last());
            (last.unwrap_or("The dashboard failed").to_string(), app.look.theme.err)
        }
        Err(e) => (format!("Cannot start the dashboard: {e}"), app.look.theme.err),
    };
    app.toast = Some((text, Instant::now(), color));
}

fn event_loop(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> Result<()> {
    loop {
        // Reap a finished child so the output pane can show its exit status.
        if let Some(r) = app.run.as_mut() {
            if r.exit.is_none() {
                if let Ok(Some(status)) = r.child.try_wait() {
                    r.exit = Some(match status.code() {
                        Some(0) => "finished".into(),
                        Some(c) => format!("exited with status {c}"),
                        None => "stopped".into(),
                    });
                }
            }
        }

        if std::mem::take(&mut app.fullscreen) {
            run_fullscreen(terminal, app);
        }
        app.look.tick = app.look.tick.wrapping_add(1);
        if app.toast.as_ref().is_some_and(|t| t.1.elapsed() > Duration::from_secs(8)) {
            app.toast = None;
        }
        terminal.draw(|f| draw(f, app))?;

        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        let Event::Key(k) = event::read()? else { continue };
        if k.kind != event::KeyEventKind::Press {
            continue;
        }
        if keys(app, k) {
            return Ok(());
        }
    }
}

/// Handle a key. Returns true to quit.
fn keys(app: &mut App, k: KeyEvent) -> bool {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    match k.code {
        KeyCode::Char('c') if ctrl => return true,
        KeyCode::Char('t') if ctrl => {
            app.look.change(|s| s.cycle(false));
            return false;
        }
        _ => {}
    }
    match &mut app.popup {
        Popup::None => {}
        Popup::Help(scroll) => {
            match k.code {
                KeyCode::Up | KeyCode::PageUp => *scroll = scroll.saturating_sub(1),
                KeyCode::Down | KeyCode::PageDown => *scroll = scroll.saturating_add(1),
                _ => app.popup = Popup::None,
            }
            return false;
        }
        Popup::Settings(sel) => {
            match k.code {
                KeyCode::Up | KeyCode::Down | KeyCode::Tab => *sel = 1 - *sel,
                KeyCode::Left | KeyCode::Right | KeyCode::Enter | KeyCode::Char(' ') => {
                    let (theme, back) = (*sel == 0, k.code == KeyCode::Left);
                    app.look.change(|s| if theme { s.cycle(back) } else { s.nerd = !s.nerd });
                }
                _ => app.popup = Popup::None,
            }
            return false;
        }
    }
    match k.code {
        KeyCode::F(1) => app.popup = Popup::Help(0),
        KeyCode::F(2) => app.popup = Popup::Settings(0),
        code => match app.screen {
            Screen::Home => return home_keys(app, code),
            Screen::Form => form_keys(app, code),
            Screen::Running => running_keys(app, code),
        },
    }
    false
}

/// Returns true to quit the app.
fn home_keys(app: &mut App, code: KeyCode) -> bool {
    let n = app.actions.len();
    match code {
        KeyCode::Char('q') | KeyCode::Esc => return true,
        KeyCode::Up | KeyCode::Char('k') => app.sel = (app.sel + n - 1) % n,
        KeyCode::Down | KeyCode::Char('j') => app.sel = (app.sel + 1) % n,
        KeyCode::Home => app.sel = 0,
        KeyCode::End => app.sel = n - 1,
        KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
            app.field = 0;
            if app.action().fields.is_empty() {
                start_run(app);
            } else {
                app.screen = Screen::Form;
            }
        }
        KeyCode::Char('?') => app.popup = Popup::Help(0),
        KeyCode::Char(',') => app.popup = Popup::Settings(0),
        KeyCode::Char('t') => app.look.change(|s| s.cycle(false)),
        _ => {}
    }
    false
}

fn form_keys(app: &mut App, code: KeyCode) {
    let nfields = app.action().fields.len();
    match code {
        KeyCode::Esc => app.screen = Screen::Home,
        KeyCode::Enter => start_run(app),
        KeyCode::Up | KeyCode::BackTab => app.field = (app.field + nfields - 1) % nfields,
        KeyCode::Down | KeyCode::Tab => app.field = (app.field + 1) % nfields,
        _ => {
            let f = &mut app.actions[app.sel].fields[app.field];
            match (code, &f.kind) {
                (KeyCode::Backspace, Kind::Text) => {
                    f.value.pop();
                }
                (KeyCode::Char(c), Kind::Text) => f.value.push(c),
                (KeyCode::Left | KeyCode::Right | KeyCode::Char(' '), _) => adjust_field(f, code),
                _ => {}
            }
        }
    }
}

/// Toggle a flag or cycle a choice. Left and ' ' go one way, Right the other.
fn adjust_field(f: &mut Field, code: KeyCode) {
    match &f.kind {
        Kind::Flag => f.value = if f.value == "on" { "off".into() } else { "on".into() },
        Kind::Choice(opts) => {
            let i = opts.iter().position(|o| *o == f.value).unwrap_or(0);
            let next = if matches!(code, KeyCode::Left) {
                (i + opts.len() - 1) % opts.len()
            } else {
                (i + 1) % opts.len()
            };
            f.value = opts[next].to_string();
        }
        Kind::Text => {}
    }
}

fn running_keys(app: &mut App, code: KeyCode) {
    let finished = app.run.as_ref().map(|r| r.exit.is_some()).unwrap_or(true);
    match code {
        KeyCode::Char('s') => {
            if let Some(r) = &app.run {
                r.stop();
            }
        }
        KeyCode::Esc | KeyCode::Char('b') => {
            if let Some(r) = &app.run {
                if !finished {
                    r.stop();
                }
            }
            app.run = None;
            app.scroll = None;
            app.screen = Screen::Home;
        }
        KeyCode::Up | KeyCode::Char('k') => scroll_by(app, -1),
        KeyCode::Down | KeyCode::Char('j') => scroll_by(app, 1),
        KeyCode::PageUp => scroll_by(app, -10),
        KeyCode::PageDown => scroll_by(app, 10),
        KeyCode::End | KeyCode::Char('g') => app.scroll = None, // follow tail again
        _ => {}
    }
}

fn scroll_by(app: &mut App, delta: isize) {
    let total = app
        .run
        .as_ref()
        .map(|r| r.lines.lock().map(|l| l.len()).unwrap_or(0))
        .unwrap_or(0);
    let cur = app.scroll.unwrap_or(total.saturating_sub(1)) as isize;
    let next = (cur + delta).clamp(0, total.saturating_sub(1) as isize) as usize;
    app.scroll = Some(next);
}

/// Run the selected action with the options in its form.
fn start_run(app: &mut App) {
    if app.action().fullscreen() {
        app.fullscreen = true;
        return;
    }
    app.screen = Screen::Running;
    let args = app.action().args();
    let exe = std::env::current_exe().unwrap_or_else(|_| "cellcap".into());
    let cmdline = typed(&args);
    let lines = Arc::new(Mutex::new(vec![format!("$ {cmdline}"), String::new()]));

    let spawned = Command::new(&exe)
        .args(&args)
        .env("NO_COLOR", "1") // plain text in the pane
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", exe.display()));

    match spawned {
        Ok(mut child) => {
            pump(child.stdout.take(), lines.clone());
            pump(child.stderr.take(), lines.clone());
            app.scroll = None;
            app.run = Some(RunState {
                child,
                lines,
                cmdline,
                started: Instant::now(),
                exit: None,
            });
        }
        Err(e) => {
            if let Ok(mut l) = lines.lock() {
                l.push(format!("error: {e:#}"));
            }
            app.run = Some(RunState {
                child: dummy_child(),
                lines,
                cmdline,
                started: Instant::now(),
                exit: Some("failed to start".into()),
            });
        }
    }
}

/// Read a child stream line by line into the shared buffer, on its own thread.
fn pump<R: std::io::Read + Send + 'static>(stream: Option<R>, lines: Arc<Mutex<Vec<String>>>) {
    let Some(stream) = stream else { return };
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(std::result::Result::ok) {
            if let Ok(mut l) = lines.lock() {
                l.push(line);
            }
        }
    });
}

/// A placeholder child for the spawn-failed case (never waited on meaningfully).
fn dummy_child() -> Child {
    Command::new("true")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn `true`")
}

// ---- drawing ---------------------------------------------------------------

fn draw(f: &mut Frame, app: &App) {
    let look = &app.look;
    let t = &look.theme;
    let a = app.action();
    let running = app.run.as_ref().filter(|_| app.screen == Screen::Running);
    let active = running.is_some_and(|r| r.exit.is_none());
    let (context, state) = match app.screen {
        Screen::Home => ("Passive cellular capture for Wireshark".to_string(), None),
        Screen::Form => (a.title.to_string(), None),
        Screen::Running if active => (a.title.to_string(), Some(("● RUNNING".to_string(), t.ok))),
        Screen::Running => (a.title.to_string(), Some(("○ ENDED".to_string(), t.dim))),
    };
    let mut footer = Footer {
        working: active,
        icon: ("⠿".into(), s(t.dim)),
        text: String::new(),
        chips: vec![("F1 help".into(), t.dim)],
    };
    match (app.screen, running) {
        (Screen::Home, _) => {
            footer.text = format!("Ready. Enter opens {}", a.title);
            if !a.note.is_empty() {
                footer.text = format!("{}: {}", a.title, a.note);
            }
        }
        (_, Some(r)) => {
            let ok = r.exit.as_deref() == Some("finished");
            (footer.icon, footer.text) = match &r.exit {
                None => ((look.spinner().into(), bold(t.accent)), "Running".into()),
                Some(e) if ok => ((look.g.ok().into(), bold(t.ok)), format!("The command {e}")),
                Some(e) => ((look.g.err().into(), bold(t.err)), format!("The command {e}")),
            };
            let lines = r.lines.lock().map_or(0, |l| l.len());
            footer.chips.insert(0, (format!("{} lines", grouped(lines as u64)), t.fg));
            footer.chips.insert(1, (format!("{}{}", look.g.clock(), elapsed(r)), t.dim));
        }
        _ => {
            let help = a.fields.get(app.field).map_or("", |x| x.help);
            footer.text = help.to_string();
        }
    }
    let header = Header { context, pills: state.into_iter().collect(), tabs: None };
    let Some(body) = frame(f, look, header, footer) else { return };
    match app.screen {
        Screen::Home => draw_home(f, app, body),
        Screen::Form => draw_form(f, app, body),
        Screen::Running => draw_running(f, app, body),
    }
    match app.popup {
        Popup::None => {}
        Popup::Help(scroll) => help(f, look, HELP, scroll),
        Popup::Settings(sel) => settings(f, look, sel),
    }
    if let Some((text, _, color)) = &app.toast {
        toast(f, look, text, *color);
    }
}

fn elapsed(r: &RunState) -> String {
    let s = r.started.elapsed().as_secs();
    format!("{:02}:{:02}", s / 60, s % 60)
}

/// The middle of a wide terminal, where lines stay readable.
fn column(area: Rect) -> Rect {
    let w = area.width.min(110);
    Rect { x: area.x + (area.width - w) / 2, width: w, ..area }
}

fn hints(f: &mut Frame, look: &Look, area: Rect, keys: &[(&str, &str)]) {
    let t = &look.theme;
    let line: Vec<Span> = keys
        .iter()
        .flat_map(|(k, what)| {
            [Span::styled(format!(" {k} "), bold(t.accent)), Span::styled(format!("{what}  "), s(t.dim))]
        })
        .collect();
    f.render_widget(Paragraph::new(Line::from(line)).alignment(Alignment::Center), area);
}

fn draw_home(f: &mut Frame, app: &App, area: Rect) {
    let look = &app.look;
    let t = &look.theme;
    let [_, logo, menu, keys] = Layout::vertical([
        Constraint::Length(if area.height > 20 { 1 } else { 0 }),
        Constraint::Length(if area.height > 20 { 5 } else { 3 }),
        Constraint::Min(4),
        Constraint::Length(1),
    ])
    .areas(column(area));

    let two = |a: &'static str, b: &'static str| {
        Line::from(vec![Span::styled(a, bold(t.accent)), Span::styled(b, bold(t.accent2))])
    };
    let lines = vec![
        two("█▀▀ █▀▀ █   █   ", "█▀▀ ▄▀█ █▀█"),
        two("█▄▄ ██▄ █▄▄ █▄▄ ", "█▄▄ █▀█ █▀▀"),
        Line::from(Span::styled(wave(look.tick / 2, 27), s(lerp(t.border, t.accent, 0.45)))),
        Line::from(vec![
            Span::styled(format!("{}GSM capture and 3G/4G/5G survey", look.g.shield()), s(t.fg)),
            Span::styled("  ·  receive only", s(t.dim)),
        ]),
    ];
    f.render_widget(Paragraph::new(lines).alignment(Alignment::Center), logo);

    let inner = framed(f, look, &format!("{}What to do", look.g.search()), menu);
    let (a, b) = window(app.sel, app.actions.len(), inner.height as usize);
    let blurb = (inner.width as usize).saturating_sub(37);
    let lines: Vec<Line> = app.actions[a..b]
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let sel = a + i == app.sel;
            let title = if sel { Style::default().bg(t.sel_bg).fg(t.sel_fg) } else { s(t.fg) };
            Line::from(vec![
                Span::styled(if sel { "▌ " } else { "  " }, s(t.accent)),
                Span::styled(format!("{:<20} ", x.title), title),
                Span::styled(format!(" {:<blurb$} ", truncate(x.blurb, blurb)), s(t.dim)),
                Span::styled(x.cmd, s(if sel { t.accent2 } else { t.border })),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
    let list = [("Enter", "open"), ("↑↓", "choose"), ("t", "theme"), ("F2", "settings"), ("F1", "help"), ("q", "quit")];
    hints(f, look, keys, &list);
}

fn draw_form(f: &mut Frame, app: &App, area: Rect) {
    let look = &app.look;
    let t = &look.theme;
    let a = app.action();
    let note = !a.note.is_empty();
    let [form, command, keys] = Layout::vertical([
        Constraint::Min(4),
        Constraint::Length(if note { 5 } else { 4 }),
        Constraint::Length(1),
    ])
    .areas(column(area));

    let inner = framed(f, look, &format!("{}{}: options", look.g.settings(), a.title), form);
    let (from, to) = window(app.field, a.fields.len(), inner.height as usize);
    let lines: Vec<Line> = a.fields[from..to]
        .iter()
        .enumerate()
        .map(|(i, field)| {
            let sel = from + i == app.field;
            let label = if sel { Style::default().bg(t.sel_bg).fg(t.sel_fg) } else { s(t.fg) };
            let value = match (&field.kind, field.value.as_str()) {
                (Kind::Flag, "on") => bold(t.ok),
                (Kind::Flag, _) => s(t.dim),
                (Kind::Text, "") => s(t.dim),
                _ => bold(t.accent2),
            };
            let editing = sel && matches!(field.kind, Kind::Text);
            let shown = if editing { field.value.clone() } else { field.shown() };
            Line::from(vec![
                Span::styled(if sel { "▌ " } else { "  " }, s(t.accent)),
                Span::styled(format!("{:<26}", field.label), label),
                Span::raw("  "),
                Span::styled(shown, value),
                Span::styled(if editing { "▏" } else { "" }, s(t.accent)),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);

    let inner = framed(f, look, "Command", command);
    let mut lines = Vec::new();
    if note {
        lines.push(Line::from(Span::styled(format!("{} {}", look.g.warn(), a.note), s(t.warn))));
    }
    lines.push(Line::from(vec![Span::styled("$ ", s(t.dim)), Span::styled(typed(&a.args()), s(t.ok))]));
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    hints(f, look, keys, &[("Enter", "run"), ("↑↓", "option"), ("←→", "change"), ("Esc", "back")]);
}

/// The colour for a line of a command's output, by what it reports.
fn line_color(look: &Look, line: &str) -> Color {
    let t = &look.theme;
    let l = line.trim_start();
    if line.starts_with("$ ") {
        t.accent
    } else if l.starts_with("warning:") || l.starts_with("[--]") {
        t.warn
    } else if l.starts_with("error") || l.starts_with("Error") || l.starts_with("[!!]") {
        t.err
    } else if l.starts_with("[OK]") {
        t.ok
    } else if l.starts_with("info:") {
        t.dim
    } else {
        t.fg
    }
}

fn draw_running(f: &mut Frame, app: &App, area: Rect) {
    let Some(run) = &app.run else { return };
    let look = &app.look;
    let [output, keys] = Layout::vertical([Constraint::Min(4), Constraint::Length(1)]).areas(area);
    let following = if app.scroll.is_none() { " · following" } else { " · End to follow" };
    let inner = framed(f, look, &format!("{}{}{following}", look.g.log(), run.cmdline), output);

    let guard = run.lines.lock();
    let lines = guard.as_ref().map(|v| v.as_slice()).unwrap_or(&[]);
    let height = inner.height as usize;
    let last = lines.len().saturating_sub(height);
    let start = app.scroll.map_or(last, |s| s.saturating_sub(height / 2).min(last));
    let shown: Vec<Line> = lines[start..]
        .iter()
        .take(height)
        .map(|l| Line::from(Span::styled(l.clone(), s(line_color(look, l)))))
        .collect();
    f.render_widget(Paragraph::new(shown), inner);
    let list: &[(&str, &str)] = match run.exit {
        None => &[("s", "stop"), ("↑↓", "scroll"), ("End", "follow"), ("Esc", "stop and go back")],
        Some(_) => &[("↑↓", "scroll"), ("Esc", "back")],
    };
    hints(f, look, keys, list);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn screen(app: &App, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buffer[(x, y)].symbol()).collect::<String>() + "\n")
            .collect()
    }

    fn press(app: &mut App, code: KeyCode) -> bool {
        keys(app, KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn every_form_draws_at_every_size() {
        for (w, h) in [(20, 5), (60, 16), (80, 24), (130, 34), (240, 70)] {
            let mut app = App::new(Settings::default());
            for i in 0..app.actions.len() {
                app.sel = i;
                app.screen = Screen::Home;
                let title = app.action().title;
                assert!(w < 60 || screen(&app, w, h).contains(title), "{title} at {w}x{h}");
                app.screen = Screen::Form;
                assert!(w < 60 || screen(&app, w, h).contains(app.action().cmd));
            }
        }
    }

    #[test]
    fn a_form_becomes_a_command() {
        let mut app = App::new(Settings::default());
        assert!(app.action().fullscreen());
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Down);
        for c in "rtl=0 q?".chars() {
            assert!(!press(&mut app, KeyCode::Char(c)), "typing must not quit");
        }
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Right);
        let line = typed(&app.action().args());
        let expected = "cellcap run --interactive --radio \"uhd cells=4\" --radio rtl=0 --band DCS1800";
        assert!(line.starts_with(expected), "{line}");
        press(&mut app, KeyCode::Esc);
        assert!(press(&mut app, KeyCode::Esc));
    }

    #[test]
    fn every_form_is_a_valid_command() {
        for a in actions() {
            // Options left blank that the command cannot do without.
            let needs_input = a.fields.iter().any(|f| f.flag.is_empty() && f.value.is_empty());
            if !needs_input {
                assert!(crate::accepts(&a.args()), "{}", typed(&a.args()));
            }
        }
    }
}
