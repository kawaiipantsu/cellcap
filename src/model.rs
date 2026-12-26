//! Shared state between the capture loop and the interactive TUI.
//!
//! The capture loop runs on its own thread and writes what it sees here; the
//! TUI, on the main thread, takes a snapshot each time it draws. One mutex
//! guards everything: updates and reads are both short, and frames are drawn a
//! few times a second, so contention is not a concern.

use crate::gsmtap::{self, Cell, Header, Kind};
use crate::live::{self, Dedup, Tone};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

/// How many lines of the live feed and the log to keep.
const FEED_CAP: usize = 2000;
const LOG_CAP: usize = 1000;

/// Running frame counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counts {
    pub system_info: u64,
    pub paging: u64,
    pub assignments: u64,
    pub other: u64,
    pub written: u64,
    pub dropped: u64,
}

/// A technology-agnostic grouping of a message, for the counters and tiles.
/// GSM "immediate assignment", LTE/5G "grant" and the like all map here.
#[derive(Debug, Clone, Copy)]
pub enum Cat {
    SystemInfo,
    Paging,
    Assignment,
    Other,
}

impl Counts {
    pub fn frames(&self) -> u64 {
        self.system_info + self.paging + self.assignments + self.other
    }

    pub fn add(&mut self, other: &Counts) {
        self.system_info += other.system_info;
        self.paging += other.paging;
        self.assignments += other.assignments;
        self.other += other.other;
        self.written += other.written;
        self.dropped += other.dropped;
    }

    pub fn note_cat(&mut self, cat: Cat) {
        match cat {
            Cat::SystemInfo => self.system_info += 1,
            Cat::Paging => self.paging += 1,
            Cat::Assignment => self.assignments += 1,
            Cat::Other => self.other += 1,
        }
    }

    pub fn note(&mut self, kind: &Kind) {
        self.note_cat(match kind {
            Kind::SystemInfo(_) => Cat::SystemInfo,
            Kind::Paging => Cat::Paging,
            Kind::ImmediateAssignment => Cat::Assignment,
            Kind::Other => Cat::Other,
        });
    }
}

/// Radio-access technology a radio or a feed line belongs to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Tech {
    #[default]
    Gsm,
    Lte,
    /// Constructed by the experimental 5G source (added after the GSM+LTE core).
    #[allow(dead_code)]
    Nr,
    /// Reserved for a 3G survey list; 3G cannot be decoded live.
    #[allow(dead_code)]
    Umts,
}

impl Tech {
    /// The short tag shown in the feed's TECH column and the header.
    pub fn label(self) -> &'static str {
        match self {
            Tech::Gsm => "gsm",
            Tech::Umts => "3g",
            Tech::Lte => "lte",
            Tech::Nr => "5g",
        }
    }
}

/// What the capture loop is doing right now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Phase {
    #[default]
    Starting,
    Scanning,
    Capturing,
    Stalled,
    Stopping,
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Phase::Starting => "starting",
            Phase::Scanning => "scanning",
            Phase::Capturing => "capturing",
            Phase::Stalled => "stalled",
            Phase::Stopping => "stopping",
        }
    }
}

/// One SDR and what it is doing.
#[derive(Debug, Clone, Default)]
pub struct RadioState {
    pub name: String,
    pub device: String,
    /// Which technology this radio is monitoring.
    pub tech: Tech,
    pub phase: Phase,
    pub channel: String,
    pub counts: Counts,
}

/// Severity of a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
}

#[derive(Debug, Clone)]
pub struct LogLine {
    pub time: String,
    pub level: Level,
    pub text: String,
}

/// One line of the decoded-message feed, from any technology.
#[derive(Debug, Clone)]
pub struct FeedLine {
    pub time: String,
    /// Index of the radio that received it.
    pub radio: usize,
    pub tech: Tech,
    /// The identifier shown in the ID column: ARFCN (GSM), or PCI / channel for
    /// the other technologies. Free text so each can show what suits it.
    pub ident: String,
    /// Signal level in dBm when the technology measures one, else None.
    pub dbm: Option<i8>,
    /// The logical channel the message came on: "CCCH", "PDCCH", "SIB1", …
    pub channel: String,
    pub tone: Tone,
    pub label: String,
    pub detail: String,
}

/// A decoded message from any source, ready to add to the feed. The LTE and 5G
/// sources build these; GSM frames go through [`Model::frame`] instead.
pub struct Event {
    pub radio: usize,
    pub tech: Tech,
    pub ident: String,
    pub dbm: Option<i8>,
    pub channel: String,
    pub cat: Cat,
    pub tone: Tone,
    pub label: String,
    pub detail: String,
}

/// A cell seen during this run, with how often and how strongly.
#[derive(Debug, Clone)]
pub struct CellStat {
    /// Indexes of the radios that heard it.
    pub radios: BTreeSet<usize>,
    pub arfcn: u16,
    pub cell: Cell,
    pub signal_dbm: i8,
    pub frames: u64,
}

struct Inner {
    started: Instant,
    radios: Vec<RadioState>,
    output: Option<String>,
    hidden: u64,
    cells: BTreeMap<(u16, u16, u16), CellStat>,
    feed: VecDeque<FeedLine>,
    log: VecDeque<LogLine>,
    dedup: Dedup,
}

/// A point-in-time copy of everything the TUI draws.
pub struct Snapshot {
    pub uptime: std::time::Duration,
    pub radios: Vec<RadioState>,
    pub output: Option<String>,
    /// The most telling phase of all radios.
    pub phase: Phase,
    /// Every channel being received.
    pub channel: String,
    /// Totals over all radios.
    pub counts: Counts,
    pub hidden: u64,
    pub cells: Vec<CellStat>,
    pub feed: Vec<FeedLine>,
    pub log: Vec<LogLine>,
}

pub struct Model {
    inner: Mutex<Inner>,
}

impl Model {
    /// `radios` are (name, device) pairs; their order gives each its index.
    pub fn new(radios: Vec<(String, String)>, output: Option<String>) -> Self {
        let radios = radios
            .into_iter()
            .map(|(name, device)| RadioState {
                name,
                device,
                ..RadioState::default()
            })
            .collect();
        Self {
            inner: Mutex::new(Inner {
                started: Instant::now(),
                radios,
                output,
                hidden: 0,
                cells: BTreeMap::new(),
                feed: VecDeque::new(),
                log: VecDeque::new(),
                dedup: Dedup::default(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A thread never panics while holding the lock, so a poisoned lock
        // cannot happen; recover the guard rather than propagate if it does.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now() -> String {
        chrono::Local::now().format("%H:%M:%S%.3f").to_string()
    }

    /// Change the state of one radio.
    fn radio(&self, radio: usize, change: impl FnOnce(&mut RadioState)) {
        if let Some(r) = self.lock().radios.get_mut(radio) {
            change(r);
        }
    }

    pub fn set_phase(&self, radio: usize, phase: Phase) {
        self.radio(radio, |r| r.phase = phase);
    }

    pub fn set_channel(&self, radio: usize, channel: &str) {
        self.radio(radio, |r| {
            r.channel = channel.to_string();
            r.phase = Phase::Capturing;
        });
    }

    pub fn log(&self, level: Level, text: &str) {
        let line = LogLine {
            time: Self::now(),
            level,
            text: text.to_string(),
        };
        let mut g = self.lock();
        g.log.push_back(line);
        while g.log.len() > LOG_CAP {
            g.log.pop_front();
        }
    }

    /// Record a decoded frame: count it, remember the cell, and add a feed
    /// line unless it only repeats System Information already shown.
    pub fn frame(&self, radio: usize, header: &Header, frame: &[u8]) {
        let kind = gsmtap::kind(frame);
        let mut g = self.lock();
        if let Some(r) = g.radios.get_mut(radio) {
            r.counts.note(&kind);
        }

        if let Some(cell) = gsmtap::cell(frame) {
            let key = (header.arfcn, cell.lac, cell.cid);
            g.cells
                .entry(key)
                .and_modify(|c| {
                    c.radios.insert(radio);
                    c.signal_dbm = header.signal_dbm;
                    c.frames += 1;
                })
                .or_insert(CellStat {
                    radios: BTreeSet::from([radio]),
                    arfcn: header.arfcn,
                    cell,
                    signal_dbm: header.signal_dbm,
                    frames: 1,
                });
        }

        let Some(line) = live::describe(frame) else {
            return;
        };
        if !g.dedup.is_new(header, frame) {
            g.hidden += 1;
            return;
        }
        let feed = FeedLine {
            time: Self::now(),
            radio,
            tech: Tech::Gsm,
            ident: header.arfcn.to_string(),
            dbm: Some(header.signal_dbm),
            channel: crate::inspect::channel_name(header.channel),
            tone: line.tone,
            label: line.label,
            detail: line.detail,
        };
        g.feed.push_back(feed);
        while g.feed.len() > FEED_CAP {
            g.feed.pop_front();
        }
    }

    /// Tell the dashboard which technology a radio monitors (default GSM).
    pub fn set_tech(&self, radio: usize, tech: Tech) {
        self.radio(radio, |r| r.tech = tech);
    }

    /// Add a decoded message from the LTE or 5G sources to the feed and counts.
    pub fn event(&self, e: Event) {
        let mut g = self.lock();
        if let Some(r) = g.radios.get_mut(e.radio) {
            r.counts.note_cat(e.cat);
        }
        g.feed.push_back(FeedLine {
            time: Self::now(),
            radio: e.radio,
            tech: e.tech,
            ident: e.ident,
            dbm: e.dbm,
            channel: e.channel,
            tone: e.tone,
            label: e.label,
            detail: e.detail,
        });
        while g.feed.len() > FEED_CAP {
            g.feed.pop_front();
        }
    }

    /// Record a cell identified during a scan probe, so the Cells tab fills in
    /// while scanning instead of staying blank. The signal here is the sweep
    /// power; it is refined to the real GSMTAP level once capture starts and
    /// frames for the cell arrive through [`Model::frame`].
    pub fn note_scan_cell(&self, radio: usize, arfcn: u16, cell: Cell, power_db: f64, frames: u64) {
        let mut g = self.lock();
        let key = (arfcn, cell.lac, cell.cid);
        g.cells
            .entry(key)
            .and_modify(|c| {
                c.radios.insert(radio);
                c.signal_dbm = power_db.round() as i8;
                c.frames = c.frames.max(frames);
            })
            .or_insert(CellStat {
                radios: BTreeSet::from([radio]),
                arfcn,
                cell,
                signal_dbm: power_db.round() as i8,
                frames,
            });
    }

    pub fn set_written(&self, radio: usize, written: u64, dropped: u64) {
        self.radio(radio, |r| {
            r.counts.written = written;
            r.counts.dropped = dropped;
        });
    }

    pub fn snapshot(&self) -> Snapshot {
        let g = self.lock();
        let mut cells: Vec<CellStat> = g.cells.values().cloned().collect();
        cells.sort_by(|a, b| b.frames.cmp(&a.frames).then(a.arfcn.cmp(&b.arfcn)));
        let mut counts = Counts::default();
        for r in &g.radios {
            counts.add(&r.counts);
        }
        let phase = [
            Phase::Capturing,
            Phase::Scanning,
            Phase::Stalled,
            Phase::Starting,
        ]
        .into_iter()
        .find(|p| g.radios.iter().any(|r| r.phase == *p))
        .unwrap_or(Phase::Stopping);
        let channels: Vec<&str> = g
            .radios
            .iter()
            .map(|r| r.channel.as_str())
            .filter(|c| !c.is_empty())
            .collect();
        Snapshot {
            uptime: g.started.elapsed(),
            radios: g.radios.clone(),
            output: g.output.clone(),
            phase,
            channel: channels.join(" + "),
            counts,
            hidden: g.hidden,
            cells,
            feed: g.feed.iter().cloned().collect(),
            log: g.log.iter().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gsmtap::tests::{frame, si3};

    fn radios(devices: &[&str]) -> Vec<(String, String)> {
        devices
            .iter()
            .map(|d| (d.to_string(), d.to_string()))
            .collect()
    }

    #[test]
    fn radios_are_counted_apart_and_together() {
        let m = Model::new(radios(&["uhd", "hackrf=0"]), None);
        let p = si3();
        let h = gsmtap::header(&p).unwrap();
        m.set_channel(0, "ARFCN 7");
        m.set_phase(1, Phase::Scanning);
        m.frame(0, &h, &p);
        m.frame(1, &h, &p);
        m.set_written(1, 5, 2);
        let s = m.snapshot();
        assert_eq!(s.radios[0].counts.frames(), 1);
        assert_eq!(s.radios[1].counts.written, 5);
        assert_eq!((s.counts.frames(), s.counts.written), (2, 5));
        assert_eq!(s.phase, Phase::Capturing);
        assert_eq!(s.channel, "ARFCN 7");
        // The same cell from both radios is one cell, heard by both.
        assert_eq!(s.cells.len(), 1);
        assert_eq!(s.cells[0].radios, BTreeSet::from([0, 1]));
    }

    #[test]
    fn counts_and_cells_accumulate() {
        let m = Model::new(radios(&["rtl=0"]), Some("/tmp".into()));
        let p = si3();
        let h = gsmtap::header(&p).unwrap();
        m.frame(0, &h, &p);
        m.frame(0, &h, &p); // repeat: counted, but not a second feed line
        let s = m.snapshot();
        assert_eq!(s.counts.system_info, 2);
        assert_eq!(s.counts.frames(), 2);
        assert_eq!(s.feed.len(), 1);
        assert_eq!(s.hidden, 1);
        assert_eq!(s.cells.len(), 1);
        assert_eq!(s.cells[0].frames, 2);
        assert_eq!(s.cells[0].cell.mcc, "238");
    }

    #[test]
    fn scan_fills_the_cells_tab_before_capture() {
        let m = Model::new(radios(&["hackrf=0"]), None);
        let cell = Cell {
            mcc: "238".into(),
            mnc: "01".into(),
            lac: 431,
            cid: 1660,
        };
        m.note_scan_cell(0, 11, cell, -66.4, 3);
        let s = m.snapshot();
        assert_eq!(s.cells.len(), 1);
        assert_eq!(s.cells[0].arfcn, 11);
        assert_eq!(s.cells[0].signal_dbm, -66); // sweep power, rounded
        assert_eq!(s.cells[0].frames, 3);
        // A second probe of the same cell updates rather than duplicates it.
        let same = Cell {
            mcc: "238".into(),
            mnc: "01".into(),
            lac: 431,
            cid: 1660,
        };
        m.note_scan_cell(0, 11, same, -60.0, 1);
        assert_eq!(m.snapshot().cells.len(), 1);
    }

    #[test]
    fn paging_makes_a_feed_line_without_a_cell() {
        let m = Model::new(radios(&["rtl=0"]), None);
        let pg = frame(2, &[0x25, 0x06, 0x21, 0x00, 0x05, 0xF4, 1, 2, 3, 4]);
        let h = gsmtap::header(&pg).unwrap();
        m.frame(0, &h, &pg);
        let s = m.snapshot();
        assert_eq!(s.counts.paging, 1);
        assert_eq!(s.feed.len(), 1);
        assert_eq!(s.feed[0].tone, Tone::Paging);
        assert!(s.cells.is_empty());
    }

    #[test]
    fn log_is_bounded() {
        let m = Model::new(radios(&["rtl=0"]), None);
        for i in 0..(LOG_CAP + 50) {
            m.log(Level::Info, &format!("line {i}"));
        }
        assert_eq!(m.snapshot().log.len(), LOG_CAP);
    }
}
