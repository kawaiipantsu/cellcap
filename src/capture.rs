//! The capture loop: keep a decoder running on the chosen channel(s),
//! receive its GSMTAP frames and write them to the capture files.
//!
//! The loop reports what it does through a [`Reporter`], which is one of three
//! things: plain stderr lines for a headless run, the readable stdout stream
//! view, or the shared [`Model`] the interactive TUI draws from.

use crate::freq::{self, Band};
use crate::gsmtap::{self, Cell, Kind};
use crate::live::Live;
use crate::model::{Counts, Level, Model, Phase};
use crate::pcapng::{self, Writer};
use crate::radio::{self, Radio};
use crate::scan;
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::net::UdpSocket;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub struct Options {
    /// Channels to capture. Empty means: scan and pick.
    pub targets: Vec<u64>,
    pub bands: Vec<Band>,
    /// How many of the cells a scan finds to capture.
    pub cells: usize,
    /// Only pick cells of this network (MCC followed by MNC).
    pub plmn: Option<String>,
    pub scan_top: usize,
    pub probe_seconds: u64,
    /// Time on each group of channels when they do not all fit at once.
    pub dwell: Duration,
    /// Restart the decoder when nothing arrives for this long.
    pub stall: Duration,
    pub drop_paging: bool,
    /// Mirror each GSMTAP frame to this remote UDP address (for a live
    /// Wireshark on another host), as well as or instead of writing files.
    pub forward: Option<std::net::SocketAddr>,
}

/// Where the capture loop sends what it sees.
pub enum Reporter {
    /// Plain lines on stderr (the service and non-interactive runs), starting
    /// with this prefix.
    Headless(String),
    /// The readable one-line-per-message view on stdout, and the prefix for the
    /// lines on stderr.
    Stream(Live, String),
    /// The shared model the interactive TUI draws, and this radio's index in it.
    Tui(Arc<Model>, usize, String),
}

impl Reporter {
    /// What starts a line about this radio.
    fn prefix(&self) -> String {
        match self {
            Reporter::Headless(p) | Reporter::Stream(_, p) | Reporter::Tui(_, _, p) => p.clone(),
        }
    }

    fn info(&mut self, msg: &str) {
        match self {
            Reporter::Headless(p) | Reporter::Stream(_, p) => eprintln!("info: {p}{msg}"),
            Reporter::Tui(m, _, p) => m.log(Level::Info, &format!("{p}{msg}")),
        }
    }

    fn warn(&mut self, msg: &str) {
        match self {
            Reporter::Headless(p) | Reporter::Stream(_, p) => eprintln!("warning: {p}{msg}"),
            Reporter::Tui(m, _, p) => m.log(Level::Warn, &format!("{p}{msg}")),
        }
    }

    fn phase(&mut self, phase: Phase) {
        if let Reporter::Tui(m, radio, _) = self {
            m.set_phase(*radio, phase);
        }
    }

    /// The decoder has moved to a channel.
    fn channel(&mut self, label: &str) {
        match self {
            Reporter::Stream(l, p) => l.heading(&format!("{p}Listening on {label}")),
            Reporter::Tui(m, radio, _) => {
                m.set_channel(*radio, label);
                self.info(&format!("capturing {label}"));
            }
            Reporter::Headless(_) => self.info(&format!("capturing {label}")),
        }
    }

    /// A cell identified itself for the first time this run.
    fn cell(&mut self, arfcn: u16, cell: &Cell, dbm: i8) {
        let text = format!(
            "cell on ARFCN {arfcn}: MCC {} MNC {} LAC {} CID {} ({dbm} dBm)",
            cell.mcc, cell.mnc, cell.lac, cell.cid
        );
        // The stream view shows the cell in its message lines already.
        if !matches!(self, Reporter::Stream(..)) {
            self.info(&text);
        }
    }

    /// A scan has just probed a channel. In the TUI this fills the Cells tab
    /// while the scan runs, so the operator sees cells appearing rather than a
    /// blank screen; the headless and stream views already print scan lines.
    fn scanned(&mut self, f: &scan::Found) {
        if let Reporter::Tui(m, radio, _) = self {
            if let Some(cell) = &f.cell {
                m.note_scan_cell(
                    *radio,
                    f.candidate.arfcn,
                    cell.clone(),
                    f.candidate.power_db,
                    f.frames as u64,
                );
            }
        }
    }

    fn frame(&mut self, header: &gsmtap::Header, frame: &[u8]) {
        match self {
            Reporter::Headless(_) => {}
            Reporter::Stream(l, _) => l.frame(header, frame),
            Reporter::Tui(m, radio, _) => m.frame(*radio, header, frame),
        }
    }

    /// Push the written/dropped totals to the model (TUI only).
    fn totals(&mut self, written: u64, dropped: u64) {
        if let Reporter::Tui(m, radio, _) = self {
            m.set_written(*radio, written, dropped);
        }
    }

    /// A periodic summary of the counters.
    fn summary(&mut self, c: &Counts) {
        let text = format!(
            "{} frames ({} system information, {} paging, {} assignments, {} other), {} written, {} dropped",
            c.frames(), c.system_info, c.paging, c.assignments, c.other, c.written, c.dropped
        );
        match self {
            Reporter::Headless(_) => self.info(&text),
            Reporter::Stream(l, p) => l.summary(&format!("{p}{text}")),
            Reporter::Tui(..) => self.totals(c.written, c.dropped),
        }
    }
}

/// Sleep that ends early on shutdown.
fn pause(d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end && !crate::stopping() {
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Scan until at least one cell is found, then return the channels to use.
fn pick(radio: &Radio, socket: &UdpSocket, rep: &mut Reporter, o: &Options) -> Result<Vec<u64>> {
    let mut wait = Duration::from_secs(30);
    loop {
        rep.phase(Phase::Scanning);
        let found = scan::scan(
            &rep.prefix(),
            radio,
            socket,
            &o.bands,
            o.scan_top,
            o.probe_seconds,
            &mut |f| rep.scanned(f),
        )?;
        if crate::stopping() {
            return Ok(Vec::new());
        }
        let picks: Vec<u64> = found
            .iter()
            .filter(|f| f.frames > 0)
            .filter(|f| match (&o.plmn, &f.cell) {
                (Some(want), Some(cell)) => format!("{}{}", cell.mcc, cell.mnc) == *want,
                (Some(_), None) => false,
                (None, _) => true,
            })
            .take(o.cells.max(1))
            .map(|f| f.candidate.hz)
            .collect();
        if !picks.is_empty() {
            return Ok(picks);
        }
        rep.warn(&format!(
            "no usable cell found{}; scanning again in {} s",
            o.plmn
                .as_ref()
                .map(|p| format!(" for network {p}"))
                .unwrap_or_default(),
            wait.as_secs()
        ));
        pause(wait);
        wait = (wait * 2).min(Duration::from_secs(600));
    }
}

/// The capture file, shared by all radios, and this radio's interface in it.
#[derive(Clone, Copy)]
pub struct Output<'a> {
    pub writer: &'a Mutex<Writer>,
    pub interface: u32,
}

impl Output<'_> {
    fn lock(&self) -> MutexGuard<'_, Writer> {
        self.writer.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// How a group of channels is shown.
fn describe(group: &[u64]) -> String {
    let one = |hz: &u64| match freq::hz_to_arfcn(*hz) {
        Some(a) => format!("{} (ARFCN {a})", freq::mhz(*hz)),
        None => freq::mhz(*hz),
    };
    match group {
        [hz] => one(hz),
        _ => {
            let names: Vec<String> = group
                .iter()
                .map(|hz| match freq::hz_to_arfcn(*hz) {
                    Some(a) => a.to_string(),
                    None => freq::mhz(*hz),
                })
                .collect();
            format!("{} channels (ARFCN {})", group.len(), names.join(", "))
        }
    }
}

/// Capture with one radio until asked to stop. `output` is `None` when nothing
/// is to be saved.
pub fn run(
    radio: &Radio,
    socket: &UdpSocket,
    output: Option<Output>,
    mut rep: Reporter,
    o: &Options,
) -> Result<()> {
    let auto = o.targets.is_empty();
    let mut targets = o.targets.clone();
    let mut stats = Counts::default();
    let mut cells: HashSet<(u16, Cell)> = HashSet::new();
    let mut failures = 0u32;
    let mut next = 0usize;
    let mut buf = [0u8; 2048];
    let mut copies = gsmtap::Copies::default();
    let mut rescans = crate::rescans();
    if let Some(w) = &output {
        w.lock().prune();
    }

    // Optional remote mirror: a UDP socket that re-emits each GSMTAP frame to a
    // Wireshark on another host (directly on port 4729, or via its udpdump
    // listener). Set up once; a failure here is fatal so the operator notices.
    let forward = match o.forward {
        Some(addr) => {
            let s = UdpSocket::bind(("0.0.0.0", 0))?;
            s.connect(addr)?;
            rep.info(&format!(
                "mirroring GSMTAP to {addr} — in Wireshark use port 4729 (auto), or udpdump with Payload type = gsmtap"
            ));
            Some(s)
        }
        None => None,
    };

    while !crate::stopping() {
        if targets.is_empty() {
            targets = pick(radio, socket, &mut rep, o)?;
            next = 0;
            continue;
        }
        // Channels that fit in the radio's bandwidth are received together.
        let groups = radio.groups(&targets);
        let group = &groups[next % groups.len()];
        next += 1;
        let label = describe(group);
        rep.channel(&label);
        scan::drain(socket);
        let mut child = radio.receiver(group)?;
        let started = Instant::now();
        let (mut last_frame, mut last_flush, mut last_report) = (started, started, started);
        let mut heard = false;

        let outcome = loop {
            if crate::stopping() {
                break "stopping";
            }
            if crate::rescans() != rescans {
                rescans = crate::rescans();
                break "rescan";
            }
            if groups.len() > 1 && started.elapsed() >= o.dwell {
                break "dwell";
            }
            if let Ok(Some(status)) = child.try_wait() {
                rep.warn(&format!("decoder exited ({status}) on {label}"));
                break "failed";
            }
            if last_frame.elapsed() >= o.stall {
                rep.phase(Phase::Stalled);
                rep.warn(&format!(
                    "no frames from {label} for {} s; restarting the decoder",
                    o.stall.as_secs()
                ));
                break "failed";
            }
            if last_flush.elapsed() >= Duration::from_secs(2) {
                if let Some(w) = &output {
                    w.lock().flush()?;
                }
                rep.totals(stats.written, stats.dropped);
                last_flush = Instant::now();
            }
            let every = if matches!(rep, Reporter::Headless(_)) {
                300
            } else {
                30
            };
            if last_report.elapsed() >= Duration::from_secs(every) {
                rep.summary(&stats);
                last_report = Instant::now();
            }
            let Ok(n) = socket.recv(&mut buf) else {
                continue;
            };
            let frame = &buf[..n];
            let Some(header) = gsmtap::header(frame) else {
                continue; // not GSMTAP: something else sent to our port
            };
            last_frame = Instant::now();
            heard = true;
            if radio.antennas > 1 && !copies.is_new(frame) {
                continue; // already received through the other antenna
            }
            let kind = gsmtap::kind(frame);
            if let Some(cell) = gsmtap::cell(frame) {
                if cells.insert((header.arfcn, cell.clone())) {
                    rep.cell(header.arfcn, &cell, header.signal_dbm);
                }
            }
            stats.note(&kind);
            rep.frame(&header, frame);
            if o.drop_paging && kind == Kind::Paging {
                stats.dropped += 1;
                continue;
            }
            if let Some(f) = &forward {
                // Re-emit the raw GSMTAP datagram; a send error (e.g. host gone)
                // must not stop the capture.
                let _ = f.send(frame);
            }
            if let Some(w) = &output {
                w.lock()
                    .write_from(w.interface, pcapng::now_micros(), frame)?;
                stats.written += 1;
            }
        };

        radio::stop(&mut child);
        if let Some(w) = &output {
            w.lock().flush()?;
        }
        rep.totals(stats.written, stats.dropped);
        if outcome == "rescan" {
            // Operator asked for a fresh sweep: drop the current rotation so the
            // top of the loop scans and picks cells again (see `pick`).
            rep.info("rescan requested; sweeping the bands for cells again");
            targets.clear();
            next = 0;
            failures = 0;
        } else if outcome == "failed" {
            failures = if heard { 1 } else { failures + 1 };
            if auto && failures >= 3 {
                rep.warn("the chosen channel(s) stopped working; scanning again");
                targets.clear();
                failures = 0;
            } else if !auto && failures >= 20 {
                bail!("the decoder failed {failures} times in a row without receiving a frame; is the SDR attached and is {label} a GSM broadcast channel?");
            }
            pause(Duration::from_secs(5));
        } else {
            failures = 0;
        }
    }
    rep.phase(Phase::Stopping);
    rep.info(&format!(
        "stopping; {} frames received, {} written, {} dropped, {} cell(s) seen",
        stats.frames(),
        stats.written,
        stats.dropped,
        cells.len()
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channels_are_named() {
        assert_eq!(describe(&[937_200_000]), "937.2 MHz (ARFCN 11)");
        assert_eq!(
            describe(&[936_400_000, 937_200_000]),
            "2 channels (ARFCN 7, 11)"
        );
    }
}
