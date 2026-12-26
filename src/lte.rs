//! Passive LTE (4G) downlink capture by orchestrating LTESniffer, the same way
//! the rest of cellcap orchestrates gr-gsm. LTESniffer demodulates the LTE
//! downlink control channels (PDCCH/DCI, with PDSCH where unciphered) from a
//! USRP/B210 and writes a MAC-LTE pcap that Wireshark reads directly.
//!
//! cellcap does not reimplement the LTE PHY — that is LTESniffer's job. This
//! module locates the binary, turns cellcap-style options into LTESniffer's
//! command line, runs it in the capture directory, and reports the pcap.
//!
//! Scope, honestly: this is downlink-only on a single SDR (what a B210 does over
//! USB 3.0). Uplink sniffing needs two time-synced SDRs (GPSDO) and is out of
//! scope here. A5/LTE ciphering: control-plane DCI and broadcast are in clear;
//! user-plane PDSCH is only readable when not ciphered.

use crate::live::Tone;
use crate::model::{Cat, Event, Level, Model, Phase, Tech};
use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// The binary we drive, and the pcap it writes into its working directory. The
/// name has changed between LTESniffer versions.
pub const SNIFFER: &str = "LTESniffer";
pub const DL_PCAPS: [&str; 2] = ["ltesniffer_dl_mode.pcap", "sniffer_dl_mode.pcap"];
/// Size of a pcap that holds only its file header, i.e. no packets.
const EMPTY_PCAP: u64 = 24;

/// What to capture and how.
#[derive(Debug, Clone)]
pub struct Job {
    /// Downlink centre frequency in Hz.
    pub freq_hz: u64,
    /// RX antennas: 1 decodes transmission mode 1; 2 allows 2x2 MIMO (TM3/4).
    pub antennas: u8,
    /// Worker threads for the decoder.
    pub threads: u8,
    /// Fixed RX gain in dB, or None for the device's AGC.
    pub gain: Option<f32>,
    /// UHD device arguments passed to LTESniffer's `-a`, e.g. "num_recv_frames=512"
    /// (the B210 needs the larger receive buffer) or "type=b200,num_recv_frames=512".
    pub rf_args: String,
    /// Run cell search (PCI/PRB discovery) before decoding. Off means a fixed cell.
    pub cell_search: bool,
    /// With cell_search off: the physical cell id to lock to.
    pub cell_id: Option<u16>,
    /// With cell_search off: the cell bandwidth in resource blocks (6/15/25/50/75/100).
    pub prb: Option<u16>,
    /// Where the pcap is written.
    pub output_dir: PathBuf,
    /// Show LTESniffer's own output.
    pub verbose: bool,
}

/// Locate the LTESniffer binary. Mirrors radio::find_decoder: an env override,
/// then next to the cellcap binary, then the usual install and build paths,
/// then PATH.
pub fn find_sniffer() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("CELLCAP_LTESNIFFER") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "CELLCAP_LTESNIFFER points at {}, which is not a file",
            p.display()
        );
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(SNIFFER);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    for cand in [
        PathBuf::from("/usr/local/bin").join(SNIFFER),
        PathBuf::from("/srv/sdr-tools/LTESniffer/build/src").join(SNIFFER),
    ] {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    crate::radio::which(SNIFFER).ok_or_else(|| {
        anyhow!(
            "LTESniffer was not found. Build it with /srv/sdr-tools/build-ltesniffer.sh, \
             then either install it to /usr/local/bin or set CELLCAP_LTESNIFFER to its path."
        )
    })
}

/// Build the LTESniffer argument list for a downlink capture (mode 0).
/// Kept separate from the spawn so it can be unit-tested.
pub fn argv(job: &Job) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "-A".into(),
        job.antennas.to_string(),
        "-W".into(),
        job.threads.to_string(),
        "-f".into(),
        job.freq_hz.to_string(),
        "-m".into(),
        "0".into(), // downlink
    ];
    if job.cell_search {
        a.push("-C".into());
    } else {
        if let Some(id) = job.cell_id {
            a.push("-I".into());
            a.push(id.to_string());
        }
        if let Some(prb) = job.prb {
            a.push("-p".into());
            a.push(prb.to_string());
        }
    }
    if let Some(g) = job.gain {
        a.push("-g".into());
        a.push(format!("{g}"));
    }
    if !job.rf_args.is_empty() {
        a.push("-a".into());
        a.push(job.rf_args.clone());
    }
    a
}

/// The pcap LTESniffer wrote in `dir` since `started`, if any.
fn produced(dir: &Path, started: SystemTime) -> Option<PathBuf> {
    DL_PCAPS.iter().map(|n| dir.join(n)).find(|p| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .is_ok_and(|t| t >= started)
    })
}

/// Run a downlink capture until interrupted (Ctrl-C / SIGTERM), then report the
/// pcap. LTESniffer writes it into its working directory, so we run it in
/// `output_dir` and move the result to a timestamped name on the way out.
pub fn run(job: &Job) -> Result<()> {
    let bin = find_sniffer()?;
    std::fs::create_dir_all(&job.output_dir)
        .with_context(|| format!("creating {}", job.output_dir.display()))?;

    let argv = argv(job);
    eprintln!(
        "info: LTE downlink at {:.1} MHz via {} ({})",
        job.freq_hz as f64 / 1e6,
        bin.display(),
        if job.cell_search {
            "cell search".to_string()
        } else {
            format!("cell {:?} / {:?} PRB", job.cell_id, job.prb)
        }
    );
    eprintln!("info: writing to {}", job.output_dir.display());
    eprintln!("info: open it in Wireshark; the downlink is MAC-LTE (filter: mac-lte)");

    // LTESniffer wants real-time scheduling and the SDR; it is normally run as
    // root. We do not escalate here — if it cannot open the device it will say so.
    let mut c = Command::new(&bin);
    c.args(&argv).current_dir(&job.output_dir);
    if job.verbose {
        c.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    } else {
        c.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let started = Instant::now();
    // File times are coarser than the clock; allow for that.
    let started_at = SystemTime::now() - Duration::from_secs(1);
    let mut child = c
        .spawn()
        .with_context(|| format!("starting {}", bin.display()))?;

    // Wait for the user to stop us, or for LTESniffer to exit on its own.
    loop {
        if crate::stopping() {
            // LTESniffer only saves its pcap on SIGINT; SIGTERM cuts it short.
            crate::radio::stop_with(&mut child, libc::SIGINT, Duration::from_secs(10));
            break;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() && started.elapsed().as_secs() < 3 {
                    bail!(
                        "LTESniffer exited immediately ({status}). Common causes: no SDR found \
                         (run uhd_find_devices), needs root for the SDR and real-time priority, \
                         or UHD could not load the FPGA image."
                    );
                }
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => bail!("waiting on LTESniffer: {e}"),
        }
    }

    // Report / rename the pcap.
    if let Some(produced) = produced(&job.output_dir, started_at) {
        let stamp = chrono_stamp();
        let dest = job.output_dir.join(format!("lte_dl_{stamp}.pcapng.pcap"));
        match std::fs::rename(&produced, &dest) {
            Ok(_) => {
                let size = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
                eprintln!("info: captured {} ({} KiB)", dest.display(), size / 1024);
                if size <= EMPTY_PCAP {
                    eprintln!(
                        "warning: it holds no packets — the signal may be too weak, or the cell uses \
                         a mode LTESniffer cannot decode; try another --gain or carrier"
                    );
                }
            }
            Err(_) => eprintln!("info: captured {}", produced.display()),
        }
    } else {
        eprintln!("warning: no pcap was written — LTESniffer may not have locked onto a cell");
    }
    Ok(())
}

/// A filesystem-safe UTC timestamp, without pulling in a date crate.
fn chrono_stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.to_string()
}

/// Convert an E-UTRA Absolute Radio Frequency Channel Number (downlink) to a
/// centre frequency in Hz, for the common FDD bands (3GPP TS 36.101 Table
/// 5.7.3-1). Returns None for an EARFCN outside the listed bands.
///
///   F_DL = F_DL_low + 0.1 * (EARFCN - N_Offs_DL)   [MHz]
pub fn earfcn_to_hz(earfcn: u32) -> Option<u64> {
    // (band, earfcn_low, earfcn_high, f_dl_low_mhz, n_offs_dl)
    const BANDS: &[(u8, u32, u32, f64, u32)] = &[
        (1, 0, 599, 2110.0, 0),
        (2, 600, 1199, 1930.0, 600),
        (3, 1200, 1949, 1805.0, 1200),
        (4, 1950, 2399, 2110.0, 1950),
        (5, 2400, 2649, 869.0, 2400),
        (7, 2750, 3449, 2620.0, 2750),
        (8, 3450, 3799, 925.0, 3450),
        (12, 5010, 5179, 729.0, 5010),
        (13, 5180, 5279, 746.0, 5180),
        (20, 6150, 6449, 791.0, 6150),
        (25, 8040, 8689, 1930.0, 8040),
        (26, 8690, 9039, 859.0, 8690),
        (28, 9210, 9659, 758.0, 9210),
        (66, 66436, 67335, 2110.0, 66436),
    ];
    for &(_band, lo, hi, f_low, offs) in BANDS {
        if earfcn >= lo && earfcn <= hi {
            let f_mhz = f_low + 0.1 * (earfcn - offs) as f64;
            return Some((f_mhz * 1e6).round() as u64);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Live monitoring: drive LTESniffer and surface what it decodes into the
// dashboard, the same feed GSM uses, so a run shows GSM and LTE side by side.
//
// Two streams feed the dashboard. LTESniffer's own stdout gives the cell-search
// result (PCI, bandwidth) and a once-a-second summary of how many handsets
// (RNTIs) are active. Its MAC-LTE pcap, read back with tshark as it grows,
// gives the decoded control-plane messages — SIB (with the operator), paging
// and RRC. Payload is ciphered and never shown.
// ---------------------------------------------------------------------------

/// A live LTE capture to show in the dashboard.
pub struct Monitor {
    pub freq_hz: u64,
    pub antennas: u8,
    pub threads: u8,
    pub gain: Option<f32>,
    pub rf_args: String,
    pub output_dir: PathBuf,
}

/// State carried across LTESniffer's stdout lines while a cell is being found.
#[derive(Default)]
struct Scan {
    pci: Option<u16>,
    prb: Option<u16>,
    ports: Option<u8>,
    power_db: Option<f32>,
}

/// Something worth showing, parsed from one line of LTESniffer's stdout.
#[derive(Debug, PartialEq)]
enum Seen {
    /// Cell search locked onto a cell.
    Cell {
        pci: u16,
        prb: u16,
        ports: u8,
        power_db: Option<f32>,
    },
    /// A once-a-second tracking summary: how many handsets are active.
    Traffic { rntis: u32, detail: String },
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for e in chars.by_ref() {
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parse one stdout line, updating the cell-search state. Returns an event when
/// the line completes one (a cell lock, or a per-second traffic summary).
fn parse_stdout(st: &mut Scan, raw: &str) -> Option<Seen> {
    let line = strip_ansi(raw);
    let l = line.trim();
    // The chosen cell of a search is starred; bare "Found Cell_id" are candidates.
    if let Some(rest) = l.strip_prefix("*Found Cell_id:") {
        st.pci = rest.split_whitespace().next().and_then(|n| n.parse().ok());
        st.power_db = rest
            .split("Power=")
            .nth(1)
            .and_then(|p| p.split_whitespace().next())
            .and_then(|p| p.parse().ok());
        return None;
    }
    if let Some(v) = l.strip_prefix("- PCI:") {
        st.pci = v.trim().parse().ok();
    } else if let Some(v) = l.strip_prefix("- Nof ports:") {
        st.ports = v.trim().parse().ok();
    } else if let Some(v) = l.strip_prefix("- PRB:") {
        // PRB is the last line of the search; emit the cell once we have it.
        st.prb = v.trim().parse().ok();
        if let (Some(pci), Some(prb)) = (st.pci, st.prb) {
            let seen = Seen::Cell {
                pci,
                prb,
                ports: st.ports.unwrap_or(0),
                power_db: st.power_db,
            };
            *st = Scan::default();
            return Some(seen);
        }
    }
    // "Total: 3 RNTIs are 256QAM table, 1 RNTIs are 64QAM table, 2 RNTIs are Unknown"
    if let Some(rest) = l.split("Total:").nth(1) {
        if rest.contains("RNTIs") {
            let rntis: u32 = rest
                .split(',')
                .filter(|p| p.contains("RNTIs") && !p.contains("Unknown"))
                .filter_map(|p| p.split_whitespace().next()?.parse::<u32>().ok())
                .sum();
            return Some(Seen::Traffic {
                rntis,
                detail: rest.trim().replace("  ", " "),
            });
        }
    }
    None
}

/// How a decoded message shows in the feed: its channel, category and colour.
/// Returns None for frames not worth a line (MAC padding and the like).
fn classify(proto: &str, info: &str) -> Option<(String, Cat, Tone, String)> {
    let has = |n: &str| info.contains(n);
    let (channel, cat, tone, label): (&str, Cat, Tone, &str) = if has("MasterInformationBlock") {
        (
            "MIB",
            Cat::SystemInfo,
            Tone::SystemInfo,
            "Master Information",
        )
    } else if has("SystemInformationBlockType1") {
        (
            "SIB1",
            Cat::SystemInfo,
            Tone::SystemInfo,
            "System Information 1",
        )
    } else if has("SystemInformationBlockType2") {
        (
            "SIB2",
            Cat::SystemInfo,
            Tone::SystemInfo,
            "System Information 2",
        )
    } else if has("SystemInformation") || proto.contains("RRC") && has("SIB") {
        (
            "SIB",
            Cat::SystemInfo,
            Tone::SystemInfo,
            "System Information",
        )
    } else if has("Paging") {
        ("PCCH", Cat::Paging, Tone::Paging, "Paging")
    } else if has("RRCConnectionSetupComplete") {
        (
            "DCCH",
            Cat::Assignment,
            Tone::Signalling,
            "RRC Setup Complete",
        )
    } else if has("RRCConnectionSetup") {
        (
            "CCCH",
            Cat::Assignment,
            Tone::Assignment,
            "RRC Connection Setup",
        )
    } else if has("RRCConnectionReconfiguration") {
        ("DCCH", Cat::Other, Tone::Signalling, "RRC Reconfiguration")
    } else if has("RRCConnectionRelease") {
        ("DCCH", Cat::Other, Tone::Signalling, "RRC Release")
    } else if has("RRCConnectionRequest") {
        (
            "CCCH",
            Cat::Assignment,
            Tone::Signalling,
            "RRC Connection Request",
        )
    } else if proto.starts_with("LTE RRC") {
        ("RRC", Cat::Other, Tone::Signalling, "RRC")
    } else {
        // MAC-LTE scheduling / padding: too frequent and low-value for the feed.
        return None;
    };
    Some((channel.to_string(), cat, tone, label.to_string()))
}

/// Two-digit (or three-digit) MNC, as the operator table expects it.
fn fmt_mnc(mnc: &str) -> String {
    if mnc.len() >= 2 {
        mnc.to_string()
    } else {
        format!("0{mnc}")
    }
}

/// Read LTESniffer's stdout until it closes, feeding the dashboard.
fn pump_stdout(out: impl std::io::Read, model: &Model, radio: usize, freq_hz: u64, prefix: &str) {
    let mut st = Scan::default();
    for line in BufReader::new(out).lines().map_while(Result::ok) {
        match parse_stdout(&mut st, &line) {
            Some(Seen::Cell {
                pci,
                prb,
                ports,
                power_db,
            }) => {
                let dbm = power_db.map(|p| p.round() as i8);
                model.set_channel(
                    radio,
                    &format!("{} · PCI {pci} · {prb} PRB", crate::freq::mhz(freq_hz)),
                );
                model.log(
                    Level::Info,
                    &format!("{prefix}cell locked: PCI {pci}, {prb} PRB, {ports} Tx ports"),
                );
                model.event(Event {
                    radio,
                    tech: Tech::Lte,
                    ident: pci.to_string(),
                    dbm,
                    channel: "PBCH".into(),
                    cat: Cat::SystemInfo,
                    tone: Tone::SystemInfo,
                    label: "Cell found".into(),
                    detail: format!("{prb} PRB, {ports} Tx ports"),
                });
            }
            Some(Seen::Traffic { rntis, detail }) if rntis > 0 => {
                model.event(Event {
                    radio,
                    tech: Tech::Lte,
                    ident: String::new(),
                    dbm: None,
                    channel: "PDSCH".into(),
                    cat: Cat::Other,
                    tone: Tone::Signalling,
                    label: format!("{rntis} handset(s) active"),
                    detail,
                });
            }
            _ => {}
        }
    }
}

/// Build the tshark command that reads back the MAC-LTE pcap. The frames carry
/// link type 147 (DLT_USER), which maps to the mac-lte-framed dissector.
fn tshark_argv(pcap: &Path) -> Vec<String> {
    vec![
        "-r".into(),
        pcap.display().to_string(),
        "-o".into(),
        r#"uat:user_dlts:"User 0 (DLT=147)","mac-lte-framed","0","","0","""#.into(),
        "-o".into(),
        "mac-lte.attempt_to_dissect_srb_sdus:TRUE".into(),
        "-T".into(),
        "fields".into(),
        "-E".into(),
        "separator=\t".into(),
        "-e".into(),
        "frame.number".into(),
        "-e".into(),
        "_ws.col.Protocol".into(),
        "-e".into(),
        "_ws.col.Info".into(),
        "-e".into(),
        "e212.mcc".into(),
        "-e".into(),
        "e212.mnc".into(),
    ]
}

/// Read the pcap LTESniffer is writing, every second or so, and feed the
/// decoded control-plane messages into the dashboard. Only frames past the last
/// one seen are added. Stops when the capture does.
fn tail_pcap(tshark: &Path, pcap: &Path, model: &Model, radio: usize, prefix: &str) {
    let mut seen = 0u64;
    let mut named = false;
    while !crate::stopping() {
        std::thread::sleep(Duration::from_millis(1200));
        let out = match Command::new(tshark)
            .args(tshark_argv(pcap))
            .stderr(Stdio::null())
            .output()
        {
            Ok(o) if o.status.success() => o.stdout,
            _ => continue,
        };
        let text = String::from_utf8_lossy(&out);
        for row in text.lines() {
            let f: Vec<&str> = row.split('\t').collect();
            let Some(n) = f.first().and_then(|n| n.parse::<u64>().ok()) else {
                continue;
            };
            if n <= seen {
                continue;
            }
            seen = n;
            let proto = f.get(1).copied().unwrap_or("");
            let info = f.get(2).copied().unwrap_or("");
            let mcc = f
                .get(3)
                .copied()
                .unwrap_or("")
                .split(',')
                .next()
                .unwrap_or("");
            let mnc = f
                .get(4)
                .copied()
                .unwrap_or("")
                .split(',')
                .next()
                .unwrap_or("");
            // Name the operator the first time a message carries the PLMN.
            if !named && !mcc.is_empty() && !mnc.is_empty() {
                let mnc = fmt_mnc(mnc);
                let who = crate::e212::short(mcc, &mnc);
                let who = if who.is_empty() {
                    format!("{mcc}/{mnc}")
                } else {
                    format!("{who} ({mcc}/{mnc})")
                };
                model.log(Level::Info, &format!("{prefix}operator: {who}"));
                named = true;
            }
            if let Some((channel, cat, tone, label)) = classify(proto, info) {
                let detail = if !mcc.is_empty() && !mnc.is_empty() {
                    let mnc = fmt_mnc(mnc);
                    let who = crate::e212::short(mcc, &mnc);
                    if who.is_empty() {
                        format!("{mcc}/{mnc}")
                    } else {
                        format!("{who} · {mcc}/{mnc}")
                    }
                } else {
                    info.chars().take(60).collect()
                };
                model.event(Event {
                    radio,
                    tech: Tech::Lte,
                    ident: String::new(),
                    dbm: None,
                    channel,
                    cat,
                    tone,
                    label,
                    detail,
                });
            }
        }
    }
}

/// Monitor one LTE carrier live, reporting into the shared dashboard model,
/// until asked to stop. Mirrors [`run`] but streams rather than only saving.
pub fn monitor(mon: &Monitor, model: Arc<Model>, radio: usize, prefix: &str) -> Result<()> {
    let bin = find_sniffer()?;
    std::fs::create_dir_all(&mon.output_dir)
        .with_context(|| format!("creating {}", mon.output_dir.display()))?;
    let job = Job {
        freq_hz: mon.freq_hz,
        antennas: mon.antennas,
        threads: mon.threads,
        gain: mon.gain,
        rf_args: mon.rf_args.clone(),
        cell_search: true,
        cell_id: None,
        prb: None,
        output_dir: mon.output_dir.clone(),
        verbose: false,
    };
    model.set_tech(radio, Tech::Lte);
    model.set_phase(radio, Phase::Scanning);
    model.set_channel(
        radio,
        &format!("{} (searching)", crate::freq::mhz(mon.freq_hz)),
    );
    model.log(
        Level::Info,
        &format!(
            "{prefix}LTE at {} via {} (cell search)",
            crate::freq::mhz(mon.freq_hz),
            bin.display()
        ),
    );

    let started_at = SystemTime::now() - Duration::from_secs(1);
    let mut child = Command::new(&bin)
        .args(argv(&job))
        .current_dir(&mon.output_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {}", bin.display()))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let started = Instant::now();

    std::thread::scope(|scope| {
        // Parse LTESniffer's own output.
        scope.spawn(|| pump_stdout(stdout, &model, radio, mon.freq_hz, prefix));
        // Read back its pcap, if tshark is available, once it appears.
        scope.spawn(|| {
            let Some(tshark) = crate::radio::which("tshark") else {
                model.log(
                    Level::Warn,
                    &format!("{prefix}tshark not found; LTE messages are saved but not shown live"),
                );
                return;
            };
            // The pcap only exists once a cell is locked; wait for it.
            let pcap = loop {
                if crate::stopping() {
                    return;
                }
                if let Some(p) = produced(&mon.output_dir, started_at) {
                    break p;
                }
                std::thread::sleep(Duration::from_millis(500));
            };
            tail_pcap(&tshark, &pcap, &model, radio, prefix);
        });

        // Supervise the child until we are told to stop or it exits.
        loop {
            if crate::stopping() {
                crate::radio::stop_with(&mut child, libc::SIGINT, Duration::from_secs(10));
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() && started.elapsed().as_secs() < 3 {
                        model.log(
                            Level::Warn,
                            &format!(
                                "{prefix}LTESniffer exited at once ({status}); needs root for the \
                                 SDR and real-time priority, or no USRP was found"
                            ),
                        );
                    }
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(200)),
                Err(_) => break,
            }
        }
    });

    model.set_phase(radio, Phase::Stopping);
    // Keep the pcap for Wireshark, like the one-shot capture does.
    if let Some(p) = produced(&mon.output_dir, started_at) {
        let dest = mon
            .output_dir
            .join(format!("lte_dl_{}.pcapng.pcap", chrono_stamp()));
        let _ = std::fs::rename(&p, &dest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn earfcn_maps_common_bands() {
        // Band 3 (1800 DL), EARFCN 1575 -> 1842.5 MHz.
        assert_eq!(earfcn_to_hz(1575), Some(1_842_500_000));
        // Band 1 (2100 DL), EARFCN 300 -> 2140.0 MHz.
        assert_eq!(earfcn_to_hz(300), Some(2_140_000_000));
        // Band 20 (800 DL), EARFCN 6300 -> 806.0 MHz.
        assert_eq!(earfcn_to_hz(6300), Some(806_000_000));
        // Band 7 (2600 DL), EARFCN 3100 -> 2655.0 MHz.
        assert_eq!(earfcn_to_hz(3100), Some(2_655_000_000));
        // Outside any listed band.
        assert_eq!(earfcn_to_hz(70000), None);
    }

    #[test]
    fn finds_the_pcap_of_this_run_only() {
        let dir = std::env::temp_dir().join(format!("cellcap-lte-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = SystemTime::now();
        assert_eq!(produced(&dir, now), None);
        for name in DL_PCAPS {
            std::fs::write(dir.join(name), b"x").unwrap();
            let earlier = now - Duration::from_secs(60);
            assert_eq!(produced(&dir, earlier), Some(dir.join(name)));
            // Left over from before this run.
            assert_eq!(produced(&dir, now + Duration::from_secs(60)), None);
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn argv_downlink_cell_search() {
        let job = Job {
            freq_hz: 1_842_500_000,
            antennas: 2,
            threads: 4,
            gain: None,
            rf_args: "num_recv_frames=512".into(),
            cell_search: true,
            cell_id: None,
            prb: None,
            output_dir: "/tmp".into(),
            verbose: false,
        };
        let a = argv(&job).join(" ");
        assert!(a.contains("-f 1842500000"));
        assert!(a.contains("-m 0"));
        assert!(a.contains("-C"));
        assert!(a.contains("-A 2"));
        assert!(a.contains("-a num_recv_frames=512"));
        // No fixed cell flags when searching.
        assert!(!a.contains("-I"));
    }

    #[test]
    fn argv_fixed_cell_with_gain() {
        let job = Job {
            freq_hz: 806_000_000,
            antennas: 1,
            threads: 2,
            gain: Some(40.0),
            rf_args: String::new(),
            cell_search: false,
            cell_id: Some(379),
            prb: Some(100),
            output_dir: "/tmp".into(),
            verbose: false,
        };
        let a = argv(&job).join(" ");
        assert!(a.contains("-I 379"));
        assert!(a.contains("-p 100"));
        assert!(a.contains("-g 40"));
        assert!(!a.contains("-C"));
        assert!(!a.contains("-a ")); // empty rf_args omitted
    }

    #[test]
    fn stdout_parsing_finds_the_cell() {
        let mut st = Scan::default();
        // Candidate lines and the chosen (starred) one.
        assert_eq!(
            parse_stdout(
                &mut st,
                " Found Cell_id: 0 FDD, DetectRatio=0% Power=-inf dBm"
            ),
            None
        );
        assert_eq!(
            parse_stdout(
                &mut st,
                "*Found Cell_id: 267 FDD, CP: Normal, DetectRatio=100% PSR=4.57, Power=-18.0 dBm"
            ),
            None
        );
        assert_eq!(parse_stdout(&mut st, " - Nof ports:       4"), None);
        // PRB completes the lock; PCI came from the starred line.
        assert_eq!(
            parse_stdout(&mut st, " - PRB:             50"),
            Some(Seen::Cell {
                pci: 267,
                prb: 50,
                ports: 4,
                power_db: Some(-18.0)
            })
        );
    }

    #[test]
    fn stdout_parsing_reads_an_explicit_pci_line() {
        let mut st = Scan::default();
        parse_stdout(&mut st, "Decoding PBCH for cell 358 (N_id_2=1)");
        parse_stdout(&mut st, " - PCI:             358");
        assert_eq!(
            parse_stdout(&mut st, " - PRB:             25"),
            Some(Seen::Cell {
                pci: 358,
                prb: 25,
                ports: 0,
                power_db: None
            })
        );
    }

    #[test]
    fn stdout_parsing_counts_active_handsets() {
        let mut st = Scan::default();
        let seen = parse_stdout(
            &mut st,
            "[DLTracking] Total: 3 RNTIs are 256QAM table, 1 RNTIs are 64QAM table, 2 RNTIs are Unknown",
        );
        // Known-modulation handsets are counted; "Unknown" is not.
        assert_eq!(
            seen,
            Some(Seen::Traffic {
                rntis: 4,
                detail: "3 RNTIs are 256QAM table, 1 RNTIs are 64QAM table, 2 RNTIs are Unknown"
                    .into()
            })
        );
    }

    #[test]
    fn classify_maps_control_plane_messages() {
        assert_eq!(
            classify("LTE RRC DL_SCH", "SystemInformationBlockType1").map(|c| c.0),
            Some("SIB1".to_string())
        );
        let (_, _, tone, label) = classify("LTE RRC PCCH", "Paging").unwrap();
        assert_eq!((tone, label.as_str()), (Tone::Paging, "Paging"));
        // MAC scheduling frames are left out of the feed.
        assert!(classify("MAC-LTE", "DL-SCH: (SFN=10, SF=1) (Padding)").is_none());
    }

    #[test]
    fn two_digit_mnc() {
        assert_eq!(fmt_mnc("2"), "02");
        assert_eq!(fmt_mnc("30"), "30");
        assert_eq!(fmt_mnc("066"), "066");
    }
}
