//! cellcap: passive capture of cellular broadcast channels for Wireshark.
//!
//! It only listens. Today it handles GSM: a power sweep and a short decode
//! find the cells, gr-gsm demodulates the chosen channel, and the decoded
//! frames are written as pcapng.

mod atmodem;
mod audit;
mod capture;
mod check;
mod decode;
mod disclaimer;
mod e212;
mod e212_generated;
mod freq;
mod gsmtap;
mod history;
mod inspect;
mod live;
mod lte;
mod model;
mod nr;
mod pcapng;
mod radio;
mod scan;
mod simaudit;
mod spec;
mod survey;
mod theme;
mod tui;
mod uhd;
mod ui;
mod widgets;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use std::io::IsTerminal;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// True once SIGINT or SIGTERM has been received.
pub fn stopping() -> bool {
    STOP.get().is_some_and(|s| s.load(Ordering::Relaxed))
}

/// Ask the capture loop to stop, as the TUI does when the operator quits.
pub fn request_stop() {
    if let Some(s) = STOP.get() {
        s.store(true, Ordering::Relaxed);
    }
}

static RESCANS: AtomicUsize = AtomicUsize::new(0);

/// Ask the capture loop to run a fresh scan, as the TUI does on the rescan key.
/// In auto mode (no explicit channels) this re-sweeps the bands and picks the
/// strongest cells again, so cells that were missing from the first sweep can be
/// picked up without restarting.
pub fn request_rescan() {
    RESCANS.fetch_add(1, Ordering::Relaxed);
}

/// How many rescans have been requested. Each radio compares this with the last
/// value it saw, so one request reaches all of them.
pub fn rescans() -> usize {
    RESCANS.load(Ordering::Relaxed)
}

/// The start-up banner with its colour codes removed, for the TUI.
pub fn banner_plain() -> String {
    banner(false)
}

#[derive(Parser)]
#[command(
    version,
    about = "Passive cellular capture for Wireshark: finds GSM cells, decodes their broadcast channels and writes pcapng files"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Print the legal/ethical disclaimer and exit
    #[arg(long, global = true)]
    disclaimer: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Find cells and print them; captures nothing
    Scan {
        #[command(flatten)]
        radio: RadioArgs,
        #[command(flatten)]
        scan: ScanArgs,
    },
    /// List the 3G, 4G and 5G cells on air by their synchronisation signals (USRP or HackRF)
    Survey {
        /// The SDR: uhd or hackrf=0
        #[arg(long, default_value = "uhd", value_name = "ARGS")]
        device: String,
        /// Band to search, e.g. 78 or n78; repeat or separate with commas [default: those used in Europe]
        #[arg(long = "band", value_name = "BAND", value_delimiter = ',', value_parser = survey::parse_band)]
        bands: Vec<u16>,
        /// Only this technology; repeat or separate with commas [default: all]
        #[arg(long = "tech", value_name = "TECH", value_delimiter = ',', value_enum)]
        techs: Vec<survey::Tech>,
        /// Receive inputs: 2 combines both antennas of a B210
        #[arg(long, default_value_t = 1, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=2))]
        antennas: u8,
        /// Fixed gain in dB [default: set for each part of the band]
        #[arg(long, value_name = "DB")]
        gain: Option<f64>,
        /// Frequency error of the SDR in parts per million [default: measured on a HackRF, else 0]
        #[arg(long, value_name = "PPM", allow_negative_numbers = true)]
        ppm: Option<i32>,
        /// Show the output of the recording tools
        #[arg(long)]
        verbose_radio: bool,
    },
    /// Summarise one or more capture files, like `tshark -z` (no radio needed)
    Inspect {
        /// The pcapng file(s) to read back and summarise
        #[arg(value_name = "FILE", required = true)]
        files: Vec<PathBuf>,
    },
    /// Open the interactive control panel (the default when no command is given)
    Ui,
    /// Print the legal/ethical disclaimer
    Disclaimer,
    /// Check that the required tools and an SDR are present (a ✓/✗ checklist)
    Check,
    /// Look up a network or country: MCC, MCC MNC, or a country name (no SDR)
    Lookup {
        /// `238`, or `238 01`, or a country name like `Denmark`
        #[arg(value_name = "MCC | MCC MNC | COUNTRY", required = true)]
        query: Vec<String>,
    },
    /// Read the SIM's current session key Kc from a serial GSM modem (AT+CRSM)
    ExtractKc {
        /// Serial device of the modem
        #[arg(value_name = "DEVICE", default_value = "/dev/ttyUSB0")]
        device: PathBuf,
        /// Serial baud rate
        #[arg(long, default_value_t = 115200, value_name = "BAUD")]
        baud: u32,
    },
    /// Read useful SIM files from a serial modem: IMSI, Kc, GPRS Kc, TMSI/LAI
    SimInfo {
        /// Serial device of the modem
        #[arg(value_name = "DEVICE", default_value = "/dev/ttyUSB0")]
        device: PathBuf,
        /// Serial baud rate
        #[arg(long, default_value_t = 115200, value_name = "BAUD")]
        baud: u32,
    },
    /// Audit the SIM for toolkit/OTA features behind known attacks (Simjacker, WIB)
    AuditSim {
        /// Serial device of the modem
        #[arg(value_name = "DEVICE", default_value = "/dev/ttyUSB0")]
        device: PathBuf,
        /// Serial baud rate
        #[arg(long, default_value_t = 115200, value_name = "BAUD")]
        baud: u32,
    },
    /// Camp on one cell, then score it legit vs rogue/catcher (a ✓/✗ checklist)
    AuditCell {
        #[command(flatten)]
        radio: RadioArgs,
        #[command(flatten)]
        scan: ScanArgs,
        /// Channel number to audit, e.g. 1016
        #[arg(long = "arfcn", value_name = "ARFCN")]
        arfcn: Option<u16>,
        /// Downlink frequency instead of --arfcn, e.g. 933.4M
        #[arg(long = "freq", value_name = "FREQUENCY", value_parser = freq::parse_hz)]
        freq: Option<u64>,
        /// Seconds to collect signalling before scoring
        #[arg(long, default_value_t = 180, value_name = "SECONDS")]
        seconds: u64,
        /// Skip the neighbourhood pre-scan (faster, but no LAC/signal/history checks)
        #[arg(long = "no-scan")]
        no_scan: bool,
        /// File that remembers cells across audits, to flag new ones (empty to disable)
        #[arg(
            long,
            default_value = "/var/lib/cellcap/cell-history.tsv",
            value_name = "FILE"
        )]
        history: PathBuf,
        /// Save collected frames to a pcapng here for evidence (empty to disable)
        #[arg(long, default_value = "/var/lib/cellcap/audits", value_name = "DIR")]
        output_dir: PathBuf,
    },
    /// Capture the LTE (4G) downlink into a Wireshark MAC-LTE pcap (drives LTESniffer)
    Lte {
        /// Downlink centre frequency, e.g. 1842.5M
        #[arg(long = "freq", value_name = "FREQUENCY", value_parser = freq::parse_hz)]
        freq: Option<u64>,
        /// Downlink EARFCN instead of --freq (common FDD bands 1-66)
        #[arg(long, value_name = "EARFCN")]
        earfcn: Option<u32>,
        /// RX antennas: 1 (TM1) or 2 (2x2 MIMO). The B210 has two.
        #[arg(long, default_value_t = 2, value_name = "N")]
        antennas: u8,
        /// Decoder worker threads
        #[arg(long, default_value_t = 4, value_name = "N")]
        threads: u8,
        /// Fixed RX gain in dB (default: device AGC)
        #[arg(long, value_name = "DB")]
        gain: Option<f32>,
        /// UHD device arguments for LTESniffer's -a (the B210 needs the larger buffer)
        #[arg(
            long = "rf-args",
            default_value = "num_recv_frames=512",
            value_name = "ARGS"
        )]
        rf_args: String,
        /// Lock to this physical cell id instead of searching (needs --prb)
        #[arg(long = "cell-id", value_name = "PCI")]
        cell_id: Option<u16>,
        /// Cell bandwidth in resource blocks for a fixed cell: 6/15/25/50/75/100
        #[arg(long, value_name = "PRB")]
        prb: Option<u16>,
        /// Directory for the capture
        #[arg(long, default_value = "/var/lib/cellcap/captures", value_name = "DIR")]
        output_dir: PathBuf,
        /// Show LTESniffer's own output
        #[arg(long)]
        verbose: bool,
    },
    /// Decode a dedicated or ciphered channel (SDCCH, TCH) into a pcapng
    Decode {
        #[command(flatten)]
        radio: RadioArgs,
        /// Downlink frequency of the cell, e.g. 937.2M (for recording and decoding)
        #[arg(long = "freq", value_name = "FREQUENCY", value_parser = freq::parse_hz)]
        freq: Option<u64>,
        /// Channel number instead of --freq
        #[arg(long = "arfcn", value_name = "ARFCN")]
        arfcn: Option<u16>,
        /// Which channel to decode
        #[arg(long, value_enum, default_value_t = DecodeModeArg::Sdcch8)]
        mode: DecodeModeArg,
        /// Timeslot to decode (0-7)
        #[arg(long, default_value_t = 1, value_name = "N")]
        timeslot: u8,
        /// Subslot, for BCCH_SDCCH4 / SDCCH8
        #[arg(long, value_name = "N")]
        subslot: Option<u8>,
        /// A5 cipher version (1, 2 or 3); needed with --cipher-kc for a ciphered channel
        #[arg(long = "cipher-a5", value_name = "N")]
        cipher_a5: Option<u8>,
        /// Session key Kc, e.g. 1234567890ABCDEF — decrypts the channel in the decoder
        #[arg(long = "cipher-kc", value_name = "HEX")]
        cipher_kc: Option<String>,
        /// SIM master key Ki — not usable directly (cellcap cannot derive Kc from it; see note)
        #[arg(long = "cipher-ki", value_name = "HEX")]
        cipher_ki: Option<String>,
        /// Decode this cfile instead of recording from the SDR
        #[arg(long, value_name = "FILE")]
        cfile: Option<PathBuf>,
        /// Seconds to record when not given a --cfile
        #[arg(long, default_value_t = 20, value_name = "SECONDS")]
        record_seconds: u64,
        /// Sample rate for recording and decoding
        #[arg(long, default_value_t = 1_000_000, value_name = "HZ")]
        samp_rate: u64,
        /// Keep the recorded cfile instead of deleting it
        #[arg(long)]
        keep_cfile: bool,
        /// Directory for the capture (and any kept cfile)
        #[arg(long, default_value = "/var/lib/cellcap/captures", value_name = "DIR")]
        output_dir: PathBuf,
    },
    /// Watch GSM and LTE (and, experimentally, 5G) traffic together, live
    Monitor {
        /// A GSM radio: a device then settings, e.g. "hackrf=0 ppm=-10 arfcn=7,11"
        /// or "uhd cells=4". Repeat for several. (See `run` for the settings.)
        #[arg(long = "gsm", value_name = "SPEC", value_parser = spec::parse)]
        gsm: Vec<spec::Spec>,
        /// An LTE carrier: a device and a frequency, e.g. "uhd freq=2645M gain=60".
        /// Repeat for several. Needs LTESniffer and, for the B210, root.
        #[arg(long = "lte", value_name = "SPEC", value_parser = spec::parse)]
        lte: Vec<spec::Spec>,
        /// An experimental live 5G (NR) carrier: a device and the SSB frequency,
        /// e.g. "uhd freq=3420.48M". Research-grade; may not lock on.
        #[arg(long = "nr", value_name = "SPEC", value_parser = spec::parse)]
        nr: Vec<spec::Spec>,
        #[command(flatten)]
        scan: ScanArgs,
        /// Directory for the capture files
        #[arg(long, default_value = "/var/lib/cellcap/captures", value_name = "DIR")]
        output_dir: PathBuf,
        /// Watch only; do not save the GSM pcapng (LTE/5G still write their own pcap)
        #[arg(long = "no-write")]
        no_write: bool,
    },
    /// Capture to pcapng files until stopped (this is what the service runs)
    Run {
        /// Capture with several radios at once: repeat for each. A device, then settings:
        /// name, gain, ppm, band, arfcn, freq, cells, plmn, antennas, amp. Settings left out
        /// come from the other options. E.g. --radio "uhd cells=4" --radio "hackrf=0 arfcn=7,11"
        #[arg(long = "radio", value_name = "SPEC", value_parser = spec::parse, conflicts_with_all = ["device", "freqs", "arfcns"])]
        radios: Vec<spec::Spec>,
        #[command(flatten)]
        radio: RadioArgs,
        #[command(flatten)]
        scan: ScanArgs,
        /// Downlink frequency to capture, e.g. 937.2M. Repeat to cycle through several.
        /// Without --freq or --arfcn, cellcap scans and picks the strongest cell.
        #[arg(long = "freq", value_name = "FREQUENCY", value_parser = freq::parse_hz)]
        freqs: Vec<u64>,
        /// Channel number to capture, as an alternative to --freq. Repeatable.
        #[arg(long = "arfcn", value_name = "ARFCN")]
        arfcns: Vec<u16>,
        /// After a scan, capture this many of the cells found
        #[arg(long, default_value_t = 1, value_name = "COUNT")]
        cells: usize,
        /// After a scan, only pick cells of this network: MCC then MNC, e.g. 23801
        #[arg(long, value_name = "MCCMNC")]
        plmn: Option<String>,
        /// Seconds on each channel when capturing several
        #[arg(long, default_value_t = 120, value_name = "SECONDS")]
        dwell: u64,
        /// Restart the decoder when no frame arrives for this many seconds
        #[arg(long, default_value_t = 45, value_name = "SECONDS")]
        stall_seconds: u64,
        /// Directory for the capture files
        #[arg(long, default_value = "/var/lib/cellcap/captures", value_name = "DIR")]
        output_dir: PathBuf,
        /// Start a new file after this many minutes
        #[arg(long, default_value_t = 60, value_name = "MINUTES")]
        rotate_minutes: u64,
        /// Start a new file after this many megabytes
        #[arg(long, default_value_t = 50, value_name = "MB")]
        rotate_mb: u64,
        /// Delete the oldest captures when the directory exceeds this many megabytes
        #[arg(long, default_value_t = 2000, value_name = "MB")]
        max_total_mb: u64,
        /// Show a live terminal dashboard (tabs: overview, live, cells, captures, log)
        #[arg(short, long)]
        interactive: bool,
        /// Print one readable line per message to stdout instead of the dashboard
        #[arg(long)]
        stream: bool,
        /// Do not write capture files (to just watch with --interactive or --stream)
        #[arg(long)]
        no_write: bool,
        /// Leave paging messages out of the capture. They carry the temporary
        /// or permanent identities of other subscribers.
        #[arg(long)]
        drop_paging: bool,
        /// Also mirror every GSMTAP frame to a remote UDP address for a live
        /// Wireshark, e.g. 172.22.22.20:4729 (direct) or :5555 (udpdump listener)
        #[arg(long = "gsmtap-udp", value_name = "HOST:PORT", value_parser = parse_forward)]
        gsmtap_udp: Option<SocketAddr>,
    },
}

#[derive(Args)]
struct RadioArgs {
    /// SDR to use, as gr-osmosdr device arguments: rtl=0, hackrf=0, uhd, ...
    #[arg(long, default_value = "rtl=0", value_name = "ARGS")]
    device: String,
    /// RF gain in dB
    #[arg(long, default_value_t = 40.0, value_name = "DB")]
    gain: f32,
    /// Frequency correction in parts per million
    #[arg(
        long,
        default_value_t = 0,
        allow_hyphen_values = true,
        value_name = "PPM"
    )]
    ppm: i32,
    /// Local UDP port the decoder delivers frames to (the decoder also uses the next port up)
    #[arg(long, default_value_t = 47290, value_name = "PORT", value_parser = clap::value_parser!(u16).range(1024..65535))]
    port: u16,
    /// Receive inputs to use on a USRP B210: 2 decodes every channel from both antennas
    #[arg(long, default_value_t = 1, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=2))]
    antennas: u8,
    /// Switch on the HackRF's front-end amplifier (for weak signals)
    #[arg(long)]
    amp: bool,
    /// Show the output of the radio tools (gr-gsm, rtl_power, hackrf_sweep)
    #[arg(long)]
    verbose_radio: bool,
}

#[derive(Args)]
struct ScanArgs {
    /// Band to scan: GSM900, DCS1800 or GSM850. Repeatable.
    #[arg(long = "band", default_value = "GSM900", value_name = "BAND", value_parser = freq::Band::parse)]
    bands: Vec<freq::Band>,
    /// Probe this many of the strongest channels per band
    #[arg(long = "scan-top", default_value_t = 8, value_name = "COUNT")]
    top: usize,
    /// Seconds to listen on each channel while probing
    #[arg(long, default_value_t = 15, value_name = "SECONDS")]
    probe_seconds: u64,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum DecodeModeArg {
    Bcch,
    #[value(name = "bcch-sdcch4")]
    BcchSdcch4,
    Sdcch8,
    Tchf,
    Tchh,
}

impl From<DecodeModeArg> for radio::DecodeMode {
    fn from(m: DecodeModeArg) -> Self {
        match m {
            DecodeModeArg::Bcch => radio::DecodeMode::Bcch,
            DecodeModeArg::BcchSdcch4 => radio::DecodeMode::BcchSdcch4,
            DecodeModeArg::Sdcch8 => radio::DecodeMode::Sdcch8,
            DecodeModeArg::Tchf => radio::DecodeMode::Tchf,
            DecodeModeArg::Tchh => radio::DecodeMode::Tchh,
        }
    }
}

impl RadioArgs {
    fn radio(&self) -> radio::Radio {
        radio::Radio {
            device: self.device.clone(),
            gain: self.gain,
            ppm: self.ppm,
            port: self.port,
            verbose: self.verbose_radio,
            antennas: self.antennas,
            amp: self.amp,
        }
    }

    /// The radio with its device arguments checked against the attached board:
    /// a USRP gets the right FPGA image, or an error instead of the wrong one.
    fn live_radio(&self) -> Result<radio::Radio> {
        ready(self.radio())
    }
}

/// Check a radio's settings against the attached hardware.
fn ready(mut r: radio::Radio) -> Result<radio::Radio> {
    let uhd = r.kind() == radio::Kind::Uhd;
    if r.antennas > 1 && !uhd {
        bail!(
            "{} has one receive input; two antennas need a USRP B210",
            r.device
        );
    }
    if uhd {
        r.device = uhd::osmosdr_args(&r.device)?;
    }
    Ok(r)
}

/// One radio of a capture: what it is called, how it is driven and what it does.
struct Station {
    name: String,
    radio: radio::Radio,
    socket: UdpSocket,
    options: capture::Options,
}

/// A short name per radio: the one given, or its kind, numbered when repeated.
fn station_names(radios: &[(Option<String>, radio::Kind)]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for (given, kind) in radios {
        let base = given.clone().unwrap_or_else(|| {
            match kind {
                radio::Kind::RtlSdr => "rtl",
                radio::Kind::HackRf => "hackrf",
                radio::Kind::Uhd => "usrp",
                radio::Kind::Other => "sdr",
            }
            .to_string()
        });
        let mut name = base.clone();
        let mut n = 2;
        while names.contains(&name) {
            name = format!("{base}{n}");
            n += 1;
        }
        names.push(name);
    }
    names
}

/// Run every radio on its own thread until all have stopped. One that fails
/// does not take the others down.
fn run_all(
    stations: &[Station],
    writer: Option<pcapng::Writer>,
    reporter: impl Fn(usize) -> capture::Reporter,
) -> Result<()> {
    let writer = writer.map(std::sync::Mutex::new);
    let results: Vec<Result<()>> = std::thread::scope(|scope| {
        let running: Vec<_> = stations
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let output = writer.as_ref().map(|writer| capture::Output {
                    writer,
                    interface: i as u32,
                });
                let rep = reporter(i);
                scope.spawn(move || {
                    let result = capture::run(&s.radio, &s.socket, output, rep, &s.options);
                    if let (Err(e), true) = (&result, stations.len() > 1) {
                        eprintln!("warning: {}: {e:#}; the other radios continue", s.name);
                    }
                    result
                })
            })
            .collect();
        running
            .into_iter()
            .map(|t| {
                t.join()
                    .unwrap_or_else(|_| Err(anyhow!("a capture thread failed")))
            })
            .collect()
    });
    if let Some(w) = writer {
        w.into_inner().unwrap_or_else(|e| e.into_inner()).close()?;
    }
    results.into_iter().collect()
}

/// The start-up banner, with its colour codes removed when `color` is false.
fn banner(color: bool) -> String {
    let art = include_str!("banner.txt")
        .trim_end()
        .replace("{version}", env!("CARGO_PKG_VERSION"));
    if color {
        return art;
    }
    let mut plain = String::with_capacity(art.len());
    let mut chars = art.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip the escape sequence up to and including its final letter.
            for e in chars.by_ref() {
                if e.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            plain.push(c);
        }
    }
    plain
}

/// Resolve a `HOST:PORT` string to a socket address for `--gsmtap-udp`.
fn parse_forward(s: &str) -> Result<SocketAddr> {
    s.to_socket_addrs()
        .with_context(|| format!("'{s}' is not a HOST:PORT I can resolve"))?
        .next()
        .ok_or_else(|| anyhow!("'{s}' resolved to no address"))
}

fn socket(port: u16) -> Result<UdpSocket> {
    let s = UdpSocket::bind(("127.0.0.1", port)).with_context(|| {
        format!("binding UDP 127.0.0.1:{port} (is another cellcap or GSMTAP listener running? choose another with --port)")
    })?;
    s.set_read_timeout(Some(Duration::from_millis(250)))?;
    Ok(s)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, stop.clone())?;
    }
    let _ = STOP.set(stop);

    // `--disclaimer` (global flag) prints and exits, whatever else was given.
    if cli.disclaimer {
        disclaimer::print();
        return Ok(());
    }

    // No subcommand (bare `cellcap`), or `cellcap ui`: the interactive control panel.
    let command = match cli.command {
        None | Some(Command::Ui) => return ui::run(),
        Some(c) => c,
    };

    match command {
        Command::Ui => unreachable!("handled above"),
        Command::Disclaimer => disclaimer::print(),
        Command::Scan { radio, scan } => {
            let r = radio.live_radio()?;
            let s = socket(r.port)?;
            let found = scan::scan(
                "",
                &r,
                &s,
                &scan.bands,
                scan.top,
                scan.probe_seconds,
                &mut |_| {},
            )?;
            if found.is_empty() {
                bail!("nothing found: no channel stands out in the scanned band(s)");
            }
            print!("{}", scan::table(&found));
        }
        Command::Survey {
            device,
            bands,
            techs,
            antennas,
            gain,
            ppm,
            verbose_radio,
        } => {
            let job = survey::Job {
                device,
                bands: if bands.is_empty() {
                    survey::EUROPE.to_vec()
                } else {
                    bands
                },
                techs: if techs.is_empty() {
                    vec![survey::Tech::Umts, survey::Tech::Lte, survey::Tech::Nr]
                } else {
                    techs
                },
                gain,
                ppm,
                antennas,
                verbose: verbose_radio,
            };
            let found = survey::run(&job)?;
            print!("{}", survey::table(&found, &job.techs));
        }
        Command::Inspect { files } => {
            for (i, file) in files.iter().enumerate() {
                if i > 0 {
                    println!();
                }
                print!("{}", inspect::report(file)?);
            }
        }
        Command::Check => check::run()?,
        Command::Lookup { query } => {
            let numeric = |s: &String| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
            match query.as_slice() {
                // MCC MNC -> one network.
                [mcc, mnc] if numeric(mcc) && numeric(mnc) => {
                    let label = e212::describe(mcc, mnc);
                    if label.is_empty() {
                        println!("{mcc}/{mnc}  (unknown)");
                    } else {
                        println!("{mcc}/{mnc}  {label}");
                    }
                }
                // MCC -> country and all its networks.
                [mcc] if numeric(mcc) => {
                    println!(
                        "MCC {mcc}  {}",
                        e212::country(mcc).unwrap_or("(unknown country)")
                    );
                    let ops = e212::operators_for(mcc);
                    if ops.is_empty() {
                        println!("  (no networks listed)");
                    }
                    for (mnc, name) in ops {
                        println!("  {mcc}/{mnc:<3}  {name}");
                    }
                }
                // Anything else -> treat as a country name.
                _ => {
                    let q = query.join(" ");
                    let hits = e212::country_codes(&q);
                    if hits.is_empty() {
                        println!("no country matching {q:?}");
                    }
                    for (mcc, name) in hits {
                        println!(
                            "MCC {mcc}  {name}  ({} network(s))",
                            e212::operators_for(mcc).len()
                        );
                    }
                }
            }
        }
        Command::ExtractKc { device, baud } => {
            let kc = atmodem::read_kc(&device, baud)?;
            println!("Kc    {}", kc.kc_hex);
            println!("CKSN  {}", kc.sequence);
            eprintln!(
                "info: decipher a channel with: cellcap decode --freq <F> --arfcn <N> \
                 --mode sdcch8 --timeslot <T> --cipher-a5 1 --cipher-kc {}",
                kc.kc_hex
            );
        }
        Command::SimInfo { device, baud } => {
            let info = atmodem::read_sim_info(&device, baud)?;
            if let Some(imsi) = &info.imsi {
                println!("IMSI        {imsi}");
            }
            if let Some(l) = &info.loci {
                println!("TMSI        {}", l.tmsi);
                println!("LAI         MCC {} MNC {} LAC {}", l.mcc, l.mnc, l.lac);
                println!("Registered  {}", l.status);
            }
            if let Some(kc) = &info.kc {
                println!("Kc          {}  (CKSN {})", kc.kc_hex, kc.sequence);
            }
            if let Some(kc) = &info.kc_gprs {
                println!("Kc (GPRS)   {}  (seq {})", kc.kc_hex, kc.sequence);
            }
            if info.kc.is_none() {
                eprintln!(
                    "info: no GSM Kc stored yet — force a 2G authentication, then read again"
                );
            }
        }
        Command::AuditSim { device, baud } => simaudit::run(&device, baud)?,
        Command::AuditCell {
            radio,
            scan,
            arfcn,
            freq,
            seconds,
            no_scan,
            history,
            output_dir,
        } => {
            let hz = match (freq, arfcn) {
                (Some(f), _) => f,
                (None, Some(a)) => freq::arfcn_to_hz(a)
                    .with_context(|| format!("ARFCN {a} is not in a known band"))?,
                (None, None) => bail!("audit-cell needs the cell: give --arfcn or --freq"),
            };
            let r = radio.live_radio()?;
            let s = socket(r.port)?;
            let opts = audit::Opts {
                seconds,
                bands: scan.bands,
                scan_top: scan.top,
                probe_seconds: scan.probe_seconds,
                scan: !no_scan,
                history: (!history.as_os_str().is_empty()).then_some(history),
                output_dir: (!output_dir.as_os_str().is_empty()).then_some(output_dir),
            };
            audit::run(&r, &s, hz, &opts)?;
        }
        Command::Lte {
            freq,
            earfcn,
            antennas,
            threads,
            gain,
            rf_args,
            cell_id,
            prb,
            output_dir,
            verbose,
        } => {
            let freq_hz = match (freq, earfcn) {
                (Some(f), _) => f,
                (None, Some(e)) => lte::earfcn_to_hz(e).ok_or_else(|| {
                    anyhow!("EARFCN {e} is not in the FDD bands cellcap knows; pass --freq instead")
                })?,
                (None, None) => {
                    bail!("give --freq (e.g. 1842.5M) or --earfcn for the LTE downlink")
                }
            };
            if cell_id.is_some() != prb.is_some() {
                bail!("--cell-id and --prb go together: a fixed cell needs both, or give neither to search");
            }
            let job = lte::Job {
                freq_hz,
                antennas,
                threads,
                gain,
                rf_args: uhd::rf_args(&rf_args)?,
                cell_search: cell_id.is_none(),
                cell_id,
                prb,
                output_dir,
                verbose,
            };
            lte::run(&job)?;
        }
        Command::Monitor {
            gsm,
            lte,
            nr,
            scan,
            output_dir,
            no_write,
        } => monitor_command(gsm, lte, nr, scan, output_dir, no_write)?,
        Command::Decode {
            radio,
            freq,
            arfcn,
            mode,
            timeslot,
            subslot,
            cipher_a5,
            cipher_kc,
            cipher_ki,
            cfile,
            record_seconds,
            samp_rate,
            keep_cfile,
            output_dir,
        } => {
            if cipher_ki.is_some() {
                bail!(
                    "--cipher-ki cannot be used directly: Ki is the SIM master key, not the A5 \
                     session key. Derive the per-session Kc from Ki and the RAND in the \
                     Authentication Request (e.g. with osmo-sim-auth), or read Kc from the test \
                     phone, then pass it with --cipher-kc."
                );
            }
            let cipher = match (cipher_kc, cipher_a5) {
                (Some(kc), a5) => Some(radio::Cipher {
                    a5: a5.unwrap_or(1),
                    kc,
                }),
                (None, Some(_)) => bail!("--cipher-a5 needs --cipher-kc (the session key)"),
                (None, None) => None,
            };
            let hz = match (freq, arfcn) {
                (Some(f), _) => f,
                (None, Some(a)) => freq::arfcn_to_hz(a)
                    .with_context(|| format!("ARFCN {a} is not in a known band"))?,
                (None, None) => {
                    bail!("decode needs the cell frequency: give --freq or --arfcn")
                }
            };
            let r = match cfile {
                Some(_) => radio.radio(),
                None => radio.live_radio()?,
            };
            let s = socket(r.port)?;
            let limits = pcapng::Limits {
                rotate_after: Duration::from_secs(3600),
                rotate_bytes: 200 * 1024 * 1024,
                max_total_bytes: 4000 * 1024 * 1024,
            };
            let m: radio::DecodeMode = mode.into();
            let description = format!(
                "GSM {} timeslot {timeslot} decoded by gr-gsm{}",
                m.flag(),
                if cipher.is_some() {
                    " (deciphered)"
                } else {
                    ""
                }
            );
            let mut writer =
                pcapng::Writer::new(&output_dir, limits, pcapng::Interface::single(description))?;
            let job = decode::Job {
                hz,
                mode: m,
                timeslot,
                subslot,
                cipher,
                cfile,
                record_seconds,
                samp_rate,
                keep_cfile,
            };
            decode::run(&r, &s, &mut writer, &job, &output_dir)?;
            writer.close()?;
        }
        Command::Run {
            radios,
            radio,
            scan,
            freqs,
            arfcns,
            cells,
            plmn,
            dwell,
            stall_seconds,
            output_dir,
            rotate_minutes,
            rotate_mb,
            max_total_mb,
            drop_paging,
            interactive,
            stream,
            no_write,
            gsmtap_udp,
        } => {
            if no_write && !(interactive || stream || gsmtap_udp.is_some()) {
                bail!("--no-write without --interactive, --stream or --gsmtap-udp would capture nothing and show nothing");
            }
            if interactive && stream {
                bail!("--interactive and --stream are two ways to watch; choose one");
            }
            if interactive && !std::io::stdout().is_terminal() {
                bail!("--interactive needs a terminal; use --stream for a plain view, or neither to run headless");
            }
            let colour = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            let mut targets = freqs;
            for a in arfcns {
                targets.push(freq::arfcn_to_hz(a).with_context(|| {
                    format!("ARFCN {a} is not in GSM 850, GSM 900 or DCS 1800")
                })?);
            }
            targets.dedup();
            // Without --radio there is one, described by the plain options.
            let specs = if radios.is_empty() {
                vec![spec::Spec {
                    device: radio.device.clone(),
                    targets,
                    ..spec::Spec::default()
                }]
            } else {
                radios
            };
            let mut ready_radios: Vec<radio::Radio> = Vec::new();
            for (i, spec) in specs.iter().enumerate() {
                let r = ready(radio::Radio {
                    device: spec.device.clone(),
                    gain: spec.gain.unwrap_or(radio.gain),
                    ppm: spec.ppm.unwrap_or(radio.ppm),
                    // Each decoder uses its port and the next one up.
                    port: radio.port + 10 * i as u16,
                    verbose: radio.verbose_radio,
                    antennas: spec.antennas.unwrap_or(radio.antennas),
                    amp: spec.amp || radio.amp,
                })
                .with_context(|| format!("radio {}", spec.device))?;
                if ready_radios.iter().any(|o| o.device == r.device) {
                    bail!(
                        "{} is given twice; one SDR can only be used once",
                        spec.device
                    );
                }
                ready_radios.push(r);
            }
            let names = station_names(
                &specs
                    .iter()
                    .zip(&ready_radios)
                    .map(|(s, r)| (s.name.clone(), r.kind()))
                    .collect::<Vec<_>>(),
            );
            let several = specs.len() > 1;
            let mut stations = Vec::new();
            for ((spec, r), name) in specs.into_iter().zip(ready_radios).zip(names) {
                stations.push(Station {
                    name,
                    socket: socket(r.port)?,
                    options: capture::Options {
                        targets: spec.targets,
                        bands: if spec.bands.is_empty() {
                            scan.bands.clone()
                        } else {
                            spec.bands
                        },
                        cells: spec.cells.unwrap_or(cells),
                        plmn: spec.plmn.or_else(|| plmn.clone()),
                        scan_top: scan.top,
                        probe_seconds: scan.probe_seconds,
                        dwell: Duration::from_secs(dwell.max(10)),
                        stall: Duration::from_secs(stall_seconds.max(10)),
                        drop_paging,
                        forward: gsmtap_udp,
                    },
                    radio: r,
                });
            }
            let limits = pcapng::Limits {
                rotate_after: Duration::from_secs(rotate_minutes.max(1) * 60),
                rotate_bytes: rotate_mb.max(1) * 1024 * 1024,
                max_total_bytes: max_total_mb.max(1) * 1024 * 1024,
            };
            let describe = |device: &str| {
                format!(
                    "GSM broadcast and common control channels received with {device} and decoded by gr-gsm"
                )
            };
            let interfaces = match stations.as_slice() {
                [one] => pcapng::Interface::single(describe(&one.radio.device)),
                many => many
                    .iter()
                    .map(|s| pcapng::Interface {
                        name: s.name.clone(),
                        description: describe(&s.radio.device),
                    })
                    .collect(),
            };
            let writer = match no_write {
                true => None,
                false => Some(pcapng::Writer::new(&output_dir, limits, interfaces)?),
            };
            let output = (!no_write).then(|| output_dir.display().to_string());
            // Lines on stderr and in the log say which radio they are about.
            let prefix = |s: &Station| match several {
                true => format!("{}: ", s.name),
                false => String::new(),
            };
            if interactive {
                let model = Arc::new(model::Model::new(
                    stations
                        .iter()
                        .map(|s| (s.name.clone(), s.radio.label()))
                        .collect(),
                    output,
                ));
                let prefixes: Vec<String> = stations.iter().map(prefix).collect();
                run_tui(stations, writer, model, prefixes)?;
            } else {
                eprintln!(
                    "info: cellcap {} starting; device {}, output {}",
                    env!("CARGO_PKG_VERSION"),
                    stations
                        .iter()
                        .map(|s| s.radio.device.as_str())
                        .collect::<Vec<_>>()
                        .join(" and "),
                    output.unwrap_or_else(|| "none (--no-write)".into())
                );
                run_all(&stations, writer, |i| {
                    let s = &stations[i];
                    if stream {
                        let tag = several.then(|| s.name.clone());
                        capture::Reporter::Stream(live::Live::new(colour, tag), prefix(s))
                    } else {
                        capture::Reporter::Headless(prefix(s))
                    }
                })?;
            }
        }
    }
    Ok(())
}

/// Is this a command line that cellcap understands?
#[cfg(test)]
fn accepts(args: &[String]) -> bool {
    Cli::try_parse_from(std::iter::once("cellcap".to_string()).chain(args.iter().cloned())).is_ok()
}

/// Run the capture loop on a worker thread and the dashboard on this one.
fn run_tui(
    stations: Vec<Station>,
    writer: Option<pcapng::Writer>,
    model: Arc<model::Model>,
    prefixes: Vec<String>,
) -> Result<()> {
    // Everything the capture loop would print to stderr (the scan, the writer)
    // is routed into the dashboard's log instead of over the screen.
    let _stderr = tui::capture_stderr(model.clone());
    let finished = Arc::new(AtomicBool::new(false));
    let err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let (done, err_slot, feed) = (finished.clone(), err.clone(), model.clone());
    let worker = std::thread::Builder::new()
        .name("capture".into())
        .spawn(move || {
            let res = run_all(&stations, writer, |i| {
                capture::Reporter::Tui(feed.clone(), i, prefixes[i].clone())
            });
            if let Err(e) = &res {
                *err_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(format!("{e:#}"));
            }
            done.store(true, Ordering::Relaxed);
        })?;
    let drawn = tui::run(model, finished);
    // The dashboard asked the loop to stop on its way out; wait for it.
    let _ = worker.join();
    drawn?;
    if let Some(e) = err.lock().unwrap_or_else(|e| e.into_inner()).take() {
        bail!(e);
    }
    Ok(())
}

/// Build the sources for `cellcap monitor` and run them into one dashboard.
/// GSM sources are driven by gr-gsm (as `run`), LTE by LTESniffer; each reports
/// into the shared model by its index, GSM sources first.
fn monitor_command(
    gsm: Vec<spec::Spec>,
    lte: Vec<spec::Spec>,
    nr: Vec<spec::Spec>,
    scan: ScanArgs,
    output_dir: PathBuf,
    no_write: bool,
) -> Result<()> {
    if gsm.is_empty() && lte.is_empty() && nr.is_empty() {
        bail!("give at least one source to watch: --gsm, --lte or --nr");
    }

    // One SDR cannot do two things at once.
    let devices: Vec<&str> = gsm
        .iter()
        .chain(&lte)
        .chain(&nr)
        .map(|s| s.device.as_str())
        .collect();
    for i in 0..devices.len() {
        for j in i + 1..devices.len() {
            if devices[i] == devices[j] {
                bail!(
                    "{} is used by two sources; one SDR can only do one thing at a time",
                    devices[i]
                );
            }
        }
    }

    // GSM radios, each on its own pair of UDP ports.
    let mut gsm_ready: Vec<radio::Radio> = Vec::new();
    for (i, spec) in gsm.iter().enumerate() {
        let r = ready(radio::Radio {
            device: spec.device.clone(),
            gain: spec.gain.unwrap_or(40.0),
            ppm: spec.ppm.unwrap_or(0),
            port: 47290 + 10 * i as u16,
            verbose: false,
            antennas: spec.antennas.unwrap_or(1),
            amp: spec.amp,
        })
        .with_context(|| format!("GSM radio {}", spec.device))?;
        gsm_ready.push(r);
    }

    // LTE carriers.
    let mut lte_mons: Vec<lte::Monitor> = Vec::new();
    for spec in &lte {
        let Some(&freq_hz) = spec.targets.first() else {
            bail!(
                "LTE source '{}' needs a frequency, e.g. \"{} freq=2645M\"",
                spec.device,
                spec.device
            );
        };
        let rf_args = if radio::kind_of(&spec.device) == radio::Kind::Uhd {
            uhd::rf_args("num_recv_frames=512")?
        } else {
            String::new()
        };
        lte_mons.push(lte::Monitor {
            freq_hz,
            antennas: spec.antennas.unwrap_or(2),
            threads: 4,
            gain: spec.gain,
            rf_args,
            output_dir: output_dir.clone(),
        });
    }

    // Experimental 5G carriers.
    let mut nr_mons: Vec<nr::Monitor> = Vec::new();
    for spec in &nr {
        let Some(&freq_hz) = spec.targets.first() else {
            bail!(
                "5G source '{}' needs the SSB frequency, e.g. \"{} freq=3420.48M\"",
                spec.device,
                spec.device
            );
        };
        let rf_args = if radio::kind_of(&spec.device) == radio::Kind::Uhd {
            uhd::rf_args("num_recv_frames=512")?
        } else {
            String::new()
        };
        nr_mons.push(nr::Monitor {
            freq_hz,
            rf_args,
            work_dir: output_dir.clone(),
        });
    }

    // Distinct names for every source, GSM then LTE then 5G.
    let kinds: Vec<(Option<String>, radio::Kind)> = gsm
        .iter()
        .zip(&gsm_ready)
        .map(|(s, r)| (s.name.clone(), r.kind()))
        .chain(
            lte.iter()
                .chain(&nr)
                .map(|s| (s.name.clone(), radio::kind_of(&s.device))),
        )
        .collect();
    let names = station_names(&kinds);
    let (gsm_names, rest_names) = names.split_at(gsm.len());
    let (lte_names, nr_names) = rest_names.split_at(lte.len());

    // GSM stations (as `run` builds them, with monitor defaults).
    let mut stations: Vec<Station> = Vec::new();
    for ((spec, r), name) in gsm.iter().zip(gsm_ready).zip(gsm_names) {
        stations.push(Station {
            name: name.clone(),
            socket: socket(r.port)?,
            options: capture::Options {
                targets: spec.targets.clone(),
                bands: if spec.bands.is_empty() {
                    scan.bands.clone()
                } else {
                    spec.bands.clone()
                },
                cells: spec.cells.unwrap_or(1),
                plmn: spec.plmn.clone(),
                scan_top: scan.top,
                probe_seconds: scan.probe_seconds,
                dwell: Duration::from_secs(10),
                stall: Duration::from_secs(20),
                drop_paging: false,
                forward: None,
            },
            radio: r,
        });
    }

    // The shared model lists every source, GSM then LTE then 5G.
    let model_radios: Vec<(String, String)> = stations
        .iter()
        .map(|s| (s.name.clone(), s.radio.label()))
        .chain(
            lte_names
                .iter()
                .zip(&lte)
                .chain(nr_names.iter().zip(&nr))
                .map(|(n, s)| (n.clone(), s.device.clone())),
        )
        .collect();
    let output = (!no_write).then(|| output_dir.display().to_string());
    let model = Arc::new(model::Model::new(model_radios, output));

    // GSM frames are written to one pcapng; LTE writes its own MAC-LTE pcap.
    let writer = if no_write || stations.is_empty() {
        None
    } else {
        let limits = pcapng::Limits {
            rotate_after: Duration::from_secs(60 * 60),
            rotate_bytes: 100 * 1024 * 1024,
            max_total_bytes: 2000 * 1024 * 1024,
        };
        let desc =
            |d: &str| format!("GSM broadcast and control channels from {d}, decoded by gr-gsm");
        let interfaces = match stations.as_slice() {
            [one] => pcapng::Interface::single(desc(&one.radio.device)),
            many => many
                .iter()
                .map(|s| pcapng::Interface {
                    name: s.name.clone(),
                    description: desc(&s.radio.device),
                })
                .collect(),
        };
        Some(pcapng::Writer::new(&output_dir, limits, interfaces)?)
    };

    let several = stations.len() + lte_mons.len() + nr_mons.len() > 1;
    let prefix = |name: &str| {
        if several {
            format!("{name}: ")
        } else {
            String::new()
        }
    };
    let gsm_prefixes: Vec<String> = gsm_names.iter().map(|n| prefix(n)).collect();
    let lte_prefixes: Vec<String> = lte_names.iter().map(|n| prefix(n)).collect();
    let nr_prefixes: Vec<String> = nr_names.iter().map(|n| prefix(n)).collect();
    let lte_named: Vec<(String, lte::Monitor)> = lte_names.iter().cloned().zip(lte_mons).collect();
    let nr_named: Vec<(String, nr::Monitor)> = nr_names.iter().cloned().zip(nr_mons).collect();

    run_monitor(
        stations,
        lte_named,
        nr_named,
        writer,
        model,
        gsm_prefixes,
        lte_prefixes,
        nr_prefixes,
    )
}

/// Run the GSM and LTE sources on worker threads and the dashboard on this one.
/// Like [`run_tui`] but for a mix of technologies; a source that fails is
/// reported in the log and the others carry on.
#[allow(clippy::too_many_arguments)]
fn run_monitor(
    gsm: Vec<Station>,
    lte: Vec<(String, lte::Monitor)>,
    nr: Vec<(String, nr::Monitor)>,
    writer: Option<pcapng::Writer>,
    model: Arc<model::Model>,
    gsm_prefixes: Vec<String>,
    lte_prefixes: Vec<String>,
    nr_prefixes: Vec<String>,
) -> Result<()> {
    let _stderr = tui::capture_stderr(model.clone());
    let finished = Arc::new(AtomicBool::new(false));
    let (done, feed) = (finished.clone(), model.clone());
    let base = gsm.len();
    let nr_base = gsm.len() + lte.len();
    let worker = std::thread::Builder::new()
        .name("monitor".into())
        .spawn(move || {
            let writer = writer.map(std::sync::Mutex::new);
            std::thread::scope(|scope| {
                for (i, s) in gsm.iter().enumerate() {
                    let output = writer.as_ref().map(|writer| capture::Output {
                        writer,
                        interface: i as u32,
                    });
                    let rep = capture::Reporter::Tui(feed.clone(), i, gsm_prefixes[i].clone());
                    scope.spawn(move || {
                        if let Err(e) = capture::run(&s.radio, &s.socket, output, rep, &s.options) {
                            eprintln!("warning: {}: {e:#}; the other sources continue", s.name);
                        }
                    });
                }
                for (j, (name, mon)) in lte.iter().enumerate() {
                    let idx = base + j;
                    let m = feed.clone();
                    let pfx = lte_prefixes[j].clone();
                    scope.spawn(move || {
                        if let Err(e) = lte::monitor(mon, m, idx, &pfx) {
                            eprintln!("warning: {name}: {e:#}; the other sources continue");
                        }
                    });
                }
                for (j, (name, mon)) in nr.iter().enumerate() {
                    let idx = nr_base + j;
                    let m = feed.clone();
                    let pfx = nr_prefixes[j].clone();
                    scope.spawn(move || {
                        if let Err(e) = nr::monitor(mon, m, idx, &pfx) {
                            eprintln!("warning: {name}: {e:#}; the other sources continue");
                        }
                    });
                }
            });
            if let Some(w) = writer {
                let _ = w.into_inner().unwrap_or_else(|e| e.into_inner()).close();
            }
            done.store(true, Ordering::Relaxed);
        })?;
    let drawn = tui::run(model, finished);
    let _ = worker.join();
    drawn
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radios_get_distinct_names() {
        use radio::Kind::*;
        let names = station_names(&[
            (None, Uhd),
            (None, HackRf),
            (Some("roof".into()), HackRf),
            (None, HackRf),
        ]);
        assert_eq!(names, ["usrp", "hackrf", "roof", "hackrf2"]);
    }

    #[test]
    fn banner_without_colour_has_no_escape_codes() {
        assert!(banner(true).contains('\x1b'));
        let plain = banner(false);
        assert!(!plain.contains('\x1b') && !plain.contains("[0m"));
        assert!(plain.contains(concat!("cellcap ", env!("CARGO_PKG_VERSION"))));
        // Every line of the lower box is the same width.
        let widths: Vec<usize> = plain
            .lines()
            .filter(|l| ["   ║ ", "   ╔═", "   ╚═"].iter().any(|p| l.starts_with(p)))
            .map(|l| l.chars().count())
            .collect();
        assert!(widths.len() >= 8 && widths.iter().all(|w| *w == widths[0]));
    }
}
