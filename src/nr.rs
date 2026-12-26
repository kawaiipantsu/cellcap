//! Experimental passive 5G (NR) monitoring by driving 5GSniffer.
//!
//! What is honestly reachable passively, and what this does: 5GSniffer syncs to
//! the SSB and decodes the **MIB** — the cell identity, the system frame number
//! and the subcarrier spacing. That proves a 5G cell is on air and shows its
//! frame counter advancing. It is surfaced into the same dashboard as GSM and
//! LTE, tagged `5g`.
//!
//! What it does *not* do: recover UE traffic (PDCCH/DCI). Blind PDCCH decoding
//! needs the cell's CORESET configuration — scrambling ids, interleaving, bundle
//! sizes — which 3GPP carries in UE-specific RRC, not in anything broadcast. In
//! practice those come from a handset's diagnostic interface (QXDM/QCSuper/NSG),
//! so they are out of reach for a passive receiver. cellcap does not pretend
//! otherwise: it reports the MIB and says the rest is not decoded.

use crate::live::Tone;
use crate::model::{Cat, Event, Level, Model, Phase, Tech};
use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const SNIFFER: &str = "5g_sniffer";
/// Sample rate for the SSB search; 23.04 MHz covers the SSB of any numerology.
const SAMPLE_RATE: u64 = 23_040_000;

/// A live 5G carrier to watch.
pub struct Monitor {
    /// Centre frequency of the synchronisation block, in Hz.
    pub freq_hz: u64,
    /// UHD device arguments (with the clone's FPGA image resolved).
    pub rf_args: String,
    /// Where the generated config is written.
    pub work_dir: PathBuf,
}

/// Locate the 5GSniffer binary: an env override, next to cellcap, the usual
/// install and build paths, then PATH.
pub fn find() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("CELLCAP_5GSNIFFER") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "CELLCAP_5GSNIFFER points at {}, which is not a file",
            p.display()
        );
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent().map(|d| d.join(SNIFFER)) {
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    for cand in [
        PathBuf::from("/usr/local/bin").join(SNIFFER),
        PathBuf::from("/srv/sdr-tools/5GSniffer/5gsniffer/build/src").join(SNIFFER),
    ] {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    crate::radio::which(SNIFFER).ok_or_else(|| {
        anyhow!(
            "5GSniffer was not found. Build it with tools/build-5gsniffer.sh, then install \
             its 5g_sniffer to /usr/local/bin or set CELLCAP_5GSNIFFER to its path."
        )
    })
}

/// The SSB subcarrier spacing most cells use in a band: the TDD mid-bands are
/// 30 kHz (numerology 1), FDD below them 15 kHz (numerology 0). A starting
/// point; the sync still finds the cell if the guess is off by a numerology.
pub fn numerology_for(hz: u64) -> u8 {
    let mhz = hz / 1_000_000;
    let tdd = (2300..=2400).contains(&mhz) // n40
        || (2496..=2690).contains(&mhz) // n38 / n41
        || (3300..=4200).contains(&mhz); // n77 / n78
    u8::from(tdd)
}

/// A 5GSniffer TOML config for a live SSB search at `freq_hz`. The `[[pdcch]]`
/// table is required by the parser; its values do not matter here because UE
/// PDCCH is not decoded, but it must be present and well-formed.
pub fn config(freq_hz: u64, rf_args: &str) -> String {
    let num = numerology_for(freq_hz);
    format!(
        "[sniffer]\n\
         file_path = \"\"\n\
         sample_rate = {SAMPLE_RATE}\n\
         frequency = {freq_hz}\n\
         ssb_numerology = {num}\n\
         rf_args = \"{rf_args}\"\n\
         \n\
         [[pdcch]]\n\
         coreset_id = 0\n\
         subcarrier_offset = 0\n\
         num_prbs = 48\n\
         numerology = {num}\n\
         dci_sizes_list = [39]\n\
         scrambling_id_start = 0\n\
         scrambling_id_end = 0\n\
         rnti_start = 0\n\
         rnti_end = 1\n\
         interleaving_pattern = \"interleaved\"\n\
         coreset_duration = 1\n\
         AL_corr_thresholds = [1, 1, 0.5, 1, 1]\n\
         num_candidates_per_AL = [0, 0, 0, 0, 0]\n"
    )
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

/// A decoded Master Information Block.
#[derive(Debug, PartialEq)]
pub struct Mib {
    pub cell_id: u32,
    pub sfn: u32,
    /// Numerology: 0 = 15 kHz, 1 = 30 kHz, …
    pub scs: u8,
}

impl Mib {
    /// Subcarrier spacing in kHz.
    pub fn khz(&self) -> u32 {
        15 << self.scs
    }
}

/// State across 5GSniffer's multi-line MIB report.
#[derive(Default)]
pub struct MibScan {
    cell_id: Option<u32>,
}

/// Parse one output line. 5GSniffer prints the MIB over several lines:
/// "Got MIB", "SSB", " Cell ID: 360 ", " MIB: SFN: 280, SCS: 1 ". The cell id
/// comes first; the SFN line completes the report.
pub fn parse_mib(st: &mut MibScan, raw: &str) -> Option<Mib> {
    let l = strip_ansi(raw);
    if let Some(i) = l.find("Cell ID:") {
        st.cell_id = l[i + "Cell ID:".len()..]
            .split_whitespace()
            .next()
            .and_then(|n| n.parse().ok());
        return None;
    }
    if let Some(i) = l.find("SFN:") {
        let rest = &l[i + "SFN:".len()..];
        let sfn = rest.split(',').next()?.trim().parse().ok()?;
        let scs = rest
            .split("SCS:")
            .nth(1)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()?;
        let cell_id = st.cell_id.take()?;
        return Some(Mib { cell_id, sfn, scs });
    }
    None
}

/// Read one of 5GSniffer's output streams, feeding MIBs into the dashboard.
/// The first MIB names the cell; later ones refresh the frame number, at most
/// every few seconds so the feed stays readable.
fn pump(out: impl std::io::Read, model: &Model, radio: usize, freq_hz: u64, prefix: &str) {
    let mut st = MibScan::default();
    let mut first = true;
    let mut last = Instant::now() - Duration::from_secs(10);
    for line in BufReader::new(out).lines().map_while(Result::ok) {
        let Some(mib) = parse_mib(&mut st, &line) else {
            continue;
        };
        if first {
            first = false;
            model.set_channel(
                radio,
                &format!(
                    "{} · NR cell {} · {} kHz",
                    crate::freq::mhz(freq_hz),
                    mib.cell_id,
                    mib.khz()
                ),
            );
            model.log(
                Level::Info,
                &format!(
                    "{prefix}5G cell {} on air ({} kHz); MIB only — UE traffic is not decoded",
                    mib.cell_id,
                    mib.khz()
                ),
            );
            model.event(Event {
                radio,
                tech: Tech::Nr,
                ident: mib.cell_id.to_string(),
                dbm: None,
                channel: "PBCH".into(),
                cat: Cat::SystemInfo,
                tone: Tone::SystemInfo,
                label: "5G cell found".into(),
                detail: format!("MIB · SFN {} · {} kHz", mib.sfn, mib.khz()),
            });
        } else if last.elapsed() >= Duration::from_secs(3) {
            last = Instant::now();
            model.event(Event {
                radio,
                tech: Tech::Nr,
                ident: mib.cell_id.to_string(),
                dbm: None,
                channel: "PBCH".into(),
                cat: Cat::SystemInfo,
                tone: Tone::SystemInfo,
                label: "Master Information".into(),
                detail: format!("SFN {} · {} kHz", mib.sfn, mib.khz()),
            });
        }
    }
}

/// Monitor one 5G carrier live, reporting into the shared dashboard model until
/// asked to stop. Experimental: it reports the MIB and nothing deeper.
pub fn monitor(mon: &Monitor, model: Arc<Model>, radio: usize, prefix: &str) -> Result<()> {
    let bin = find()?;
    std::fs::create_dir_all(&mon.work_dir)
        .with_context(|| format!("creating {}", mon.work_dir.display()))?;
    let cfg_path = mon
        .work_dir
        .join(format!("nr_{}.toml", mon.freq_hz / 1_000_000));
    std::fs::write(&cfg_path, config(mon.freq_hz, &mon.rf_args))
        .with_context(|| format!("writing {}", cfg_path.display()))?;

    model.set_tech(radio, Tech::Nr);
    model.set_phase(radio, Phase::Scanning);
    model.set_channel(
        radio,
        &format!("{} (searching)", crate::freq::mhz(mon.freq_hz)),
    );
    model.log(
        Level::Info,
        &format!(
            "{prefix}experimental 5G at {} via {} (SSB sync + MIB only)",
            crate::freq::mhz(mon.freq_hz),
            bin.display()
        ),
    );

    let mut child = Command::new(&bin)
        .arg(&cfg_path)
        .current_dir(&mon.work_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", bin.display()))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let started = Instant::now();

    std::thread::scope(|scope| {
        // 5GSniffer logs over both streams depending on the sink; parse both.
        scope.spawn(|| pump(stdout, &model, radio, mon.freq_hz, prefix));
        scope.spawn(|| pump(stderr, &model, radio, mon.freq_hz, prefix));
        loop {
            if crate::stopping() {
                crate::radio::stop_with(&mut child, libc::SIGINT, Duration::from_secs(5));
                break;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() && started.elapsed().as_secs() < 3 {
                        model.log(
                            Level::Warn,
                            &format!(
                                "{prefix}5GSniffer exited at once ({status}); needs the SDR and, \
                                 for a B210 clone, its FPGA image"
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numerology_by_band() {
        assert_eq!(numerology_for(3_420_480_000), 1); // n78, 30 kHz
        assert_eq!(numerology_for(2_316_050_000), 1); // n40, 30 kHz
        assert_eq!(numerology_for(778_850_000), 0); // n28, 15 kHz
        assert_eq!(numerology_for(1_867_350_000), 0); // n3, 15 kHz
    }

    #[test]
    fn parses_a_mib_report() {
        let mut st = MibScan::default();
        assert_eq!(parse_mib(&mut st, "[info] [syncer.cc:369] Got MIB"), None);
        assert_eq!(parse_mib(&mut st, "SSB "), None);
        assert_eq!(parse_mib(&mut st, " Cell ID: 360 "), None);
        assert_eq!(
            parse_mib(&mut st, " MIB: SFN: 280, SCS: 1 "),
            Some(Mib {
                cell_id: 360,
                sfn: 280,
                scs: 1
            })
        );
    }

    #[test]
    fn scs_to_khz() {
        assert_eq!(
            Mib {
                cell_id: 1,
                sfn: 0,
                scs: 0
            }
            .khz(),
            15
        );
        assert_eq!(
            Mib {
                cell_id: 1,
                sfn: 0,
                scs: 1
            }
            .khz(),
            30
        );
    }

    #[test]
    fn config_has_the_frequency_and_numerology() {
        let c = config(3_420_480_000, "type=b200");
        assert!(c.contains("frequency = 3420480000"));
        assert!(c.contains("ssb_numerology = 1"));
        assert!(c.contains("rf_args = \"type=b200\""));
        assert!(c.contains("[[pdcch]]"));
    }
}
