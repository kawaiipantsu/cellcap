//! The radio side: gr-gsm does the demodulation and channel decoding and
//! hands the frames over as GSMTAP on a local UDP port; the SDR vendor tools
//! measure power for the scan.

use anyhow::{anyhow, bail, Context, Result};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A dedicated/control channel decoding mode, as `grgsm_decode -m` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeMode {
    Bcch,
    BcchSdcch4,
    Sdcch8,
    Tchf,
    Tchh,
}

impl DecodeMode {
    pub fn flag(self) -> &'static str {
        match self {
            DecodeMode::Bcch => "BCCH",
            DecodeMode::BcchSdcch4 => "BCCH_SDCCH4",
            DecodeMode::Sdcch8 => "SDCCH8",
            DecodeMode::Tchf => "TCHF",
            DecodeMode::Tchh => "TCHH",
        }
    }
}

/// The A5 cipher and its session key, for decoding ciphered channels.
#[derive(Debug, Clone)]
pub struct Cipher {
    /// A5 version (1, 2 or 3).
    pub a5: u8,
    /// The session key Kc, as grgsm_decode accepts it (hex or 0x,.. bytes).
    pub kc: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    RtlSdr,
    HackRf,
    Uhd,
    Other,
}

#[derive(Debug, Clone)]
pub struct Radio {
    /// gr-osmosdr device arguments, e.g. `rtl=0` or `hackrf=0`.
    pub device: String,
    pub gain: f32,
    pub ppm: i32,
    /// Local UDP port the decoder sends GSMTAP to. The decoder itself
    /// binds the next port up.
    pub port: u16,
    /// Show the decoder's own output instead of discarding it.
    pub verbose: bool,
    /// Receive inputs to use: 2 decodes every channel from both antennas of a B210.
    pub antennas: u8,
    /// Switch on the HackRF's front-end amplifier.
    pub amp: bool,
}

/// The receiver that decodes several channels of one wide stream at once.
const RECEIVER: &str = include_str!("rx.py");
/// Room left between the outermost channels and the edges of the stream.
const EDGE_HZ: u64 = 800_000;

/// One power measurement: centre frequency and level in dB.
pub type Power = (f64, f64);

/// A cell reported by grgsm_scanner.
#[derive(Debug, Clone, PartialEq)]
pub struct ScannedCell {
    pub arfcn: u16,
    pub freq_hz: u64,
    pub cid: u16,
    pub lac: u16,
    pub mcc: u16,
    pub mnc: u16,
    pub power_db: f64,
}

/// Parse grgsm_scanner output, keeping its cell lines. Each is formatted
/// `ARFCN: %4u, Freq: %6.1fM, CID: %5u, LAC: %5u, MCC: %3u, MNC: %3u, Pwr: %3i`.
pub fn parse_scanner(out: &str) -> Vec<ScannedCell> {
    out.lines().filter_map(parse_scanner_line).collect()
}

fn parse_scanner_line(line: &str) -> Option<ScannedCell> {
    if !line.contains("ARFCN:") || !line.contains("Freq:") {
        return None;
    }
    let mut arfcn = None;
    let mut freq_hz = None;
    let mut cid = None;
    let mut lac = None;
    let mut mcc = None;
    let mut mnc = None;
    let mut pwr = None;
    for field in line.split(',') {
        let (key, value) = field.split_once(':')?;
        let value = value.trim();
        match key.trim() {
            "ARFCN" => arfcn = value.parse().ok(),
            "Freq" => {
                freq_hz = value
                    .trim_end_matches('M')
                    .parse::<f64>()
                    .ok()
                    .map(|mhz| (mhz * 1e6).round() as u64)
            }
            "CID" => cid = value.parse().ok(),
            "LAC" => lac = value.parse().ok(),
            "MCC" => mcc = value.parse().ok(),
            "MNC" => mnc = value.parse().ok(),
            "Pwr" => pwr = value.parse().ok(),
            _ => {}
        }
    }
    Some(ScannedCell {
        arfcn: arfcn?,
        freq_hz: freq_hz?,
        cid: cid?,
        lac: lac?,
        mcc: mcc?,
        mnc: mnc?,
        power_db: pwr?,
    })
}

/// The sort of SDR that gr-osmosdr device arguments name.
pub fn kind_of(device: &str) -> Kind {
    let d = device.to_ascii_lowercase();
    if d.starts_with("rtl") {
        Kind::RtlSdr
    } else if d.starts_with("hackrf") {
        Kind::HackRf
    } else if d.starts_with("uhd") {
        Kind::Uhd
    } else {
        Kind::Other
    }
}

/// The serial number in `hackrf=SERIAL`, as opposed to an index.
pub fn hackrf_serial(device: &str) -> Option<&str> {
    let (_, v) = device.split(',').next()?.split_once('=')?;
    (v.len() >= 8 && v.chars().all(|c| c.is_ascii_hexdigit())).then_some(v)
}

impl Radio {
    pub fn kind(&self) -> Kind {
        kind_of(&self.device)
    }

    /// The device as shown to people: without the path of a USRP's image.
    pub fn label(&self) -> String {
        let device: Vec<&str> = self
            .device
            .split(',')
            .filter(|p| !p.starts_with("fpga="))
            .collect();
        match self.antennas {
            0 | 1 => device.join(","),
            // Both inputs are in use, whichever one was named.
            n => format!("{}, {n} antennas", device[0]),
        }
    }

    /// Index after `rtl=` / `hackrf=`, when the device is given that way.
    fn index(&self) -> Option<&str> {
        let first = self.device.split(',').next()?;
        let (_, v) = first.split_once('=')?;
        v.chars().all(|c| c.is_ascii_digit()).then_some(v)
    }

    /// Sample rates the device can sustain, lowest first.
    fn rates(&self) -> &'static [u64] {
        const M: u64 = 1_000_000;
        match self.kind() {
            Kind::HackRf => &[4 * M, 8 * M, 10 * M, 16 * M, 20 * M],
            // USB 2 carries about a third of what USB 3 does.
            Kind::Uhd if crate::uhd::usb2() => &[2 * M, 4 * M, 8 * M],
            Kind::Uhd => &[2 * M, 4 * M, 8 * M, 10 * M, 16 * M, 20 * M],
            Kind::RtlSdr | Kind::Other => &[2 * M, 2_400_000],
        }
    }

    /// The lowest rate whose clean middle part covers channels this far apart.
    fn rate_for(&self, span: u64) -> Option<u64> {
        let need = span + EDGE_HZ;
        self.rates().iter().copied().find(|r| r * 8 / 10 >= need)
    }

    /// Split channels into groups the device can decode at the same time.
    pub fn groups(&self, channels: &[u64]) -> Vec<Vec<u64>> {
        // Decoding costs most of a processor core per channel and antenna.
        let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
        let most = (cores * 3 / 4 / self.antennas.max(1) as usize).clamp(1, 8);
        let mut sorted = channels.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut groups: Vec<Vec<u64>> = Vec::new();
        for hz in sorted {
            match groups.last_mut() {
                Some(g) if g.len() < most && self.rate_for(hz - g[0]).is_some() => g.push(hz),
                _ => groups.push(vec![hz]),
            }
        }
        groups
    }

    /// Start decoding a group of channels (see [`Radio::groups`]) at once.
    pub fn receiver(&self, channels: &[u64]) -> Result<Child> {
        let (Some(&low), Some(&high)) = (channels.iter().min(), channels.iter().max()) else {
            bail!("no channels to receive");
        };
        if channels.len() == 1 && self.antennas < 2 && self.kind() != Kind::HackRf {
            return self.livemon(low);
        }
        let rate = self
            .rate_for(high - low)
            .ok_or_else(|| anyhow!("{} cannot cover these channels at once", self.device))?;
        let mut c = Command::new("python3");
        c.arg("-").arg("--device").arg(&self.device);
        c.arg("--kind").arg(match self.kind() {
            Kind::HackRf => "hackrf",
            Kind::Uhd => "uhd",
            _ => "other",
        });
        c.arg("--antennas").arg(self.antennas.max(1).to_string());
        if self.amp {
            c.arg("--amp");
        }
        c.arg(format!("--gain={}", self.gain))
            .arg(format!("--ppm={}", self.ppm))
            .arg(format!("--rate={rate}"))
            .arg(format!("--centre={}", centre(channels)))
            .arg(format!("--port={}", self.port))
            .args(channels.iter().map(u64::to_string))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(if self.verbose {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        die_with_parent(&mut c);
        let mut child = c.spawn().context("starting python3 for the receiver")?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin
                .write_all(RECEIVER.as_bytes())
                .context("handing the receiver to python3")?;
        }
        Ok(child)
    }

    /// Start the decoder on one channel. It runs until stopped.
    pub fn decoder(&self, hz: u64) -> Result<Child> {
        self.receiver(&[hz])
    }

    /// gr-gsm's own single-channel receiver.
    fn livemon(&self, hz: u64) -> Result<Child> {
        let mut c = Command::new("grgsm_livemon_headless");
        c.arg("--args")
            .arg(&self.device)
            .arg("-f")
            .arg(hz.to_string())
            .arg("-g")
            .arg(self.gain.to_string())
            .arg("-p")
            .arg(self.ppm.to_string())
            .arg("--collector")
            .arg("127.0.0.1")
            .arg("--collectorport")
            .arg(self.port.to_string())
            // The decoder also opens a UDP server of its own; keep it off
            // the standard GSMTAP port and next to ours.
            .arg("--serverport")
            .arg(self.port.wrapping_add(1).to_string())
            .stdin(Stdio::null())
            // The decoder prints every frame as hex on stdout.
            .stdout(Stdio::null())
            .stderr(if self.verbose {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        die_with_parent(&mut c);
        c.spawn().context(
            "starting grgsm_livemon_headless (is gr-gsm installed? Debian: apt install gr-gsm)",
        )
    }

    /// Record raw samples of one channel to a cfile for later decoding.
    /// Uses `grgsm_capture`, which drives the osmosdr source like the decoder.
    pub fn record(&self, hz: u64, seconds: u64, samp_rate: u64, out: &Path) -> Result<()> {
        let mut c = Command::new("grgsm_capture");
        c.arg("-f")
            .arg(hz.to_string())
            .arg("-g")
            .arg(match self.kind() {
                // Here the gain only switches the HackRF's front-end amplifier.
                Kind::HackRf => if self.amp { "14" } else { "0" }.to_string(),
                _ => self.gain.to_string(),
            })
            .arg("-s")
            .arg(samp_rate.to_string())
            .arg("-p")
            .arg(self.ppm.to_string())
            .arg("-T")
            .arg(seconds.to_string())
            .arg("--args")
            .arg(&self.device)
            .arg(out)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if self.verbose {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        die_with_parent(&mut c);
        let mut child = c
            .spawn()
            .context("starting grgsm_capture (is gr-gsm installed? Debian: apt install gr-gsm)")?;
        // grgsm_capture stops itself after the recording length.
        let deadline = Instant::now() + Duration::from_secs(seconds + 30);
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    bail!("grgsm_capture failed ({status}); re-run with --verbose-radio");
                }
                break;
            }
            if Instant::now() > deadline || crate::stopping() {
                stop(&mut child);
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    /// Decode a recorded cfile on a dedicated/control channel and deliver the
    /// GSMTAP to our collector. It runs to the end of the file, then exits.
    ///
    /// `collector_port` is where cellcap listens; the decoder binds its own
    /// server one port higher, so the two never clash.
    #[allow(clippy::too_many_arguments)]
    pub fn decode(
        &self,
        cfile: &Path,
        hz: u64,
        samp_rate: u64,
        mode: DecodeMode,
        timeslot: u8,
        subslot: Option<u8>,
        cipher: Option<&Cipher>,
        collector_port: u16,
    ) -> Result<Child> {
        let decoder = find_decoder()?;
        let mut c = Command::new(&decoder);
        c.arg("-c").arg(cfile);
        // Prefer -a (ARFCN) so the decoder stamps the right ARFCN into GSMTAP;
        // fall back to the raw frequency for channels outside the ARFCN tables.
        match crate::freq::hz_to_arfcn(hz) {
            Some(arfcn) => {
                c.arg("-a").arg(arfcn.to_string());
            }
            None => {
                c.arg("-f").arg(hz.to_string());
            }
        }
        c.arg("-s")
            .arg(samp_rate.to_string())
            .arg("-m")
            .arg(mode.flag())
            .arg("-t")
            .arg(timeslot.to_string());
        if let Some(u) = subslot {
            c.arg("-u").arg(u.to_string());
        }
        if let Some(cipher) = cipher {
            c.arg("-e").arg(cipher.a5.to_string());
            c.arg("-k").arg(&cipher.kc);
        }
        // The patched decoder reads these to place GSMTAP where we listen.
        c.env("CELLCAP_GSMTAP_PORT", collector_port.to_string());
        c.env(
            "CELLCAP_GSMTAP_SERVERPORT",
            collector_port.wrapping_add(1).to_string(),
        );
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if self.verbose {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        die_with_parent(&mut c);
        c.spawn()
            .with_context(|| format!("starting the decoder ({})", decoder.display()))
    }

    /// True if this device has a power-sweep tool cellcap can drive for its own
    /// scan. Other devices (SoapySDR, ...) are scanned with grgsm_scanner.
    pub fn can_sweep(&self) -> bool {
        matches!(self.kind(), Kind::RtlSdr | Kind::HackRf | Kind::Uhd)
    }

    /// Scan a whole band for cells with grgsm_scanner. This works over any
    /// gr-osmosdr device. It hangs on UHD devices, which are swept instead.
    /// grgsm_scanner does the sweep, decode and cell identification itself.
    pub fn scan_cells(&self, band_name: &str, samp_rate: u64) -> Result<Vec<ScannedCell>> {
        let out = std::env::temp_dir().join(format!(
            "cellcap-scan-{}-{}.txt",
            std::process::id(),
            self.port
        ));
        let file =
            std::fs::File::create(&out).with_context(|| format!("creating {}", out.display()))?;
        let mut c = Command::new("grgsm_scanner");
        c.arg("-b")
            .arg(band_name)
            .arg("--args")
            .arg(&self.device)
            .arg("-g")
            .arg(self.gain.to_string())
            .arg("-p")
            .arg(self.ppm.to_string())
            .arg("-s")
            .arg(samp_rate.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::from(file))
            .stderr(if self.verbose {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        die_with_parent(&mut c);
        let mut child = c
            .spawn()
            .context("starting grgsm_scanner (is gr-gsm installed? Debian: apt install gr-gsm)")?;
        // A full band scan can take a few minutes.
        let deadline = Instant::now() + Duration::from_secs(600);
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if Instant::now() > deadline || crate::stopping() {
                stop(&mut child);
                break child.wait()?;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&out);
        let cells = parse_scanner(&text);
        if cells.is_empty() && !status.success() && !crate::stopping() {
            bail!("grgsm_scanner found no cells and exited with {status}; re-run with --verbose-radio (is the SDR attached and free, and does it reach {band_name}?)");
        }
        Ok(cells)
    }

    /// Measure power across a frequency range with the SDR's own sweep tool.
    pub fn sweep(&self, low_hz: u64, high_hz: u64) -> Result<Vec<Power>> {
        if self.kind() == Kind::Uhd {
            return self.sweep_uhd(low_hz, high_hz);
        }
        let out = std::env::temp_dir().join(format!(
            "cellcap-sweep-{}-{}.csv",
            std::process::id(),
            self.port
        ));
        let mut c = match self.kind() {
            Kind::RtlSdr => {
                let mut c = Command::new("rtl_power");
                c.arg("-f")
                    .arg(format!("{low_hz}:{high_hz}:25k"))
                    .arg("-g")
                    .arg(self.gain.to_string())
                    .arg("-p")
                    .arg(self.ppm.to_string())
                    .args(["-i", "4", "-1"]);
                if let Some(i) = self.index() {
                    c.arg("-d").arg(i);
                }
                c.arg(&out);
                c
            }
            Kind::HackRf => {
                // hackrf_sweep works in whole MHz and 20 MHz steps.
                let low = low_hz / 1_000_000;
                let span = (high_hz.div_ceil(1_000_000) - low).div_ceil(20) * 20;
                let mut c = Command::new("hackrf_sweep");
                c.arg("-f")
                    .arg(format!("{low}:{}", low + span))
                    .args(["-w", "25000", "-N", "8", "-r"])
                    .arg(&out);
                c
            }
            Kind::Uhd => unreachable!("handled above"),
            Kind::Other => bail!(
                "scanning needs an RTL-SDR (rtl=0), a HackRF (hackrf=0) or a USRP (uhd); give --freq or --arfcn for '{}'",
                self.device
            ),
        };
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if self.verbose {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        die_with_parent(&mut c);
        let program = c.get_program().to_string_lossy().into_owned();
        let mut child = c.spawn().with_context(|| format!("starting {program}"))?;
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if Instant::now() > deadline || crate::stopping() {
                stop(&mut child);
                let _ = std::fs::remove_file(&out);
                bail!("{program} did not finish");
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let csv = std::fs::read_to_string(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&out);
        let power = parse_sweep(&csv);
        if power.is_empty() {
            return Err(anyhow!(
                "{program} produced no measurements ({status}); is the SDR attached and free? Re-run with --verbose-radio"
            ));
        }
        Ok(power)
    }
}

/// Where to tune for a group of channels: the middle, moved if needed so that the
/// receiver's own DC offset does not land on a channel.
fn centre(channels: &[u64]) -> u64 {
    let low = channels.iter().min().copied().unwrap_or(0);
    let high = channels.iter().max().copied().unwrap_or(0);
    let middle = (low + high) / 2;
    (0..=4u64)
        .flat_map(|n| [middle + n * 100_000, middle - n * 100_000])
        .find(|c| channels.iter().all(|f| f.abs_diff(*c) >= 200_000))
        .unwrap_or(middle + 300_000)
}

/// Sample rate of a USRP sweep, and the part of it clear of filter roll-off.
const UHD_RATE: u64 = 20_000_000;
const UHD_USABLE: u64 = 16_000_000;

impl Radio {
    /// Sweep with a USRP: wide captures side by side, turned into power per bin.
    fn sweep_uhd(&self, low_hz: u64, high_hz: u64) -> Result<Vec<Power>> {
        let out = std::env::temp_dir().join(format!(
            "cellcap-sweep-{}-{}.cfile",
            std::process::id(),
            self.port
        ));
        let mut power = Vec::new();
        let mut low = low_hz;
        while low < high_hz && !crate::stopping() {
            let centre = low + UHD_USABLE / 2;
            let result = self
                .record_uhd(centre, UHD_RATE, UHD_RATE / 10, &out)
                .and_then(|()| std::fs::read(&out).context("reading the sweep capture"));
            let _ = std::fs::remove_file(&out);
            let half = UHD_USABLE as f64 / 2.0;
            power.extend(
                spectrum(&result?, centre as f64, UHD_RATE as f64)
                    .into_iter()
                    .filter(|(f, _)| (f - centre as f64).abs() <= half && *f <= high_hz as f64),
            );
            low += UHD_USABLE;
        }
        if power.is_empty() {
            bail!("the USRP sweep produced no measurements; is it attached and free? Re-run with --verbose-radio");
        }
        Ok(power)
    }

    /// Record `samples` complex floats from a USRP to a file.
    fn record_uhd(&self, hz: u64, rate: u64, samples: u64, out: &Path) -> Result<()> {
        let (subdev, args): (Vec<&str>, Vec<&str>) = self
            .device
            .split(',')
            .filter(|p| *p != "uhd" && !p.starts_with("uhd="))
            .partition(|p| p.starts_with("subdev="));
        let mut c = Command::new("uhd_rx_cfile");
        c.arg("-a").arg(args.join(","));
        if let Some(s) = subdev.first().and_then(|s| s.split_once('=')) {
            c.arg("--spec").arg(s.1);
        }
        c.arg("-f")
            .arg(hz.to_string())
            .arg("-r")
            .arg(rate.to_string())
            .arg("-g")
            .arg(self.gain.to_string())
            .arg("-N")
            .arg(samples.to_string())
            .arg(out)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(if self.verbose {
                Stdio::inherit()
            } else {
                Stdio::null()
            });
        die_with_parent(&mut c);
        let mut child = c
            .spawn()
            .context("starting uhd_rx_cfile (Debian: apt install gnuradio)")?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(s) = child.try_wait()? {
                if !s.success() {
                    bail!("uhd_rx_cfile failed ({s}); is the USRP attached and free? Re-run with --verbose-radio");
                }
                return Ok(());
            }
            if Instant::now() > deadline || crate::stopping() {
                stop(&mut child);
                bail!("uhd_rx_cfile did not finish");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Average power per frequency bin of raw complex float samples, in dB. The bins
/// at the tuned frequency are left out: they hold the receiver's own DC offset.
fn spectrum(raw: &[u8], centre_hz: f64, rate: f64) -> Vec<Power> {
    use rustfft::{num_complex::Complex32, FftPlanner};
    const N: usize = 1024;
    let samples: Vec<Complex32> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .map(|b| {
            Complex32::new(
                f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                f32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            )
        })
        .collect();
    let window: Vec<f32> = (0..N)
        .map(|i| 0.5 - 0.5 * (std::f32::consts::TAU * i as f32 / N as f32).cos())
        .collect();
    let fft = FftPlanner::new().plan_fft_forward(N);
    let mut sum = vec![0f64; N];
    let mut blocks = 0u32;
    for block in samples.as_chunks::<N>().0 {
        let mut x: Vec<Complex32> = block.iter().zip(&window).map(|(s, w)| s * w).collect();
        fft.process(&mut x);
        for (acc, v) in sum.iter_mut().zip(&x) {
            *acc += v.norm_sqr() as f64;
        }
        blocks += 1;
    }
    if blocks == 0 {
        return Vec::new();
    }
    let scale = blocks as f64 * (N * N) as f64;
    (0..N)
        .map(|i| (i + N / 2) % N)
        .map(|i| {
            let bin = if i < N / 2 {
                i as f64
            } else {
                i as f64 - N as f64
            };
            (bin, sum[i])
        })
        .filter(|(bin, p)| bin.abs() > 1.0 && *p > 0.0)
        .map(|(bin, p)| {
            (
                centre_hz + bin * rate / N as f64,
                10.0 * (p / scale).log10(),
            )
        })
        .collect()
}

/// Parse `rtl_power` / `hackrf_sweep` CSV: date, time, low Hz, high Hz, bin
/// width, sample count, then one dB value per bin.
pub fn parse_sweep(csv: &str) -> Vec<Power> {
    let mut out = Vec::new();
    for line in csv.lines() {
        let f: Vec<&str> = line.split(',').map(str::trim).collect();
        let (Some(low), Some(step)) = (
            f.get(2).and_then(|v| v.parse::<f64>().ok()),
            f.get(4).and_then(|v| v.parse::<f64>().ok()),
        ) else {
            continue;
        };
        for (i, v) in f.iter().skip(6).enumerate() {
            if let Ok(db) = v.parse::<f64>() {
                if db.is_finite() {
                    out.push((low + step * (i as f64 + 0.5), db));
                }
            }
        }
    }
    out
}

/// Names of the external tools cellcap drives, for the preflight check.
pub const LIVEMON: &str = "grgsm_livemon_headless";
pub const CAPTURE_TOOL: &str = "grgsm_capture";
pub const DECODER: &str = "cellcap-decode";

/// Find a program on PATH, returning its full path.
pub fn which(program: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).find_map(|dir| {
        let p = dir.join(program);
        p.is_file().then_some(p)
    })
}

/// Locate the patched decoder cellcap uses for dedicated/ciphered channels.
/// It is generated from grgsm_decode at install time (see the Makefile),
/// because the packaged grgsm_decode is broken against current GNU Radio.
pub fn find_decoder() -> Result<PathBuf> {
    if let Some(p) = std::env::var_os("CELLCAP_DECODE") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "CELLCAP_DECODE points at {}, which is not a file",
            p.display()
        );
    }
    // Next to the cellcap binary, then the usual install path, then PATH.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join(DECODER);
            if p.is_file() {
                return Ok(p);
            }
        }
    }
    let installed = PathBuf::from("/usr/local/bin").join(DECODER);
    if installed.is_file() {
        return Ok(installed);
    }
    which(DECODER).ok_or_else(|| {
        anyhow!(
            "the decoder '{DECODER}' was not found; run `make install` to generate it from \
             grgsm_decode, or set CELLCAP_DECODE to its path (needed only for the `decode` command)"
        )
    })
}

/// Make a child receive SIGTERM if this process dies, so a crash never
/// leaves a decoder holding the SDR.
pub fn die_with_parent(c: &mut Command) {
    // SAFETY: prctl is async-signal-safe and touches only the child.
    unsafe {
        c.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
}

/// Stop a child: ask politely, then insist.
pub fn stop(child: &mut Child) {
    stop_with(child, libc::SIGTERM, Duration::from_secs(3));
}

/// Stop a child with the signal it listens for, and kill it if it is still
/// running after `grace`.
pub fn stop_with(child: &mut Child, signal: libc::c_int, grace: Duration) {
    // SAFETY: the pid belongs to a child we have not yet reaped.
    unsafe {
        libc::kill(child.id() as libc::pid_t, signal);
    }
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sweep_rows() {
        let csv =
            "2026-11-26, 13:00:00, 925000000, 925100000, 25000.00, 10, -20.5, -19.0, 3.5, nan\n\
                   garbage line\n\
                   2026-11-26, 13:00:00, 925100000, 925200000, 25000.00, 10, -1.0\n";
        let p = parse_sweep(csv);
        assert_eq!(p.len(), 4);
        assert_eq!(p[0], (925_012_500.0, -20.5));
        assert_eq!(p[2], (925_062_500.0, 3.5));
        assert_eq!(p[3], (925_112_500.0, -1.0));
    }

    #[test]
    fn parses_grgsm_scanner_cells() {
        // The exact format grgsm_scanner prints (source line 558).
        let out = "Using avx for something\n\
            ARFCN:   11, Freq:  937.2M, CID:  1660, LAC:   431, MCC: 238, MNC:   1, Pwr: -34\n\
            Scanning: 50.00% done..\n\
            ARFCN: 1016, Freq:  959.8M, CID:  4660, LAC:   431, MCC: 238, MNC:  66, Pwr: -51\n";
        let cells = parse_scanner(out);
        assert_eq!(cells.len(), 2);
        assert_eq!(cells[0].arfcn, 11);
        assert_eq!(cells[0].freq_hz, 937_200_000);
        assert_eq!(cells[0].cid, 1660);
        assert_eq!(cells[0].lac, 431);
        assert_eq!((cells[0].mcc, cells[0].mnc), (238, 1));
        assert_eq!(cells[0].power_db, -34.0);
        assert_eq!(cells[1].arfcn, 1016);
        assert_eq!(cells[1].mnc, 66);
    }

    #[test]
    fn spectrum_finds_a_tone() {
        let rate = 20e6;
        let tone = 3e6;
        let raw: Vec<u8> = (0..20_480)
            .flat_map(|i| {
                let p = std::f64::consts::TAU * tone * i as f64 / rate;
                [(p.cos() * 0.1) as f32, (p.sin() * 0.1) as f32]
            })
            .flat_map(f32::to_le_bytes)
            .collect();
        let s = spectrum(&raw, 940e6, rate);
        let peak = s.iter().max_by(|a, b| a.1.total_cmp(&b.1)).unwrap();
        assert!((peak.0 - 943e6).abs() < 20e3, "{peak:?}");
        assert!(s.windows(2).all(|w| w[0].0 < w[1].0));
        // The bins at the tuned frequency are left out.
        assert!(s.iter().all(|(f, _)| (f - 940e6).abs() > 20e3));
        assert!(spectrum(&[], 940e6, rate).is_empty());
    }

    #[test]
    fn can_sweep_with_a_sweep_path() {
        let r = |d: &str| Radio {
            device: d.into(),
            gain: 40.0,
            ppm: 0,
            port: 47290,
            verbose: false,
            antennas: 1,
            amp: false,
        };
        assert!(r("rtl=0").can_sweep());
        assert!(r("hackrf=0").can_sweep());
        assert!(r("uhd").can_sweep());
        assert!(!r("soapy=0").can_sweep());
    }

    #[test]
    fn groups_channels_by_bandwidth() {
        let r = |d: &str| Radio {
            device: d.into(),
            gain: 40.0,
            ppm: 0,
            port: 47290,
            verbose: false,
            antennas: 1,
            amp: false,
        };
        let hz = |a: u16| crate::freq::arfcn_to_hz(a).unwrap();
        // 932.6 to 937.2 MHz fits a HackRF, but not an RTL-SDR's 2.4 MHz.
        let cells = [hz(7), hz(11), hz(1012), hz(1016)];
        assert_eq!(r("hackrf=0").groups(&cells).len(), 1);
        assert_eq!(
            r("rtl=0").groups(&cells),
            vec![vec![hz(1012), hz(1016)], vec![hz(7), hz(11)]]
        );
        // The two ends of GSM 900 never fit together.
        assert_eq!(r("hackrf=0").groups(&[hz(975), hz(124)]).len(), 2);
        assert!(r("hackrf=0").groups(&[]).is_empty());
        // Tuning keeps the DC offset off every channel.
        for set in [
            &cells[..],
            &[hz(7)],
            &[hz(7), hz(9)],
            &[hz(7), hz(8), hz(9)],
        ] {
            let c = centre(set);
            assert!(set.iter().all(|f| f.abs_diff(c) >= 200_000), "{set:?} {c}");
        }
    }

    #[test]
    fn device_kind_and_index() {
        let r = |d: &str| Radio {
            device: d.into(),
            gain: 40.0,
            ppm: 0,
            port: 47290,
            verbose: false,
            antennas: 1,
            amp: false,
        };
        assert_eq!(r("rtl=1").kind(), Kind::RtlSdr);
        assert_eq!(r("rtl=1").index(), Some("1"));
        assert_eq!(r("hackrf=0").kind(), Kind::HackRf);
        assert_eq!(r("rtl=00001002").index(), Some("00001002"));
        assert_eq!(r("uhd").kind(), Kind::Uhd);
        assert_eq!(r("uhd,type=b200").kind(), Kind::Uhd);
        assert_eq!(r("soapy=0").kind(), Kind::Other);
        assert_eq!(r("uhd").index(), None);
    }
}
