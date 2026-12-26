//! Survey of the 3G, 4G and 5G cells on air.
//!
//! Every cell broadcasts synchronisation signals in the clear so that phones can
//! find it: the P-SCH and common pilot in UMTS, the PSS and SSS in LTE and in 5G
//! NR. They carry the cell's number (scrambling code or physical cell id). The
//! survey records a short block of every part of the chosen bands and searches
//! each possible carrier for them. It only listens, and it reads no more than
//! those signals: operator names and cell ids of the network (as GSM cells
//! broadcast them) sit in messages that this does not decode.

use crate::radio::{self, Kind};
use crate::uhd;
use anyhow::{anyhow, bail, Context, Result};
use rustfft::num_complex::Complex32 as C;
use rustfft::{Fft, FftPlanner};
use std::f64::consts::TAU;
use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Tech {
    /// UMTS (3G)
    #[value(name = "3g", alias = "umts")]
    Umts,
    /// LTE (4G)
    #[value(name = "4g", alias = "lte")]
    Lte,
    /// NR (5G)
    #[value(name = "5g", alias = "nr")]
    Nr,
}

/// A frequency band and the downlink signals to expect in it.
#[derive(Debug, PartialEq)]
pub struct Band {
    pub number: u16,
    low_mhz: u64,
    high_mhz: u64,
    /// Uplink and downlink share the band, which moves the LTE SSS.
    tdd: bool,
    umts: bool,
    /// Downlink EARFCN at the lower band edge.
    lte: Option<u32>,
    /// Subcarrier spacings of the 5G synchronisation block, in kHz.
    nr: &'static [u32],
}

const fn band(
    number: u16,
    low_mhz: u64,
    high_mhz: u64,
    tdd: bool,
    umts: bool,
    lte: Option<u32>,
    nr: &'static [u32],
) -> Band {
    Band {
        number,
        low_mhz,
        high_mhz,
        tdd,
        umts,
        lte,
        nr,
    }
}

/// Bands surveyed when none are named: those used in Europe.
pub const EUROPE: [u16; 10] = [28, 20, 75, 3, 1, 40, 38, 7, 8, 78];

static BANDS: [Band; 21] = [
    band(1, 2110, 2170, false, true, Some(0), &[15]),
    band(2, 1930, 1990, false, true, Some(600), &[15]),
    band(3, 1805, 1880, false, false, Some(1200), &[15]),
    band(4, 2110, 2155, false, true, Some(1950), &[]),
    band(5, 869, 894, false, true, Some(2400), &[15, 30]),
    band(7, 2620, 2690, false, false, Some(2750), &[15]),
    band(8, 925, 960, false, true, Some(3450), &[15]),
    band(12, 729, 746, false, false, Some(5010), &[15]),
    band(13, 746, 756, false, false, Some(5180), &[15]),
    band(14, 758, 768, false, false, Some(5280), &[15]),
    band(20, 791, 821, false, false, Some(6150), &[15]),
    band(25, 1930, 1995, false, false, Some(8040), &[15]),
    band(28, 758, 803, false, false, Some(9210), &[15]),
    band(38, 2570, 2620, true, false, Some(37750), &[15, 30]),
    band(40, 2300, 2400, true, false, Some(38650), &[30]),
    band(41, 2496, 2690, true, false, Some(39650), &[15, 30]),
    band(66, 2110, 2200, false, false, Some(66436), &[15, 30]),
    band(71, 617, 652, false, false, Some(68586), &[15]),
    band(75, 1432, 1517, false, false, None, &[15]),
    band(77, 3300, 4200, true, false, None, &[30]),
    band(78, 3300, 3800, true, false, None, &[30]),
];

pub fn parse_band(s: &str) -> Result<u16, String> {
    let digits = s.trim().trim_start_matches(['b', 'B', 'n', 'N']);
    digits
        .parse()
        .ok()
        .filter(|n| BANDS.iter().any(|b| b.number == *n))
        .ok_or_else(|| {
            let known: Vec<String> = BANDS.iter().map(|b| b.number.to_string()).collect();
            format!(
                "'{s}' is not a band cellcap knows (known: {})",
                known.join(", ")
            )
        })
}

/// A cell that was found.
#[derive(Debug, Clone)]
pub struct Hit {
    pub tech: Tech,
    pub band: u16,
    /// Carrier frequency; for 5G that of the synchronisation block.
    pub hz: u64,
    /// Primary scrambling code (3G) or physical cell id (4G, 5G).
    pub id: u16,
    /// How far the cell's code stood out, in standard deviations of noise.
    pub score: f32,
    /// Quality of the synchronisation signal, in dB.
    pub snr_db: Option<f32>,
    /// Channel power with the receiver gain taken off; not calibrated.
    pub level_db: f32,
    /// Subcarrier spacing in kHz.
    pub scs: Option<u32>,
    /// Frequency error of the SDR against the cell, and the step at which that
    /// measurement repeats, both in parts per million.
    error: Option<(f64, f64)>,
}

impl Hit {
    pub fn band_name(&self) -> String {
        match self.tech {
            Tech::Nr => format!("n{}", self.band),
            _ => format!("B{}", self.band),
        }
    }

    /// The channel number: UARFCN, EARFCN or NR-ARFCN.
    pub fn channel(&self) -> Option<u32> {
        let n = match self.tech {
            Tech::Umts => self.hz / 200_000,
            Tech::Lte => {
                let b = BANDS.iter().find(|b| b.number == self.band)?;
                b.lte? as u64 + (self.hz - b.low_mhz * 1_000_000) / 100_000
            }
            Tech::Nr if self.hz >= 3_000_000_000 => 600_000 + (self.hz - 3_000_000_000) / 15_000,
            Tech::Nr => self.hz / 5_000,
        };
        Some(n as u32)
    }
}

/// Length of the recorded blocks is a tenth of a second, so a bin of a whole
/// block's spectrum is 10 Hz wide and a slice of it `rate / 10` samples long.
const PER_SECOND: u64 = 10;
/// Odds against noise passing the first stage, as a natural logarithm.
const FIRST_STAGE: f64 = 13.0;
/// Standard deviations that a 4G or 5G cell id must stand out by.
const MIN_SCORE: f32 = 5.5;
/// How far it must exceed the typical reading of all other ids at that moment.
/// What a strong cell leaves behind repeats, so it is not noise, but it favours
/// no id in particular.
const MIN_CONTRAST: f32 = 4.2;
/// The same for a 3G code, and for that code in a second, separate recording.
const MIN_UMTS_SCORE: f32 = 7.0;
const MIN_UMTS_REPEAT: f32 = 5.0;

/// Spectrum of one block from one antenna.
type Spectrum = Vec<C>;

/// One recorded block, from every antenna.
pub struct Block {
    pub centre: u64,
    pub gain: f32,
    pub antennas: Vec<Vec<C>>,
}

/// A linear feedback shift register sequence as +1/-1.
fn m_sequence(taps: &[usize], init: &[u8], len: usize) -> Vec<f32> {
    let mut x = init.to_vec();
    while x.len() < len {
        let at = x.len() - init.len();
        x.push(taps.iter().map(|t| x[at + t]).sum::<u8>() % 2);
    }
    x.iter().map(|b| 1.0 - 2.0 * *b as f32).collect()
}

/// One sort of OFDM synchronisation signal: LTE's or 5G's.
struct Ofdm {
    tech: Tech,
    /// Sample rate, transform size and repetition period, in samples.
    rate: u64,
    size: usize,
    period: usize,
    /// Transform bins that carry the signals.
    bins: Vec<usize>,
    /// The three primary signals in frequency.
    primary: Vec<Vec<C>>,
    /// Their matched filters over a whole block.
    filters: Vec<Vec<C>>,
    /// Secondary signals by primary and group, for the first and second half of
    /// the period (the same twice for 5G).
    secondary: Vec<Vec<[Vec<f32>; 2]>>,
    inverse: Arc<dyn Fft<f32>>,
    small: Arc<dyn Fft<f32>>,
}

fn matched_filter(planner: &mut FftPlanner<f32>, len: usize, wave: &[C]) -> Vec<C> {
    let mut t = vec![C::default(); len];
    t[..wave.len()].copy_from_slice(wave);
    planner.plan_fft_forward(len).process(&mut t);
    t.iter_mut().for_each(|v| *v = v.conj());
    t
}

impl Ofdm {
    fn new(
        planner: &mut FftPlanner<f32>,
        tech: Tech,
        rate: u64,
        period: usize,
        bins: Vec<usize>,
        primary: Vec<Vec<C>>,
        secondary: Vec<Vec<[Vec<f32>; 2]>>,
    ) -> Self {
        let size = if tech == Tech::Lte { 128 } else { 256 };
        let len = (rate / PER_SECOND) as usize;
        let filters = primary
            .iter()
            .map(|p| {
                let wave = symbol(planner, size, &bins, p);
                matched_filter(planner, len, &wave)
            })
            .collect();
        Self {
            tech,
            rate,
            size,
            period,
            bins,
            primary,
            filters,
            secondary,
            inverse: planner.plan_fft_inverse(len),
            small: planner.plan_fft_forward(size),
        }
    }

    fn lte(planner: &mut FftPlanner<f32>) -> Self {
        let primary = [25.0, 29.0, 34.0]
            .iter()
            .map(|root| {
                (0..62)
                    .map(|n| {
                        let n = n as f64;
                        let k = if n < 31.0 {
                            n * (n + 1.0)
                        } else {
                            (n + 1.0) * (n + 2.0)
                        };
                        let (sin, cos) = (-TAU / 2.0 * root * k / 63.0).sin_cos();
                        C::new(cos as f32, sin as f32)
                    })
                    .collect()
            })
            .collect();
        let [s, c, z] = [&[2usize, 0][..], &[3, 0], &[4, 2, 1, 0]]
            .map(|taps| m_sequence(taps, &[0, 0, 0, 0, 1], 31));
        let secondary = (0..3)
            .map(|n2| {
                (0..168)
                    .map(|n1| {
                        let q1 = n1 / 30;
                        let q = (n1 + q1 * (q1 + 1) / 2) / 30;
                        let m = n1 + q * (q + 1) / 2;
                        let (m0, m1) = (m % 31, (m % 31 + m / 31 + 1) % 31);
                        let half = |a: usize, b: usize| {
                            (0..31)
                                .flat_map(|n| {
                                    [
                                        s[(n + a) % 31] * c[(n + n2) % 31],
                                        s[(n + b) % 31]
                                            * c[(n + n2 + 3) % 31]
                                            * z[(n + a % 8) % 31],
                                    ]
                                })
                                .collect::<Vec<f32>>()
                        };
                        [half(m0, m1), half(m1, m0)]
                    })
                    .collect()
            })
            .collect();
        let bins = (97..128).chain(1..32).collect();
        Self::new(
            planner,
            Tech::Lte,
            1_920_000,
            9_600,
            bins,
            primary,
            secondary,
        )
    }

    fn nr(planner: &mut FftPlanner<f32>, scs_khz: u32) -> Self {
        let x = m_sequence(&[4, 0], &[0, 1, 1, 0, 1, 1, 1], 127);
        let primary = (0..3)
            .map(|n2| {
                (0..127)
                    .map(|n| C::new(x[(n + 43 * n2) % 127], 0.0))
                    .collect()
            })
            .collect();
        let start = [1, 0, 0, 0, 0, 0, 0];
        let (x0, x1) = (
            m_sequence(&[4, 0], &start, 127),
            m_sequence(&[1, 0], &start, 127),
        );
        let secondary = (0..3)
            .map(|n2| {
                (0..336)
                    .map(|n1| {
                        let d: Vec<f32> = (0..127)
                            .map(|n| {
                                x0[(n + 15 * (n1 / 112) + 5 * n2) % 127] * x1[(n + n1 % 112) % 127]
                            })
                            .collect();
                        [d.clone(), d]
                    })
                    .collect()
            })
            .collect();
        let rate = 256_000 * scs_khz as u64;
        let bins = (0..127).map(|n| (n + 192) % 256).collect();
        Self::new(
            planner,
            Tech::Nr,
            rate,
            (rate / 50) as usize,
            bins,
            primary,
            secondary,
        )
    }

    /// Offset of the secondary signal from the primary one, in samples.
    fn secondary_at(&self, tdd: bool) -> isize {
        match (self.tech, tdd) {
            (Tech::Nr, _) => 2 * (256 + 18),
            (_, false) => -(128 + 9),
            (_, true) => -(3 * 128 + 10 + 9 + 9),
        }
    }

    /// Transform one symbol and pick the bins in use.
    fn demodulate(&self, x: &[C]) -> Vec<C> {
        let mut t = x[..self.size].to_vec();
        self.small.process(&mut t);
        self.bins.iter().map(|b| t[*b]).collect()
    }

    /// Search one carrier frequency for cells.
    fn search(&self, y: &[Vec<C>], hz: u64, band: &Band, level_db: f32) -> Vec<Hit> {
        let mut out = Vec::new();
        let mut time: Vec<Vec<C>> = Vec::new();
        for (n2, filter) in self.filters.iter().enumerate() {
            for (start, _) in correlate(&*self.inverse, y, filter, self.period) {
                if time.is_empty() {
                    time = y
                        .iter()
                        .map(|a| {
                            let mut t = a.clone();
                            self.inverse.process(&mut t);
                            t
                        })
                        .collect();
                }
                for (n1, score, share, turns) in self.identify(&time, start, n2, band.tdd) {
                    let repeat = self.rate as f64 / self.secondary_at(band.tdd) as f64;
                    // 5G transmitters restart the carrier's phase with every
                    // symbol, which shows as a known turn between the two.
                    let known = match self.tech {
                        Tech::Nr => (hz as f64 / repeat).fract(),
                        _ => 0.0,
                    };
                    let ppm = 1e6 / hz as f64;
                    out.push(Hit {
                        tech: self.tech,
                        band: band.number,
                        hz,
                        id: (3 * n1 + n2) as u16,
                        score,
                        snr_db: Some(10.0 * (share / (1.0 - share).max(1e-3)).log10()),
                        level_db,
                        scs: (self.tech == Tech::Nr).then_some((self.rate / 256_000) as u32),
                        error: Some(((turns + known) * repeat * ppm, repeat.abs() * ppm)),
                    });
                }
            }
        }
        // A strong cell also shows, faintly, in the filters for other cells.
        let best = out.iter().map(|h: &Hit| h.score).fold(0.0, f32::max);
        out.retain(|h| h.score >= 0.3 * best);
        // The same cell again, by another path.
        out.sort_by(|a, b| b.score.total_cmp(&a.score));
        let mut seen = Vec::new();
        out.retain(|h| {
            let new = !seen.contains(&h.id);
            seen.push(h.id);
            new
        });
        out
    }

    /// Read the cell id groups from the secondary signals that go with primary
    /// signals at `start`: each group, its score, the share of the signal it
    /// explains and its phase in turns. Cells of one network can be in step, so
    /// there may be several.
    fn identify(
        &self,
        time: &[Vec<C>],
        start: usize,
        n2: usize,
        tdd: bool,
    ) -> Vec<(usize, f32, f32, f64)> {
        let offset = self.secondary_at(tdd);
        let width = self.bins.len();
        let mut sums = [vec![C::default(); width], vec![C::default(); width]];
        let mut count = 0usize;
        for antenna in time {
            for (i, at) in (start..antenna.len()).step_by(self.period).enumerate() {
                let Some(other) = at.checked_add_signed(offset) else {
                    continue;
                };
                if at.max(other) + self.size > antenna.len() {
                    continue;
                }
                // The primary signal shows what the channel does to each bin;
                // average neighbours, which barely differ, to quieten it.
                let channel: Vec<C> = self
                    .demodulate(&antenna[at..])
                    .iter()
                    .zip(&self.primary[n2])
                    .map(|(y, p)| y * p.conj())
                    .collect();
                let mut bins: Vec<C> = self
                    .demodulate(&antenna[other..])
                    .iter()
                    .enumerate()
                    .map(|(k, y)| {
                        let near = &channel[k.saturating_sub(1)..(k + 2).min(width)];
                        y * near.iter().sum::<C>().conj()
                    })
                    .collect();
                // Give every bin the same weight, or one interfering tone would
                // decide the outcome.
                for b in &mut bins {
                    *b /= b.norm().max(f32::MIN_POSITIVE) * (width as f32).sqrt();
                }
                for (s, b) in sums[i % 2].iter_mut().zip(bins) {
                    *s += b;
                }
                count += 1;
            }
        }
        let mut found = Vec::new();
        if count == 0 {
            return found;
        }
        let project = |sum: &[C], d: &[f32]| sum.iter().zip(d).map(|(s, d)| s * d).sum::<C>();
        while found.len() < 3 {
            let mut best = (0, (0, 1), C::default());
            let mut readings = Vec::with_capacity(2 * self.secondary[n2].len());
            for (n1, d) in self.secondary[n2].iter().enumerate() {
                // Which half of the period came first is not known yet.
                for (a, b) in [(0, 1), (1, 0)] {
                    let v = project(&sums[0], &d[a]) + project(&sums[1], &d[b]);
                    readings.push(v.norm_sqr());
                    if v.norm() > best.2.norm() {
                        best = (n1, (a, b), v);
                    }
                }
            }
            let (n1, halves, v) = best;
            let score = v.norm() / (count as f32).sqrt();
            // The median of such readings is ln 2 times their mean, and unlike
            // the mean it ignores the few that a real cell raises.
            let middle = readings.len() / 2;
            let (_, median, _) = readings.select_nth_unstable_by(middle, f32::total_cmp);
            let typical = (*median / std::f32::consts::LN_2).sqrt();
            if score < MIN_SCORE || v.norm() < MIN_CONTRAST * typical {
                break;
            }
            let share = v.norm() / count as f32 / (width as f32).sqrt();
            found.push((n1, score, share, v.arg() as f64 / TAU));
            // Take this cell out and look for another behind it.
            let part = v / (2 * width) as f32;
            for (sum, half) in sums.iter_mut().zip([halves.0, halves.1]) {
                for (s, d) in sum.iter_mut().zip(&self.secondary[n2][n1][half]) {
                    *s -= part * d;
                }
            }
        }
        found
    }
}

/// One OFDM symbol in time, without its prefix, at unit energy.
fn symbol(planner: &mut FftPlanner<f32>, size: usize, bins: &[usize], values: &[C]) -> Vec<C> {
    let mut t = vec![C::default(); size];
    for (b, v) in bins.iter().zip(values) {
        t[*b] = *v;
    }
    planner.plan_fft_inverse(size).process(&mut t);
    let norm = t.iter().map(C::norm_sqr).sum::<f32>().sqrt();
    t.iter().map(|v| v / norm).collect()
}

/// How far a peak must exceed the mean of `count` summed power readings.
fn threshold(count: usize) -> f32 {
    let (mut low, mut high) = (1.0f64, 100.0f64);
    for _ in 0..40 {
        let r = (low + high) / 2.0;
        if count as f64 * (r - 1.0 - r.ln()) < FIRST_STAGE {
            low = r;
        } else {
            high = r;
        }
    }
    high as f32
}

/// Where in its repetition period a waveform stands out and by how much,
/// strongest first.
fn correlate(
    inverse: &dyn Fft<f32>,
    y: &[Vec<C>],
    filter: &[C],
    period: usize,
) -> Vec<(usize, f32)> {
    let mut folded = vec![0f32; period];
    let mut count = 0;
    for antenna in y {
        let mut t: Vec<C> = antenna.iter().zip(filter).map(|(a, b)| a * b).collect();
        inverse.process(&mut t);
        let mut one = vec![0f32; period];
        for turn in t.chunks_exact(period) {
            for (o, v) in one.iter_mut().zip(turn) {
                *o += v.norm_sqr();
            }
            count += 1;
        }
        // Antennas may differ in noise level: weigh them alike.
        let mean = one.iter().sum::<f32>() / period as f32;
        if mean > 0.0 {
            for (f, o) in folded.iter_mut().zip(one) {
                *f += o / mean / y.len() as f32;
            }
        }
    }
    let limit = threshold(count);
    let mut peaks: Vec<usize> = Vec::new();
    let mut order: Vec<usize> = (0..period).filter(|i| folded[*i] >= limit).collect();
    order.sort_by(|a, b| folded[*b].total_cmp(&folded[*a]));
    for i in order {
        let apart = |p: &usize| {
            let d = p.abs_diff(i);
            d.min(period - d) > 2
        };
        if peaks.iter().all(apart) {
            peaks.push(i);
            if peaks.len() == 5 {
                break;
            }
        }
    }
    peaks.into_iter().map(|i| (i, folded[i])).collect()
}

/// The 3G search: the primary synchronisation code, then the scrambling code.
struct Umts {
    filter: Vec<C>,
    inverse: Arc<dyn Fft<f32>>,
    /// The 512 primary scrambling codes, conjugated.
    codes: Vec<Vec<C>>,
}

/// Two samples per chip.
const UMTS_RATE: u64 = 7_680_000;
const CHIPS_PER_SLOT: usize = 2_560;
const CHIPS_PER_FRAME: usize = 15 * CHIPS_PER_SLOT;

/// The primary synchronisation code, sent at the start of every slot.
fn primary_sync_code() -> Vec<f32> {
    const A: [f32; 16] = [
        1., 1., 1., 1., 1., 1., -1., -1., 1., -1., 1., -1., 1., -1., -1., 1.,
    ];
    const SIGN: [f32; 16] = [
        1., 1., 1., -1., -1., 1., -1., -1., 1., 1., 1., -1., 1., -1., 1., 1.,
    ];
    SIGN.iter()
        .flat_map(|s| A.iter().map(move |a| a * s))
        .collect()
}

/// The downlink primary scrambling codes (3GPP TS 25.213, 5.2.2).
fn scrambling_codes(which: impl Iterator<Item = usize>) -> Vec<Vec<C>> {
    const PERIOD: usize = (1 << 18) - 1;
    let mut x = vec![0u8; PERIOD + 18];
    let mut y = vec![1u8; PERIOD + 18];
    x[0] = 1;
    for i in 0..PERIOD {
        x[i + 18] = x[i + 7] ^ x[i];
        y[i + 18] = y[i + 10] ^ y[i + 7] ^ y[i + 5] ^ y[i];
    }
    which
        .map(|p| {
            let z = |i: usize| 1.0 - 2.0 * (x[(i + 16 * p) % PERIOD] ^ y[i % PERIOD]) as f32;
            (0..CHIPS_PER_FRAME)
                .map(|i| C::new(z(i), z(i + 131_072)))
                .collect()
        })
        .collect()
}

impl Umts {
    fn new(planner: &mut FftPlanner<f32>) -> Self {
        let len = (UMTS_RATE / PER_SECOND) as usize;
        let mut wave = vec![C::default(); 512];
        for (i, c) in primary_sync_code().iter().enumerate() {
            wave[2 * i] = C::new(*c, *c);
        }
        let mut filter = matched_filter(planner, len, &wave);
        for (k, v) in filter.iter_mut().enumerate() {
            *v *= root_raised_cosine(k, len);
        }
        let mut codes = scrambling_codes(0..512);
        for c in codes.iter_mut().flatten() {
            *c = c.conj();
        }
        Self {
            filter,
            inverse: planner.plan_fft_inverse(len),
            codes,
        }
    }

    /// Where slots start on this carrier and how clearly, if it looks like 3G.
    fn slots(&self, y: &[Vec<C>]) -> Option<(usize, f32)> {
        correlate(&*self.inverse, y, &self.filter, 2 * CHIPS_PER_SLOT)
            .first()
            .copied()
    }

    /// Find the cell's scrambling code, given where its slots start.
    fn identify(
        &self,
        y: &[Vec<C>],
        start: usize,
        hz: u64,
        band: &Band,
        level_db: f32,
    ) -> Option<Hit> {
        let len = y[0].len();
        // Chips per antenna, from the start of a slot.
        let chips: Vec<Vec<C>> = y
            .iter()
            .map(|a| {
                let mut t: Vec<C> = a
                    .iter()
                    .enumerate()
                    .map(|(k, v)| v * root_raised_cosine(k, len))
                    .collect();
                self.inverse.process(&mut t);
                t[start..].iter().step_by(2).copied().collect()
            })
            .collect();
        // The pilot adds up over a symbol only with the right code from the
        // right slot. Which slot starts the frame is not known yet.
        let pilot = |code: usize, slot: usize, skip: usize, frames: usize| -> f32 {
            let code = &self.codes[code];
            let mut power = 0f32;
            for antenna in &chips {
                for frame in antenna[slot * CHIPS_PER_SLOT..]
                    .as_chunks::<CHIPS_PER_FRAME>()
                    .0
                    .iter()
                    .skip(skip)
                    .take(frames)
                {
                    let symbols = frame.as_chunks::<256>().0;
                    for (a, b) in symbols.iter().zip(code.as_chunks::<256>().0) {
                        let (mut re, mut im) = ([0f32; 8], [0f32; 8]);
                        for (a, b) in a.as_chunks::<8>().0.iter().zip(b.as_chunks::<8>().0) {
                            for i in 0..8 {
                                re[i] += a[i].re * b[i].re - a[i].im * b[i].im;
                                im[i] += a[i].re * b[i].im + a[i].im * b[i].re;
                            }
                        }
                        power += re.iter().sum::<f32>().powi(2) + im.iter().sum::<f32>().powi(2);
                    }
                }
            }
            power
        };
        // How far a reading stands out from others, in standard deviations.
        let stands_out = |power: f32, others: &[f32]| {
            let n = others.len() as f32;
            let mean = others.iter().sum::<f32>() / n;
            let spread = (others.iter().map(|o| (o - mean).powi(2)).sum::<f32>() / n).sqrt();
            (power - mean) / spread.max(f32::MIN_POSITIVE)
        };
        let trials: Vec<(usize, usize)> = (0..self.codes.len())
            .flat_map(|c| (0..15).map(move |slot| (c, slot)))
            .collect();
        let powers: Vec<f32> = trials.iter().map(|(c, s)| pilot(*c, *s, 0, 2)).collect();
        let best = (0..trials.len()).max_by(|a, b| powers[*a].total_cmp(&powers[*b]))?;
        let score = stands_out(powers[best], &powers);
        if score < MIN_UMTS_SCORE {
            return None;
        }
        // Other signals can favour a code by chance, but not twice.
        let (code, slot) = trials[best];
        let others: Vec<f32> = trials
            .iter()
            .filter(|(c, _)| c % 16 == (code + 8) % 16)
            .map(|(c, s)| pilot(*c, *s, 2, 6))
            .collect();
        (stands_out(pilot(code, slot, 2, 6), &others) >= MIN_UMTS_REPEAT).then_some(Hit {
            tech: Tech::Umts,
            band: band.number,
            hz,
            id: code as u16,
            score,
            snr_db: None,
            level_db,
            scs: None,
            error: None,
        })
    }
}

/// Response of the 3G channel filter in bin `k` of `len` at two samples a chip.
fn root_raised_cosine(k: usize, len: usize) -> f32 {
    let f = 2.0 * k.min(len - k) as f32 / len as f32; // in chip rates
    const ROLL: f32 = 0.22;
    let (pass, stop) = ((1.0 - ROLL) / 2.0, (1.0 + ROLL) / 2.0);
    if f <= pass {
        1.0
    } else if f >= stop {
        0.0
    } else {
        (std::f32::consts::FRAC_PI_2 * (f - pass) / ROLL).cos()
    }
}

/// Everything needed to search blocks, shared by the worker threads.
struct Searcher {
    bands: Vec<&'static Band>,
    lte: Option<Ofdm>,
    nr: Vec<(u32, Ofdm)>,
    umts: Option<Umts>,
    ppm: i32,
}

impl Searcher {
    fn new(bands: Vec<&'static Band>, techs: &[Tech], ppm: i32) -> Self {
        let mut planner = FftPlanner::new();
        let p = &mut planner;
        let lte = techs.contains(&Tech::Lte) && bands.iter().any(|b| b.lte.is_some());
        let umts = techs.contains(&Tech::Umts) && bands.iter().any(|b| b.umts);
        let nr = [15, 30]
            .into_iter()
            .filter(|s| techs.contains(&Tech::Nr) && bands.iter().any(|b| b.nr.contains(s)))
            .map(|s| (s, Ofdm::nr(p, s)))
            .collect();
        Self {
            lte: lte.then(|| Ofdm::lte(p)),
            umts: umts.then(|| Umts::new(p)),
            nr,
            bands,
            ppm,
        }
    }

    /// The band to report a carrier in, if the signal is expected there.
    fn band_of(&self, hz: u64, has: impl Fn(&Band) -> bool) -> Option<&'static Band> {
        self.bands
            .iter()
            .copied()
            .find(|b| has(b) && (b.low_mhz * 1_000_000..b.high_mhz * 1_000_000).contains(&hz))
    }

    /// Search `width` Hz around the centre of a block.
    fn search(&self, block: &Block, width: u64) -> Vec<Hit> {
        let len = block.antennas[0].len();
        let forward = FftPlanner::new().plan_fft_forward(len);
        let spectra: Vec<Spectrum> = block
            .antennas
            .iter()
            .map(|a| {
                let mut s = a.clone();
                forward.process(&mut s);
                s.iter_mut().for_each(|v| *v /= len as f32);
                s
            })
            .collect();
        let (low, high) = (block.centre - width / 2, block.centre + width / 2);
        // The slice of spectrum around a carrier, as an inverse transform takes it.
        let slice = |hz: u64, rate: u64| -> (Vec<Vec<C>>, f32) {
            let shift = hz as f64 * (1.0 + self.ppm as f64 * 1e-6) - block.centre as f64;
            let shift = (shift / PER_SECOND as f64).round() as i64;
            let n = (rate / PER_SECOND) as i64;
            let y: Vec<Vec<C>> = spectra
                .iter()
                .map(|s| {
                    (0..n)
                        .map(|k| {
                            let k = if k < n / 2 { k } else { k - n };
                            s[(k + shift).rem_euclid(len as i64) as usize]
                        })
                        .collect()
                })
                .collect();
            let power = y.iter().flatten().map(C::norm_sqr).sum::<f32>() / y.len() as f32;
            (y, 10.0 * power.max(1e-20).log10() - block.gain)
        };
        let raster = |step: u64| (low.div_ceil(step)..).map(move |n| n * step);
        let mut hits = Vec::new();
        if let Some(lte) = &self.lte {
            for hz in raster(100_000).take_while(|hz| *hz < high && !crate::stopping()) {
                if let Some(band) = self.band_of(hz, |b| b.lte.is_some()) {
                    let (y, level) = slice(hz, lte.rate);
                    hits.extend(lte.search(&y, hz, band, level));
                }
            }
        }
        for (scs, nr) in &self.nr {
            // The raster of 5G synchronisation blocks (3GPP TS 38.104, 5.4.3).
            let places: Vec<u64> = if low >= 3_000_000_000 {
                raster(1_440_000 / 9)
                    .take_while(|hz| *hz < high)
                    .filter(|hz| (hz - 3_000_000_000) % 1_440_000 == 0)
                    .collect()
            } else {
                (low / 1_200_000..=high / 1_200_000)
                    .flat_map(|n| [1, 3, 5].map(|m| n * 1_200_000 + m * 50_000))
                    .filter(|hz| (low..high).contains(hz))
                    .collect()
            };
            for hz in places {
                if let Some(band) = self.band_of(hz, |b| b.nr.contains(scs)) {
                    let (y, level) = slice(hz, nr.rate);
                    hits.extend(nr.search(&y, hz, band, level));
                }
            }
        }
        if let Some(umts) = &self.umts {
            let mut candidates: Vec<(f32, u64, usize)> = raster(200_000)
                .take_while(|hz| *hz < high && !crate::stopping())
                .filter(|hz| self.band_of(*hz, |b| b.umts).is_some())
                .filter_map(|hz| {
                    let (start, strength) = umts.slots(&slice(hz, UMTS_RATE).0)?;
                    Some((strength, hz, start))
                })
                .collect();
            candidates.sort_by(|a, b| b.0.total_cmp(&a.0));
            // Trying all codes is slow and other signals, GSM above all, pass
            // the first test: go on with the best few. Real carriers are 5 MHz
            // apart, so this misses none.
            let mut tried: Vec<u64> = Vec::new();
            for (_, hz, start) in candidates {
                if tried.len() == 6 || crate::stopping() {
                    break;
                }
                if tried.iter().any(|t| t.abs_diff(hz) < 1_000_000) {
                    continue;
                }
                tried.push(hz);
                if let Some(band) = self.band_of(hz, |b| b.umts) {
                    let (y, level) = slice(hz, UMTS_RATE);
                    hits.extend(umts.identify(&y, start, hz, band, level));
                }
            }
        }
        hits
    }
}

/// Bring a measured error to the repetition nearest to `to`.
fn unwrap(error: (f64, f64), to: f64) -> f64 {
    error.0 - ((error.0 - to) / error.1).round() * error.1
}

/// The clock error that most of the clear detections agree on.
fn clock_error(hits: &[Hit]) -> Option<f64> {
    let clear: Vec<(f64, f64)> = hits
        .iter()
        .filter(|h| h.score >= 6.0)
        .filter_map(|h| h.error)
        .collect();
    let agreeing = |to: f64| -> Vec<f64> {
        clear
            .iter()
            .map(|e| unwrap(*e, to))
            .filter(|e| (e - to).abs() < 0.3)
            .collect()
    };
    let best = clear
        .iter()
        .map(|e| agreeing(unwrap(*e, 0.0)))
        .max_by_key(Vec::len)?;
    (best.len() >= 3 && best.len() * 2 > clear.len())
        .then(|| best.iter().sum::<f64>() / best.len() as f64)
}

/// Remove echoes of strong cells on neighbouring frequencies and detections that
/// contradict the clock error the others agree on. Returns that error in ppm.
fn settle(mut hits: Vec<Hit>) -> (Vec<Hit>, Option<f64>) {
    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    let mut kept: Vec<Hit> = Vec::new();
    for h in hits {
        let apart = match (h.tech, h.scs) {
            (Tech::Umts, _) => 2_400_000,
            (Tech::Lte, _) => 1_300_000,
            (Tech::Nr, Some(30)) => 5_000_000,
            (Tech::Nr, _) => 2_500_000,
        };
        let echo = kept.iter().any(|k| {
            k.tech == h.tech
                && k.scs == h.scs
                && if k.hz == h.hz {
                    k.id == h.id
                } else {
                    k.hz.abs_diff(h.hz) < apart
                }
        });
        if !echo {
            kept.push(h);
        }
    }
    let clock = clock_error(&kept);
    if let Some(clock) = clock {
        kept.retain(|h| {
            h.error
                .is_none_or(|e| (unwrap(e, clock) - clock).abs() < 0.5)
        });
    }
    kept.sort_by_key(|h| (h.tech, h.hz, h.id));
    (kept, clock)
}

/// Centres of the blocks that cover the bands, `width` Hz each.
fn centres(bands: &[&Band], width: u64) -> Vec<u64> {
    let mut ranges: Vec<(u64, u64)> = bands
        .iter()
        .map(|b| (b.low_mhz * 1_000_000, b.high_mhz * 1_000_000))
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (low, high) in ranges {
        match merged.last_mut() {
            Some(last) if low <= last.1 => last.1 = last.1.max(high),
            _ => merged.push((low, high)),
        }
    }
    merged
        .iter()
        .flat_map(|(low, high)| (*low..*high).step_by(width as usize))
        .map(|low| low + width / 2)
        .collect()
}

/// What to survey and with which SDR.
pub struct Job {
    pub device: String,
    pub bands: Vec<u16>,
    pub techs: Vec<Tech>,
    pub gain: Option<f64>,
    /// Known clock error of the SDR; measured first on a HackRF if not given.
    pub ppm: Option<i32>,
    pub antennas: u8,
    pub verbose: bool,
}

/// What a survey found.
pub struct Survey {
    pub cells: Vec<Hit>,
    /// Clock error of the SDR against the cells, in parts per million.
    pub clock: Option<f64>,
}

/// Measure the clock error of an SDR that may be too far off to see any cell.
/// Strong 4G cells below 1 GHz, where an error matters least, serve as reference.
fn calibrate(job: &Job, kind: Kind, rate: u64, width: u64) -> Result<Option<f64>> {
    let bands: Vec<&'static Band> = BANDS
        .iter()
        .filter(|b| [12, 13, 14, 20, 28].contains(&b.number))
        .collect();
    let centres = centres(&bands, width);
    let samples = (rate / PER_SECOND) as usize;
    let mut recorder = Recorder::new(job, kind, rate, samples, &centres)?;
    let blocks = centres
        .iter()
        .map(|c| recorder.next(*c))
        .collect::<Result<Vec<_>>>();
    recorder.stop();
    let blocks = blocks?;
    let best: Vec<Option<(f32, f64)>> = std::thread::scope(|scope| {
        let tries: Vec<_> = (-24..=24)
            .step_by(4)
            .map(|ppm| {
                let (bands, blocks) = (bands.clone(), &blocks);
                scope.spawn(move || {
                    let searcher = Searcher::new(bands, &[Tech::Lte], ppm);
                    blocks
                        .iter()
                        .flat_map(|b| searcher.search(b, width))
                        .filter_map(|h| Some((h.score, ppm as f64 + unwrap(h.error?, 0.0))))
                        .max_by(|a, b| a.0.total_cmp(&b.0))
                })
            })
            .collect();
        tries
            .into_iter()
            .map(|t| t.join().unwrap_or_default())
            .collect()
    });
    Ok(best
        .into_iter()
        .flatten()
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, ppm)| ppm))
}

/// Survey the bands.
pub fn run(job: &Job) -> Result<Survey> {
    let kind = radio::kind_of(&job.device);
    let rate: u64 = match kind {
        Kind::Uhd if uhd::usb2() => 7_680_000,
        Kind::Uhd => 23_040_000,
        Kind::HackRf => 20_000_000,
        _ => bail!(
            "'{}' cannot be used for a survey: 4G and 5G carriers need the bandwidth of a USRP (uhd) or a HackRF (hackrf=0)",
            job.device
        ),
    };
    if job.antennas > 1 && kind != Kind::Uhd {
        bail!("two antennas need a USRP B210");
    }
    // The outermost carriers must fit too, and filters fade towards the edges.
    let width = (rate - 5_000_000) / 200_000 * 200_000;
    let bands: Vec<&'static Band> = job
        .bands
        .iter()
        .filter_map(|n| BANDS.iter().find(|b| b.number == *n))
        .filter(|b| {
            job.techs.iter().any(|t| match t {
                Tech::Umts => b.umts,
                Tech::Lte => b.lte.is_some(),
                Tech::Nr => !b.nr.is_empty(),
            })
        })
        .collect();
    if bands.is_empty() {
        bail!("none of these bands carries the chosen technology");
    }
    let ppm = match job.ppm {
        Some(ppm) => ppm,
        // A HackRF's clock can be 20 ppm off, which would hide every cell.
        None if kind == Kind::HackRf => match calibrate(job, kind, rate, width)? {
            Some(ppm) => {
                eprintln!("info: the HackRF's clock is {ppm:+.1} ppm off; allowing for it");
                ppm.round() as i32
            }
            None => {
                eprintln!("warning: no 4G cell found to measure the HackRF's clock with; if nothing turns up, try --ppm");
                0
            }
        },
        None => 0,
    };
    let centres = centres(&bands, width);
    let samples = (rate / PER_SECOND) as usize;
    let mut recorder = Recorder::new(job, kind, rate, samples, &centres)?;
    let searcher = Searcher::new(bands, &job.techs, ppm);
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get()) * 3 / 4;
    let workers = workers.clamp(1, 16);
    let hits = Mutex::new(Vec::new());
    let done = AtomicUsize::new(0);
    // A short queue: a block is large, so the recorder waits for the search.
    let (send, receive) = mpsc::sync_channel::<Block>(2);
    let receive = Mutex::new(receive);
    let recorded = std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let next = receive.lock().map(|r| r.recv());
                let Ok(Ok(block)) = next else {
                    break;
                };
                let found = searcher.search(&block, width);
                if let Ok(mut h) = hits.lock() {
                    h.extend(found);
                }
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if n.is_multiple_of(16) || n == centres.len() {
                    eprintln!("info: searched {n} of {} blocks", centres.len());
                }
            });
        }
        let mut result = Ok(());
        for centre in &centres {
            if crate::stopping() {
                break;
            }
            match recorder.next(*centre) {
                Ok(block) => {
                    if send.send(block).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        drop(send);
        recorder.stop();
        result
    });
    if !crate::stopping() {
        recorded?;
    }
    let (cells, clock) = settle(hits.into_inner().unwrap_or_else(|e| e.into_inner()));
    Ok(Survey {
        cells,
        clock: clock.map(|c| c + ppm as f64),
    })
}

/// The survey as text.
pub fn table(survey: &Survey, techs: &[Tech]) -> String {
    use std::fmt::Write;
    let mut t = String::new();
    for (tech, title, id) in [
        (Tech::Umts, "3G (UMTS)", "PSC"),
        (Tech::Lte, "4G (LTE)", "PCI"),
        (Tech::Nr, "5G (NR)", "PCI"),
    ] {
        if !techs.contains(&tech) {
            continue;
        }
        let of: Vec<&Hit> = survey.cells.iter().filter(|c| c.tech == tech).collect();
        let _ = writeln!(t, "{title}: {} cell(s)", of.len());
        if !of.is_empty() {
            let _ = writeln!(
                t,
                "  {:<5} {:>11}  {:>7}  {id:>4}  {:>8}  {:>6}  {:>5}",
                "BAND", "MHz", "CHANNEL", "LEVEL dB", "SNR dB", "SCORE"
            );
        }
        for c in of {
            let _ = writeln!(
                t,
                "  {:<5} {:>11.3}  {:>7}  {:>4}  {:>8.1}  {:>6}  {:>5.1}",
                c.band_name(),
                c.hz as f64 / 1e6,
                c.channel().map_or(String::new(), |n| n.to_string()),
                c.id,
                c.level_db,
                c.snr_db.map_or("-".into(), |s| format!("{s:.0}")),
                c.score
            );
        }
        t.push('\n');
    }
    if let Some(ppm) = survey.clock {
        let _ = write!(t, "The SDR's clock is {ppm:+.1} ppm off the cells'.");
        if ppm.abs() >= 3.0 {
            let _ = write!(
                t,
                " Give --ppm {:.0} to cellcap's other commands too.",
                ppm.round()
            );
        }
        t.push('\n');
    }
    t
}

/// Records blocks for the search.
enum Recorder<'a> {
    /// A running script that delivers all blocks in turn.
    Uhd {
        child: Child,
        samples: usize,
        antennas: usize,
    },
    /// One `hackrf_transfer` per block.
    HackRf {
        job: &'a Job,
        rate: u64,
        samples: usize,
        gain: u32,
    },
}

const UHD_RECORDER: &str = include_str!("survey_rx.py");

impl<'a> Recorder<'a> {
    fn new(job: &'a Job, kind: Kind, rate: u64, samples: usize, centres: &[u64]) -> Result<Self> {
        if kind == Kind::HackRf {
            return Ok(Self::HackRf {
                job,
                rate,
                samples,
                gain: job.gain.unwrap_or(56.0) as u32,
            });
        }
        let device = uhd::osmosdr_args(&job.device)?;
        let args: Vec<&str> = device
            .split(',')
            .filter(|p| *p != "uhd" && !p.starts_with("uhd=") && !p.starts_with("subdev="))
            .chain(["num_recv_frames=512"])
            .collect();
        let mut c = Command::new("python3");
        c.arg("-")
            .arg(format!("--args={}", args.join(",")))
            .arg(format!(
                "--subdev={}",
                if job.antennas > 1 { "A:A A:B" } else { "A:A" }
            ))
            .arg(format!("--rate={rate}"))
            .arg(format!("--samples={samples}"));
        if let Some(gain) = job.gain {
            c.arg(format!("--gain={gain}"));
        }
        c.args(centres.iter().map(u64::to_string))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(match job.verbose {
                true => Stdio::inherit(),
                false => Stdio::null(),
            });
        radio::die_with_parent(&mut c);
        let mut child = c.spawn().context("starting python3 for the recorder")?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            stdin
                .write_all(UHD_RECORDER.as_bytes())
                .context("handing the recorder to python3")?;
        }
        Ok(Self::Uhd {
            child,
            samples,
            antennas: job.antennas.max(1) as usize,
        })
    }

    fn next(&mut self, centre: u64) -> Result<Block> {
        match self {
            Self::Uhd {
                child,
                samples,
                antennas,
            } => {
                let failed = "recording from the USRP failed; is it attached and free, and python3-uhd installed? Re-run with --verbose-radio";
                let pipe = child.stdout.as_mut().context(failed)?;
                let mut header = [0u8; 16];
                pipe.read_exact(&mut header).context(failed)?;
                let hz = u64::from_le_bytes(header[..8].try_into()?);
                if hz != centre {
                    return Err(anyhow!("the USRP recorder is out of step"));
                }
                let gain = f32::from_le_bytes(header[8..12].try_into()?);
                let mut raw = vec![0u8; *samples * 8];
                let antennas = (0..*antennas)
                    .map(|_| {
                        pipe.read_exact(&mut raw).context(failed)?;
                        let (values, _) = raw.as_chunks::<4>();
                        let (pairs, _) = values.as_chunks::<2>();
                        Ok(pairs
                            .iter()
                            .map(|[re, im]| {
                                C::new(f32::from_le_bytes(*re), f32::from_le_bytes(*im))
                            })
                            .collect())
                    })
                    .collect::<Result<_>>()?;
                Ok(Block {
                    centre,
                    gain,
                    antennas,
                })
            }
            Self::HackRf {
                job,
                rate,
                samples,
                gain,
            } => {
                // The first samples after tuning are not usable yet.
                let settle = *rate as usize / 50;
                for attempt in 0.. {
                    let (lna, vga) = hackrf_gains(*gain);
                    let mut c = Command::new("hackrf_transfer");
                    c.args(["-r", "-", "-a", "0"])
                        .arg("-f")
                        .arg(centre.to_string())
                        .arg("-s")
                        .arg(rate.to_string())
                        .arg("-n")
                        .arg((settle + *samples).to_string())
                        .arg("-l")
                        .arg(lna.to_string())
                        .arg("-g")
                        .arg(vga.to_string())
                        .stdin(Stdio::null())
                        .stderr(match job.verbose {
                            true => Stdio::inherit(),
                            false => Stdio::null(),
                        });
                    if let Some(serial) = radio::hackrf_serial(&job.device) {
                        c.arg("-d").arg(serial);
                    }
                    radio::die_with_parent(&mut c);
                    let raw = c
                        .output()
                        .context("starting hackrf_transfer (Debian: apt install hackrf)")?
                        .stdout;
                    if raw.len() < 2 * (settle + *samples) {
                        bail!("recording from the HackRF failed; is it attached and free? Re-run with --verbose-radio");
                    }
                    let raw = &raw[2 * settle..2 * (settle + *samples)];
                    let clipped = raw.iter().filter(|b| matches!(**b, 127 | 128)).count();
                    if job.gain.is_none() && attempt < 4 && *gain >= 8 && clipped > raw.len() / 1000
                    {
                        *gain -= 8;
                        continue;
                    }
                    let (pairs, _) = raw.as_chunks::<2>();
                    let signal = pairs
                        .iter()
                        .map(|[i, q]| C::new(*i as i8 as f32 / 128.0, *q as i8 as f32 / 128.0))
                        .collect();
                    return Ok(Block {
                        centre,
                        gain: (lna + vga) as f32,
                        antennas: vec![signal],
                    });
                }
                unreachable!("the loop returns")
            }
        }
    }

    fn stop(&mut self) {
        if let Self::Uhd { child, .. } = self {
            radio::stop(child);
        }
    }
}

/// Split a gain between the HackRF's IF (0-40 in 8s) and baseband (0-62 in 2s).
fn hackrf_gains(gain: u32) -> (u32, u32) {
    let lna = (gain * 3 / 5 / 8 * 8).min(40);
    (lna, ((gain.saturating_sub(lna)) / 2 * 2).min(62))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Repeatable Gaussian noise.
    struct Noise(u64);

    impl Noise {
        fn uniform(&mut self) -> f32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            ((self.0 >> 40) as f32 + 0.5) / (1u64 << 24) as f32
        }

        fn next(&mut self, level: f32) -> C {
            let r = level * (-self.uniform().ln()).sqrt();
            C::from_polar(r, std::f32::consts::TAU * self.uniform())
        }

        fn block(&mut self, len: usize, level: f32) -> Vec<C> {
            (0..len).map(|_| self.next(level)).collect()
        }
    }

    fn band_no(n: u16) -> &'static Band {
        BANDS.iter().find(|b| b.number == n).unwrap()
    }

    /// Spectrum as `Searcher::search` slices it.
    fn spectrum(mut t: Vec<C>) -> Vec<Vec<C>> {
        let n = t.len();
        FftPlanner::new().plan_fft_forward(n).process(&mut t);
        t.iter_mut().for_each(|v| *v /= n as f32);
        vec![t]
    }

    /// Noise with one OFDM cell in it, received `error_hz` off.
    fn cell(o: &Ofdm, id: usize, tdd: bool, hz: u64, error_hz: f64, noise: f32) -> Vec<Vec<C>> {
        let p = &mut FftPlanner::new();
        let (n1, n2) = (id / 3, id % 3);
        let mut t = Noise(7).block((o.rate / PER_SECOND) as usize, noise);
        let first = symbol(p, o.size, &o.bins, &o.primary[n2]);
        let offset = o.secondary_at(tdd);
        for (i, at) in (1_000..t.len() - 2_000).step_by(o.period).enumerate() {
            let values: Vec<C> = o.secondary[n2][n1][i % 2]
                .iter()
                .map(|v| C::new(*v, 0.0))
                .collect();
            let second = symbol(p, o.size, &o.bins, &values);
            // As a 5G transmitter does: every symbol starts at phase zero of the
            // carrier, so against a steady oscillator it is turned.
            let turn = match o.tech {
                Tech::Nr => -(hz as f64 * offset as f64 / o.rate as f64).fract(),
                _ => 0.0,
            };
            for (from, wave, turn) in [
                (at, &first, 0.0),
                (at.checked_add_signed(offset).unwrap(), &second, turn),
            ] {
                for (k, v) in wave.iter().enumerate() {
                    let phase = TAU * (error_hz * (from + k) as f64 / o.rate as f64 + turn);
                    t[from + k] += v * C::from_polar(1.0, phase as f32);
                }
            }
        }
        spectrum(t)
    }

    #[test]
    fn finds_lte_cells_and_the_clock_error() {
        let o = Ofdm::lte(&mut FftPlanner::new());
        for (id, band, hz) in [(267, 7, 2_645_000_000u64), (52, 40, 2_350_000_000)] {
            let b = band_no(band);
            let y = cell(&o, id, b.tdd, hz, hz as f64 * 1e-6, 0.1);
            let hits = o.search(&y, hz, b, 0.0);
            assert_eq!(hits.iter().map(|h| h.id as usize).collect::<Vec<_>>(), [id]);
            let error = unwrap(hits[0].error.unwrap(), 1.0);
            assert!((error - 1.0).abs() < 0.1, "{error}");
        }
    }

    #[test]
    fn finds_nr_cells_and_the_clock_error() {
        for (scs, id, band, hz) in [(15, 618, 1, 2_136_250_000u64), (30, 360, 78, 3_420_480_000)] {
            let o = Ofdm::nr(&mut FftPlanner::new(), scs);
            let y = cell(&o, id, true, hz, hz as f64 * 1e-6, 0.06);
            let hits = o.search(&y, hz, band_no(band), 0.0);
            assert_eq!(hits.iter().map(|h| h.id as usize).collect::<Vec<_>>(), [id]);
            let error = unwrap(hits[0].error.unwrap(), 1.0);
            assert!((error - 1.0).abs() < 0.1, "{error}");
        }
    }

    #[test]
    fn finds_umts_cells() {
        let mut planner = FftPlanner::new();
        let mut u = Umts::new(&mut planner);
        // A few codes are enough for the test and much quicker.
        u.codes.truncate(24);
        let code = &scrambling_codes([17].into_iter())[0];
        let sync = primary_sync_code();
        let mut t = Noise(3).block((UMTS_RATE / PER_SECOND) as usize, 1.0);
        let start = 2 * (7 * CHIPS_PER_SLOT + 333);
        for i in 0..(t.len() - start) / 2 {
            let mut chip = code[i % CHIPS_PER_FRAME] * C::new(0.3, 0.3);
            if i % CHIPS_PER_SLOT < 256 {
                chip += C::new(1.0, 1.0) * sync[i % CHIPS_PER_SLOT] * 0.5;
            }
            t[start + 2 * i] += chip;
        }
        let y = spectrum(t);
        let (at, _) = u.slots(&y).unwrap();
        assert_eq!(at, start % (2 * CHIPS_PER_SLOT));
        let hit = u.identify(&y, at, 2_112_800_000, band_no(1), 0.0);
        assert_eq!(hit.map(|h| h.id), Some(17));
    }

    #[test]
    fn noise_is_not_a_cell() {
        let p = &mut FftPlanner::new();
        for o in [Ofdm::lte(p), Ofdm::nr(p, 15)] {
            for seed in 1..6 {
                let y = spectrum(Noise(seed).block((o.rate / PER_SECOND) as usize, 1.0));
                assert!(o.search(&y, 2_645_000_000, band_no(7), 0.0).is_empty());
            }
        }
    }

    fn hit(tech: Tech, mhz: f64, id: u16, score: f32, ppm: f64) -> Hit {
        Hit {
            tech,
            band: if tech == Tech::Nr { 78 } else { 7 },
            hz: (mhz * 1e6).round() as u64,
            id,
            score,
            snr_db: None,
            level_db: 0.0,
            scs: (tech == Tech::Nr).then_some(30),
            error: Some((ppm, 5.0)),
        }
    }

    #[test]
    fn echoes_and_contradictions_are_dropped() {
        let (kept, clock) = settle(vec![
            hit(Tech::Lte, 2645.0, 267, 20.0, 1.0),
            hit(Tech::Lte, 2645.3, 12, 7.0, 1.1), // an echo beside it
            hit(Tech::Lte, 2645.0, 424, 6.5, 0.9), // another cell, same carrier
            hit(Tech::Lte, 2660.0, 93, 9.0, 6.1), // agrees, one repetition up
            hit(Tech::Lte, 2680.0, 5, 4.6, -1.0), // a chance find
            hit(Tech::Nr, 3420.48, 360, 30.0, 1.0),
        ]);
        let ids: Vec<u16> = kept.iter().map(|h| h.id).collect();
        assert_eq!(ids, [267, 424, 93, 360]);
        assert!((clock.unwrap() - 1.0).abs() < 0.1);
    }

    #[test]
    fn channels_and_bands() {
        assert_eq!(parse_band("n78"), Ok(78));
        assert_eq!(parse_band("B20"), Ok(20));
        assert!(parse_band("99").is_err());
        assert!(EUROPE.iter().all(|n| parse_band(&n.to_string()).is_ok()));
        let lte = hit(Tech::Lte, 2645.0, 0, 9.0, 0.0);
        assert_eq!(lte.channel(), Some(3000));
        assert_eq!(crate::lte::earfcn_to_hz(3000), Some(lte.hz));
        let nr = hit(Tech::Nr, 3420.48, 0, 9.0, 0.0);
        assert_eq!(
            (nr.channel(), nr.band_name().as_str()),
            (Some(628_032), "n78")
        );
        // Overlapping bands are covered once.
        let c = centres(&[band_no(28), band_no(20)], 18_000_000);
        assert_eq!(c, [767_000_000, 785_000_000, 803_000_000, 821_000_000]);
    }

    #[test]
    fn hackrf_gain_split() {
        assert_eq!(hackrf_gains(56), (32, 24));
        assert_eq!(hackrf_gains(0), (0, 0));
        assert_eq!(hackrf_gains(102), (40, 62));
    }
}
