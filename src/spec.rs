//! `--radio` specifications: one SDR and what it should listen to, so several
//! can run side by side. A specification is the gr-osmosdr device arguments
//! followed by `key=value` settings, separated by spaces:
//!
//!   "uhd cells=4 antennas=2"    "hackrf=0 gain=50 arfcn=7,11"

use crate::freq::{self, Band};

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Spec {
    pub device: String,
    pub name: Option<String>,
    pub gain: Option<f32>,
    pub ppm: Option<i32>,
    pub antennas: Option<u8>,
    pub amp: bool,
    pub bands: Vec<Band>,
    /// Channels to capture, in Hz. Empty means: scan and pick.
    pub targets: Vec<u64>,
    pub cells: Option<usize>,
    pub plmn: Option<String>,
}

pub fn parse(s: &str) -> Result<Spec, String> {
    let mut words = s.split_whitespace();
    let device = words
        .next()
        .ok_or("a radio needs a device, e.g. uhd or hackrf=0")?;
    let mut r = Spec {
        device: device.to_string(),
        ..Spec::default()
    };
    for word in words {
        let (key, value) = word
            .split_once('=')
            .ok_or_else(|| format!("'{word}' is not key=value"))?;
        let bad = || format!("'{value}' is not a valid {key}");
        match key {
            "name" => r.name = Some(value.to_string()),
            "gain" => r.gain = Some(value.parse().map_err(|_| bad())?),
            "ppm" => r.ppm = Some(value.parse().map_err(|_| bad())?),
            "cells" => r.cells = Some(value.parse().map_err(|_| bad())?),
            "plmn" => r.plmn = Some(value.to_string()),
            "amp" => r.amp = matches!(value, "1" | "on" | "yes"),
            "antennas" => {
                r.antennas = Some(match value {
                    "1" => 1,
                    "2" => 2,
                    _ => return Err(bad()),
                })
            }
            "band" => {
                for b in value.split(',') {
                    r.bands.push(Band::parse(b)?);
                }
            }
            "arfcn" => {
                for a in value.split(',') {
                    let hz = a.parse().ok().and_then(freq::arfcn_to_hz);
                    r.targets.push(hz.ok_or_else(|| {
                        format!("ARFCN '{a}' is not in GSM 850, GSM 900 or DCS 1800")
                    })?);
                }
            }
            "freq" => {
                for f in value.split(',') {
                    r.targets.push(freq::parse_hz(f)?);
                }
            }
            _ => {
                return Err(format!(
                "unknown radio setting '{key}' (name, gain, ppm, band, arfcn, freq, cells, plmn, \
                 antennas, amp)"
            ))
            }
        }
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_radio() {
        let r = parse("hackrf=0 gain=50 ppm=-10 arfcn=7,11 name=roof").unwrap();
        assert_eq!(r.device, "hackrf=0");
        assert_eq!((r.gain, r.ppm), (Some(50.0), Some(-10)));
        assert_eq!(r.targets, vec![936_400_000, 937_200_000]);
        assert_eq!(r.name.as_deref(), Some("roof"));

        let r = parse("uhd,type=b200 cells=4 band=GSM900,1800 antennas=2").unwrap();
        assert_eq!(r.device, "uhd,type=b200");
        assert_eq!((r.cells, r.antennas, r.bands.len()), (Some(4), Some(2), 2));
        assert_eq!(
            parse("rtl=0 freq=937.2M").unwrap().targets,
            vec![937_200_000]
        );
    }

    #[test]
    fn rejects_mistakes() {
        for s in [
            "",
            "uhd gain",
            "uhd gain=x",
            "uhd antennas=3",
            "uhd arfcn=300",
            "uhd colour=red",
        ] {
            assert!(parse(s).is_err(), "{s}");
        }
    }
}
