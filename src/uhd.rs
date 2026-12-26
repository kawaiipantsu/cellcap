//! USRP boards through UHD: pick the FPGA image and refuse the wrong one.
//!
//! A B210 has no FPGA image of its own; UHD uploads one from the host each time
//! the board powers up. Kintex-7 B210 clones need their maker's image, and the
//! stock Ettus image (built for a Spartan-6) leaves them unusable until they are
//! unplugged. So cellcap identifies the board first, and reads which FPGA an
//! image was built for before handing it to UHD.

use anyhow::{bail, Context, Result};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The EEPROM name Kintex-7 B210 clones carry.
pub const CLONE_NAME: &str = "Custom_SDR_B210";
/// JTAG IDCODE of the clone's FPGA, without the silicon revision nibble.
const XC7K325T: u32 = 0x0365_1093;
/// Where cellcap looks for the image when none is given.
pub const IMAGE_ENV: &str = "CELLCAP_UHD_FPGA";
pub const IMAGE_PATH: &str = "/usr/local/share/cellcap/usrp_b210_fpga.bin";

/// A board as `uhd_find_devices` describes it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Board {
    pub kind: String,
    pub name: String,
    pub product: String,
    pub serial: String,
}

impl Board {
    pub fn is_clone(&self) -> bool {
        self.name == CLONE_NAME
    }
}

/// The value of `key` in UHD's comma-separated `key=value` arguments.
fn arg<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split(',').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim() == key).then(|| v.trim())
    })
}

/// Parse `uhd_find_devices` output, one entry per board.
pub fn parse_boards(out: &str) -> Vec<Board> {
    let mut boards: Vec<Board> = Vec::new();
    for line in out.lines() {
        if line.starts_with("Device Address") {
            boards.push(Board::default());
            continue;
        }
        let (Some(b), Some((k, v))) = (boards.last_mut(), line.trim().split_once(':')) else {
            continue;
        };
        let v = v.trim().to_string();
        match k {
            "type" => b.kind = v,
            "name" => b.name = v,
            "product" => b.product = v,
            "serial" => b.serial = v,
            _ => {}
        }
    }
    boards
}

/// Ask UHD which boards match the address part of these device arguments.
fn find(args: &str) -> Result<Vec<Board>> {
    let query: Vec<String> = ["type", "serial", "name", "addr", "resource"]
        .iter()
        .filter_map(|k| arg(args, k).map(|v| format!("{k}={v}")))
        .collect();
    let out = Command::new("uhd_find_devices")
        .arg("--args")
        .arg(query.join(","))
        .stdin(Stdio::null())
        .output()
        .context("starting uhd_find_devices (Debian: apt install uhd-host)")?;
    Ok(parse_boards(&String::from_utf8_lossy(&out.stdout)))
}

/// The JTAG IDCODE a Xilinx bitstream checks for, without its revision nibble.
pub fn bitstream_idcode(head: &[u8]) -> Option<u32> {
    let at = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let sync = at(head, &[0xaa, 0x99, 0x55, 0x66])?;
    let body = &head[sync..head.len().min(sync + 1024)];
    // 7-series configuration packets are 32-bit, Spartan-6 packets 16-bit.
    [&[0x30, 0x01, 0x80, 0x01][..], &[0x31, 0xc2][..]]
        .iter()
        .find_map(|packet| {
            let i = at(body, packet)? + packet.len();
            let id: [u8; 4] = body.get(i..i + 4)?.try_into().ok()?;
            Some(u32::from_be_bytes(id) & 0x0fff_ffff)
        })
}

/// True if this image was built for the clone's Kintex-7.
pub fn is_clone_image(path: &Path) -> Result<bool> {
    let mut head = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("opening the FPGA image {}", path.display()))?
        .take(65536)
        .read_to_end(&mut head)?;
    Ok(bitstream_idcode(&head) == Some(XC7K325T))
}

/// The image to use when the arguments name none.
pub fn configured_image() -> Option<PathBuf> {
    match std::env::var_os(IMAGE_ENV) {
        Some(p) if !p.is_empty() => Some(PathBuf::from(p)),
        _ => Some(PathBuf::from(IMAGE_PATH)).filter(|p| p.is_file()),
    }
}

/// Complete the UHD arguments for a board: add the clone's FPGA image if none is
/// named, and refuse an image that would hang it. Other boards are left to UHD.
fn complete(args: &str, board: &Board, image: Option<PathBuf>) -> Result<String> {
    if !board.is_clone() {
        return Ok(args.to_string());
    }
    let given = arg(args, "fpga").map(PathBuf::from);
    let named = given.is_some();
    let Some(path) = given.or(image) else {
        bail!(
            "{CLONE_NAME} (serial {}) is a Kintex-7 B210 clone and cannot run the stock Ettus FPGA \
             image. Copy the maker's usrp_b210_fpga.bin to {IMAGE_PATH}, set {IMAGE_ENV} to its \
             path, or add fpga=/path/to/it to the device arguments",
            board.serial
        );
    };
    if !is_clone_image(&path)? {
        bail!(
            "{} is not built for the Kintex-7 XC7K325T on {CLONE_NAME}; loading it would leave the \
             board unusable until it is unplugged. Use the maker's image",
            path.display()
        );
    }
    if named {
        return Ok(args.to_string());
    }
    let sep = if args.is_empty() { "" } else { "," };
    Ok(format!("{args}{sep}fpga={}", path.display()))
}

/// Identify the board these arguments select and return the arguments to use.
fn resolve(args: &str) -> Result<(String, Board)> {
    let boards = find(args)?;
    let board = match boards.as_slice() {
        [] => bail!("no USRP found (is it plugged in, and not in use by another program?)"),
        [one] => one.clone(),
        many => bail!(
            "several USRPs found; add serial= to the device arguments, one of: {}",
            many.iter()
                .map(|b| b.serial.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    Ok((complete(args, &board, configured_image())?, board))
}

/// True if the attached USRP is on a USB 2 link, which limits its bandwidth.
pub fn usb2() -> bool {
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
    let Ok(devices) = std::fs::read_dir("/sys/bus/usb/devices") else {
        return false;
    };
    devices.flatten().any(|d| {
        read(d.path().join("idVendor")).trim() == "2500"
            && read(d.path().join("speed"))
                .trim()
                .parse::<f64>()
                .is_ok_and(|mbps| mbps < 5000.0)
    })
}

/// gr-osmosdr device arguments (`uhd,...`) made ready to use. A B210 receives on
/// its first input unless `subdev=` says otherwise (`subdev=A:B` is the second).
pub fn osmosdr_args(device: &str) -> Result<String> {
    let (mut args, board) = resolve(device)?;
    if board.kind == "b200" && arg(&args, "subdev").is_none() {
        args.push_str(",subdev=A:A");
    }
    Ok(args)
}

/// UHD arguments for LTESniffer made ready to use.
pub fn rf_args(args: &str) -> Result<String> {
    Ok(resolve(args)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOUND: &str = "[INFO] [UHD] linux; GNU C++ version 14.2.0\n\
        --------------------------------------------------\n\
        -- UHD Device 0\n\
        --------------------------------------------------\n\
        Device Address:\n    serial: 0000001\n    name: Custom_SDR_B210\n    product: B210\n    type: b200\n";

    /// The start of a bitstream for the given FPGA, as Vivado / ISE write it.
    fn image(name: &str, body: &[u8]) -> PathBuf {
        let p = std::env::temp_dir().join(format!("cellcap-uhd-{}-{name}", std::process::id()));
        let mut data = vec![0xff; 48];
        data.extend_from_slice(&[0xaa, 0x99, 0x55, 0x66, 0x20, 0x00, 0x00, 0x00]);
        data.extend_from_slice(body);
        std::fs::write(&p, data).unwrap();
        p
    }

    #[test]
    fn parses_the_board() {
        let b = parse_boards(FOUND);
        assert_eq!(b.len(), 1);
        assert_eq!(
            (b[0].kind.as_str(), b[0].serial.as_str()),
            ("b200", "0000001")
        );
        assert!(b[0].is_clone());
        assert!(parse_boards("No UHD Devices Found\n").is_empty());
    }

    #[test]
    fn clone_gets_its_own_image_and_never_the_stock_one() {
        let clone = parse_boards(FOUND).remove(0);
        let good = image("k7", &[0x30, 0x01, 0x80, 0x01, 0x03, 0x65, 0x10, 0x93]);
        let stock = image("s6", &[0x31, 0xc2, 0x04, 0x01, 0xd0, 0x93]);

        let full = complete("uhd", &clone, Some(good.clone())).unwrap();
        assert_eq!(full, format!("uhd,fpga={}", good.display()));
        let named = format!("uhd,fpga={}", good.display());
        assert_eq!(complete(&named, &clone, None).unwrap(), named);
        assert_eq!(
            complete("", &clone, Some(good.clone())).unwrap(),
            format!("fpga={}", good.display())
        );

        assert!(complete("uhd", &clone, None).is_err());
        assert!(complete("uhd", &clone, Some(stock.clone())).is_err());
        assert!(complete(
            &format!("uhd,fpga={}", stock.display()),
            &clone,
            Some(good.clone())
        )
        .is_err());

        // A genuine board is left to UHD's own choice.
        let genuine = Board {
            name: "MyB210".into(),
            ..clone
        };
        assert_eq!(
            complete("uhd", &genuine, Some(good.clone())).unwrap(),
            "uhd"
        );
        for p in [good, stock] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn reads_arguments() {
        assert_eq!(arg("uhd,type=b200, serial=1", "serial"), Some("1"));
        assert_eq!(arg("uhd,type=b200", "fpga"), None);
        assert_eq!(bitstream_idcode(b"not a bitstream"), None);
    }
}
