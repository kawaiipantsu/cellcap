# cellcap

Passive cellular capture for Wireshark. cellcap listens to the broadcast and control
channels of cellular networks with a software-defined radio and writes what it decodes to
pcapng files you open in Wireshark. **It only ever listens — it never transmits.**

- **GSM (2G)** — end to end: scan, capture, decode, optional A5 decrypt, SIM tools.
- **LTE (4G)** — downlink control plane to a MAC-LTE pcap (`cellcap lte`, drives LTESniffer).
- **5G / 3G** — honest scope; see [Beyond GSM](#beyond-gsm-lte--3g--5g).

Everything is driven from one place: run `cellcap` with no arguments for an interactive
**control panel**, or call any mode directly from the command line for scripts and the service.

> 📖 **New to this?** A complete 56-page training manual — foundations, every mode, packet
> dissection, flow chains, Wireshark, security and a glossary, for beginners to professionals —
> is in **[`docs/manual/manual.pdf`](docs/manual/manual.pdf)** ([how to rebuild](docs/manual/)).

<p align="center"><img src="docs/img/ui-home.png" alt="cellcap control panel" width="860"></p>

---

## The control panel

Run **`cellcap`** with no arguments (or `cellcap ui`) to open the control panel. Pick a mode,
set its options in a form, and run it — watching the output live, all without leaving the UI.
Under the hood the panel just runs the same `cellcap` subcommands, so anything here is equally
available on the command line.

**Live dashboard**, the first entry, starts a capture on one or two SDRs and shows it full screen
(see [below](#capture-gsm--cellcap-run)); `q` brings you back to the panel.

| | |
| --- | --- |
| **Configure** — set options, see the command | **Run** — live output, scrollable |
| <img src="docs/img/ui-form.png" alt="options form" width="420"> | <img src="docs/img/ui-run.png" alt="live output" width="420"> |

Keys: `↑`/`↓` move · `Enter` configure/run · `←`/`→`/`Space` change an option · type to edit a
text field · `Esc` back · `s` stop a running capture · `F1` help · `F2` settings · `q` / `Ctrl-C` quit.

**Themes.** `t` in the menu or the dashboard (`Ctrl-T` anywhere) goes through the colour themes: styx
(default), thugsred, tokyonight, catppuccin, gruvbox, nord, dracula, matrix, ember, daylight (light)
and terminal (your terminal's own colours). `F2` also switches to Nerd Font icons. Both are remembered in
`~/.config/cellcap/ui.conf`.

## What it does

- **Scans** a band: a power sweep (RTL-SDR, HackRF or USRP) finds the channels
  that carry a cell, then each is decoded briefly and only real cells are reported.
- **Captures** broadcast/control channels, chosen by `--freq`, `--arfcn`, PLMN, or the scan.
- **Writes pcapng** itself, with rotation by time and size and a cap on the directory size.
- **Supervises the radio**: the decoder is restarted when it exits or goes quiet.
- **Shows a live dashboard** (`run -i`): the message feed, cells seen, capture files and a log.
- **Decodes dedicated channels** (`decode`): SDCCH/TCH, with optional A5 decryption given the key.
- **Surveys 3G, 4G and 5G** (`survey`): lists the cells on air by their synchronisation signals.
- **Captures LTE** (`lte`): the 4G downlink into a MAC-LTE pcap for Wireshark.
- **Monitors GSM and LTE together** (`monitor`): one live dashboard, each SDR on its own technology.
- **Reads the SIM** (`extract-kc`, `sim-info`, `audit-sim`) over a serial modem or PC/SC.
- **Reads a capture back** (`inspect`) and **checks the host** (`check`) — no SDR needed.

The GSM demodulation is done by [gr-gsm](https://github.com/ptrkrysik/gr-gsm) and LTE by
[LTESniffer](https://github.com/SysSec-KAIST/LTESniffer); cellcap is everything around them.

## Commands

| Command | What it does |
| --- | --- |
| `cellcap` / `cellcap ui` | Open the interactive control panel. |
| `cellcap check` | Preflight checklist: required tools and an SDR, with ✓/✗ per item. |
| `cellcap scan` | Find GSM cells and print a table. |
| `cellcap run` | Capture GSM broadcast/control channels to pcapng (the service runs this). |
| `cellcap monitor` | Watch GSM and LTE traffic together, live, with one SDR per technology. |
| `cellcap survey` | List the 3G, 4G and 5G cells on air (USRP or HackRF). |
| `cellcap lte` | Capture the LTE (4G) downlink to a Wireshark MAC-LTE pcap. |
| `cellcap decode` | Decode a dedicated/ciphered channel (SDCCH, TCH) from the SDR or a recording. |
| `cellcap inspect FILE…` | Summarise a capture file, like `tshark -z`. |
| `cellcap extract-kc [DEVICE]` | Read the SIM's session key Kc from a serial modem. |
| `cellcap sim-info [DEVICE]` | Read IMSI, Kc, GPRS Kc and TMSI/LAI from the SIM. |
| `cellcap audit-sim [DEVICE]` | Report the SIM's toolkit/OTA attack surface (Simjacker/WIB class). |
| `cellcap audit-cell --arfcn N` | Camp on a cell, then score it legit vs rogue/IMSI-catcher (a ✓/✗ checklist). |
| `cellcap lookup 238 01` | Look up a network/country by MCC, MCC MNC, or country name (no SDR). |
| `cellcap disclaimer` | Print the legal/ethical disclaimer (also `cellcap --disclaimer`). |

## Quickstart

```bash
make release && sudo make install        # build + install binary, service, cellcap user
cellcap check                            # confirm tools + SDR are present
cellcap                                  # open the control panel, or:
cellcap scan                             # what cells are around?
cellcap run --arfcn 11 --output-dir .    # capture one channel until Ctrl-C
wireshark cellcap-gsm-*.pcapng           # open the result
```

## Requirements

- An SDR that gr-osmosdr supports: RTL-SDR (tested, Nooelec v5), HackRF, or a UHD/USRP such as
  a B210 or B210 clone.
- `gr-gsm` (`grgsm_livemon_headless`; plus `grgsm_capture`/`grgsm_decode` for `decode`).
- For scanning: `rtl_power` (`rtl-sdr`), `hackrf_sweep` (`hackrf`) or, for a USRP, `uhd_rx_cfile`
  (`gnuradio`).
- For `lte`: a B210-class SDR, UHD, and the LTESniffer binary (see [LTE](#capture-lte-cellcap-lte)).
- For the SIM tools: a serial GSM modem with the SIM (e.g. `/dev/ttyUSB0`).
- Rust 1.80+ to build.

Debian: `apt install gr-gsm rtl-sdr hackrf uhd-host`. Then run **`cellcap check`**:

<p align="center"><img src="docs/img/check.png" alt="cellcap check" width="720"></p>

> **Note on `decode`.** The `grgsm_decode` shipped with gr-gsm calls a GNU Radio block
> (`pdu.socket_pdu`) that current GNU Radio moved to `network.socket_pdu`, so the stock tool
> crashes. `make install` (or `make decoder`) generates a fixed copy, `cellcap-decode`, with
> `tools/gen-decoder.py`. It is a derivative of grgsm_decode (GPLv3), built on your host and not
> shipped in this repository.

## Build and install

```bash
make release
sudo make install     # binary, service, the 'cellcap' user, /etc/default/cellcap
sudo systemctl enable --now cellcap
```

---

## Guides

### Find cells — `cellcap scan`

```bash
cellcap scan                                    # GSM900 on rtl=0
cellcap scan --band GSM900 --band DCS1800       # several bands
cellcap scan --device hackrf=0
cellcap scan --device uhd
```

```
ARFCN  FREQUENCY    POWER   MCC  MNC  LAC    CID    NETWORK
11     937.2 MHz      3.2   238  01   431    1660   TDC A/S
94     953.8 MHz    -10.1   -    -    -      -      (not GSM)
```

The **NETWORK** column is resolved from the broadcast MCC/MNC through an E.212 lookup (operator,
else country); `(not GSM)` means the channel carries power but no decodable broadcast channel.
The name is data, not logic — it lives in one table (`src/e212.rs`) and the raw codes are always
shown too, so a rebrand or MNC reassignment is a one-line edit.

### Capture GSM — `cellcap run`

```bash
# One channel into the current directory until Ctrl-C
cellcap run --freq 937.2M --output-dir .
cellcap run --arfcn 11 --output-dir .

# Scan, then capture the strongest cell of one network
cellcap run --plmn 23801 --output-dir .

# Live dashboard while capturing (optionally without saving)
cellcap run --arfcn 11 --interactive
cellcap run --arfcn 11 --interactive --no-write
```

**Dashboard (`-i`)** — needs a terminal of at least 60×16. Its tabs:

| Tab | Shows |
| --- | --- |
| **1 Overview** | Cells with signal, counters, reception over time, message types, capture and radios. |
| **2 Live** | The rolling decoded feed. `/` filters it by any text: operator, message, ARFCN, radio. |
| **3 Cells** | ARFCN, **operator**, MCC/MNC/LAC/CID, signal and frames, with details of the selected one. `s` changes the order. |
| **4 Radios** | What each SDR is doing and how much it receives. |
| **5 Captures** | Files on disk. `Enter` summarises one, like `cellcap inspect`. |
| **6 Log** | What cellcap did, and any warnings. |

Move with `Tab`/`←`/`→` or `1`–`6`. `r` scans again for cells (picks up ones a first sweep missed),
`t` changes the theme, `?` lists all keys, `q` quits. The bottom line says what it is doing. Subscriber
identities are named by **kind only** (TMSI/IMSI), never by value.

<p align="center"><img src="docs/img/ui-overview.png" alt="dashboard overview with two SDRs" width="860"></p>

The *Live* feed shows the time, **channel** (BCCH/CCCH/SDCCH/SACCH…), signal, the **decoded event**
(colour-coded), and its detail — so you can watch activity and confirm it matches Wireshark:

<p align="center"><img src="docs/img/ui-live.png" alt="live decoded feed" width="860"></p>

**Line view (`--stream`)** — one readable line per message, for logs or headless terminals.
Each line shows the time, channel, signal, the **decoded event**, and its detail; the operator is
named from the MCC/MNC and dedicated-channel signalling is parsed into events (Location Updating,
Authentication, Ciphering, SMS, call setup, …):

```
14:43:35.378  ARFCN 11  -27 dBm  BCCH     System Information 3     TDC A/S · Denmark · 238/01 · LAC 431 CID 1660
14:43:36.103  ARFCN 11  -27 dBm  CCCH     Immediate Assignment     a phone is sent to SDCCH/8 on timeslot 3
14:43:36.367  ARFCN 11  -27 dBm  CCCH     Paging                   1 phone(s) called, by TMSI
14:43:37.002  ARFCN 11  -26 dBm  SDCCH/8  Identity Request         asks for IMSI
14:43:37.511  ARFCN 11  -26 dBm  SDCCH/8  Authentication Request   128-bit RAND challenge
14:43:37.998  ARFCN 11  -26 dBm  SDCCH/8  Ciphering Mode Command   start A5/1
```

Paging names the identity kind per phone (`by TMSI + IMSI` — an IMSI in the clear is flagged),
and several events name what they carry (the identity an *Identity Request* asks for, the A5
algorithm a *Ciphering Mode Command* starts, …). This is only to **confirm the flow matches
Wireshark** — the pcap/UDP stream is still what you analyse, and Wireshark is authoritative.

Main options: `--freq`/`--arfcn` (channel; without either, cellcap scans), `--band`, `--cells`,
`--plmn`, `--dwell`, `--device` (`rtl=0`/`hackrf=0`/`uhd`), `--gain`, `--ppm`, `--output-dir`,
`--rotate-minutes`/`--rotate-mb`, `--max-total-mb`, `--drop-paging`, `-i`/`--stream`/`--no-write`,
`--gsmtap-udp`. Channels within one SDR's bandwidth are captured together; the rest take turns.

### Live remote Wireshark — `--gsmtap-udp`

Instead of (or as well as) writing pcapng, cellcap can **mirror every GSMTAP frame to a remote
UDP address**, so you watch the capture live in Wireshark on another machine — handy when the SDR
host (e.g. a DMZ box) has no GUI.

```bash
# Mirror to a remote Wireshark, without saving files locally:
cellcap run --arfcn 11 --no-write --gsmtap-udp 172.22.22.20:5555

# Or capture to disk AND mirror at the same time:
cellcap run --arfcn 11 --gsmtap-udp 172.22.22.20:4729
```

cellcap sends the **raw GSMTAP datagrams**; set up the receiving Wireshark one of two ways:

- **udpdump listener (port 5555).** On the Wireshark host, start the **`udpdump`** capture
  interface (Capture → Options → *udpdump* → the **⚙ gear**) and set its **Payload type to
  `gsmtap`**, then `--gsmtap-udp <host>:5555`.

  > **This is the one thing everyone trips on.** udpdump defaults its payload type to `data` and
  > stamps that name into the exported-PDU `DISSECTOR_NAME` tag, so Wireshark shows the frames
  > **undissected** until you change it to `gsmtap`. There is no pass-through mode — the payload
  > type is the only lever. (`tshark -i udpdump -o extcap.udpdump.payload:gsmtap`.)
- **Direct on port 4729.** Capture on the normal network interface and filter `udp.port == 4729`;
  Wireshark auto-dissects GSMTAP on its registered port. Then `--gsmtap-udp <host>:4729`.

`--gsmtap-udp` works alongside `-i` (watch the local dashboard while mirroring) or `--stream`,
and respects `--drop-paging` (dropped frames are not mirrored). Remember the frames cross the
network in the clear — only mirror to a host and network you control, and see the **Disclaimer**.

### Survey 3G, 4G and 5G — `cellcap survey`

Lists every cell it can hear: technology, band, frequency, channel number and the cell's number on
the air (physical cell id, or scrambling code for 3G). Needs the bandwidth of a USRP or a HackRF.

```bash
cellcap survey                                  # European bands, 700 MHz to 3.8 GHz: ~30 s
cellcap survey --antennas 2                     # both inputs of a B210: finds weaker cells
cellcap survey --band 7,20 --tech 4g            # some bands, one technology
cellcap survey --device hackrf=0
```

```
4G (LTE): 2 cell(s)
  BAND          MHz  CHANNEL   PCI  LEVEL dB  SNR dB  SCORE
  B28       796.000     9590   358     -75.0      -2   19.7
  B7       2645.000     3000   267     -98.8       0   25.9

5G (NR): 1 cell(s)
  BAND          MHz  CHANNEL   PCI  LEVEL dB  SNR dB  SCORE
  n78      3420.480   628032   360    -112.2       7   29.6

The SDR's clock is +0.9 ppm off the cells'.
```

- For 5G the frequency is that of the synchronisation block, which need not be the middle of the
  carrier. **LEVEL** is relative, not dBm. **SCORE** is how far the cell stands out from noise.
- Weak cells come and go: run it twice, or closer to a window. A cell in both runs is there.
- It reads synchronisation signals only, so it cannot name the operator. Give an LTE frequency it
  finds to `cellcap lte` to capture that cell.
- The clock error is measured against the cells, which are exact. A HackRF is often 10 ppm off, so
  there it is measured first and allowed for.
- Many countries have closed 3G. The 3G search has only been tested on synthetic signals, as none
  is on air where cellcap is developed.

### Capture LTE — `cellcap lte`

Drives **LTESniffer** to demodulate the LTE **downlink** control plane (PDCCH/DCI, and PDSCH
where unciphered) into a **MAC-LTE pcap** Wireshark reads directly.

```bash
# Cell search finds PCI/PRB, then captures the downlink:
sudo cellcap lte --earfcn 1575          # band 3, 1842.5 MHz — or --freq 1842.5M
sudo cellcap lte --freq 806M            # band 20

# Lock to a known cell (skip the search):
sudo cellcap lte --freq 806M --cell-id 379 --prb 100
```

Writes `lte_dl_<time>.pcapng.pcap` into the capture directory; open it in Wireshark and filter
on `mac-lte`. `--earfcn` understands the common FDD bands (1–66); otherwise give `--freq`. The
B210 has two RX, so `--antennas 2` (default) decodes 2×2 MIMO (TM3/4); `--antennas 1` is single
stream (TM1). LTESniffer needs the SDR and real-time priority, so **run it as root**. Downlink
only — uplink needs two time-synced SDRs and is out of scope.

LTESniffer is third-party GPL tooling kept out of this repo; build it with
`tools/build-ltesniffer.sh` (or the readiness notes shipped alongside it), then install it to
`/usr/local/bin` or point `CELLCAP_LTESNIFFER` at it. `cellcap check` reports whether it and the
B210 FPGA image are present.

### Watch GSM and LTE together, live — `cellcap monitor`

One dashboard, several technologies at once. `monitor` runs each source on its own SDR and merges
everything it decodes into one live feed, tagged by technology (a `TECH` column) and radio.

```bash
# HackRF on GSM, USRP on an LTE carrier — both live in one screen:
cellcap monitor --gsm "hackrf=0 ppm=-10 arfcn=7,11" --lte "uhd freq=2645M gain=60"

# Scan for the GSM cells instead of naming them, and keep the files:
cellcap monitor --gsm "hackrf=0 cells=2" --lte "uhd freq=806M" --output-dir .
```

- `--gsm "SPEC"` is a GSM radio, exactly as `run --radio` (device then `arfcn`/`cells`/`gain`/`ppm`/…).
- `--lte "SPEC"` is an LTE carrier: a device and a `freq=` (e.g. `uhd freq=2645M gain=60 antennas=2`).
  cellcap drives LTESniffer, shows the cell it locks onto (PCI, bandwidth), a once-a-second count of
  active handsets, and the decoded control-plane messages (SIB — with the operator — paging, RRC)
  read back from the MAC-LTE pcap with `tshark`. Payload is ciphered and never shown.
- Repeat a flag for several of a kind. One SDR can only do one thing at a time, so GSM and LTE
  together need one SDR each (the LTE one is best on the USRP, which has the bandwidth).
- In the dashboard, `/` filters the feed — `/lte` or `/gsm` to watch one technology, `/paging`, an
  operator name, and so on. GSM frames are saved to the shared pcapng; LTE writes its own MAC-LTE
  pcap (see [Capture LTE](#capture-lte--cellcap-lte) for reading it in Wireshark).

LTE cells appear in the feed and on the **Radios** tab, not the GSM-shaped **Cells** tab.

**Experimental 5G (`--nr`).** A 5G carrier, by its synchronisation-block frequency:

```bash
cellcap monitor --gsm "hackrf=0 arfcn=7,11" --nr "uhd freq=3420.48M"   # a 5G cell too
```

cellcap drives [5GSniffer](https://github.com/spritelab/5GSniffer) to sync to the SSB and decode the
**MIB** — the cell identity, the system frame number and the subcarrier spacing — so you see a 5G
cell is on air and its frame counter advance. It does **not** recover 5G user traffic: blind PDCCH
decoding needs the cell's CORESET configuration, which 5G carries in UE-specific RRC (obtained from a
handset's diagnostic interface), not in anything broadcast. cellcap reports the MIB and says so.
3G cannot be decoded live at all (no passive WCDMA sniffer exists) — use `survey` to list 3G cells.

<p align="center"><img src="docs/img/ui-monitor-5g.png" alt="experimental live 5G: the MIB in the feed" width="860"></p>

<p align="center"><img src="docs/img/ui-monitor.png" alt="GSM and LTE monitored together" width="860"></p>

### Decode dedicated / ciphered channels — `cellcap decode`

`run` captures broadcast/common channels. To decode a **dedicated** channel — SDCCH signalling
(Location Updating, authentication, SMS) or a traffic channel — use `decode`. It records a short
cfile (or takes one you give) and runs the decoder over it into a pcapng.

```bash
# SDCCH/8 on timeslot 1, recording 20 s from the SDR
cellcap decode --arfcn 11 --mode sdcch8 --timeslot 1

# Combined-C0 control channel (SDCCH/4) from an existing recording
cellcap decode --arfcn 11 --mode bcch-sdcch4 --timeslot 0 --cfile grab.cfile

# A ciphered channel, with the A5 session key
cellcap decode --arfcn 11 --mode sdcch8 --timeslot 1 --cipher-a5 1 --cipher-kc 1234567890ABCDEF
```

Modes: `bcch`, `bcch-sdcch4`, `sdcch8`, `tchf`, `tchh`. Decryption happens inside the decoder
(Wireshark cannot do A5). Supply the **session key Kc** with `--cipher-kc`; the SIM master key
**Ki cannot be used directly** — derive Kc from Ki and the RAND first.

> This gr-gsm has **no GPRS/PDTCH decoder**, and none of these tools follow a **frequency-hopping**
> traffic channel; `decode` works on one fixed channel at a time.

### Keys, identities and audit from the SIM

With the test SIM in a serial GSM modem:

```bash
cellcap extract-kc /dev/ttyUSB0      # the A5 session key Kc (+ CKSN)
cellcap sim-info   /dev/ttyUSB0      # IMSI, Kc, GPRS Kc, and TMSI + LAI
cellcap audit-sim  /dev/ttyUSB0      # toolkit/OTA attack surface
```

Use the **IMSI** (or **TMSI**) in Wireshark to filter a capture to your own phone
(`gsm_a.imsi == "<imsi>"`). Pass the **Kc** to `cellcap decode --cipher-kc`. `audit-sim` reads
the SIM Service Table (EF_SST) and flags toolkit/OTA features behind known attacks — above all
**Data download via SMS-PP**, the precondition for Simjacker and WIBattack — then maps a
catalogue of UICC attacks (preconditions met?) and device/OS attacks (not determinable from the
card). These are capability flags, not proof of vulnerability. SIM values are secrets — keep them
off shared machines and out of capture files you circulate.

> The modem may be held by another program (e.g. an SMS gateway) or `ModemManager`; stop it first.

### Read a capture back — `cellcap inspect`

```bash
cellcap inspect cellcap-gsm-20261127T085130Z.pcapng
```

Prints frame counts by message type and channel, the cells seen and the time span — a quick way
to confirm a file holds what you want before opening Wireshark. No SDR needed.

### Look up operators and countries — `cellcap lookup`

```bash
cellcap lookup 238 01        # one network:   238/01  TDC A/S · Denmark
cellcap lookup 238           # a country and all its networks
cellcap lookup Denmark       # country name -> MCC(s)
```

MCC/MNC names come from a small hand-curated table (cellcap's preferred labels, e.g. "Telenor
(test)") backed by a broad generated table of 2600+ networks. The same lookup is what the capture
and audit views use to name cells. Refresh the generated table with `make e212-data`.

> Operator/country data from **[mcc-mnc.org](https://mcc-mnc.org/downloads)** (free for commercial
> and non-commercial use). Regenerate via `tools/gen-e212.py`; cellcap's curated names take
> precedence over it.

### Audit a cell — `cellcap audit-cell`

```bash
cellcap audit-cell --arfcn 1016 --device hackrf=0        # 120 s by default
cellcap audit-cell --freq 933.4M --seconds 240
```

Camps on one cell, then scores whether it behaves like a legitimate cell or a rogue / IMSI-catcher
/ sniffing / misconfigured one. It prints a ✓/✗/⚠ checklist across six areas — **identity
exposure** (forced IMSI/IMEI identification, clear IMSIs), **encryption** (A5/0 downgrade, cipher
strength), **authentication** (are subscribers challenged), **network identity & neighbours**
(allocated PLMN, hidden neighbour lists), **registration behaviour**, and **neighbourhood &
history** — and a 0–100 confidence verdict. It also flags a **mislabelled or over-powered test
cell** that lures live handsets from other networks (read from the IMSI home PLMN in each
registration) and rejects them.

By default it **pre-scans the band first** (`--no-scan` to skip) so it can compare the target
against its neighbours: a **LAC** no sibling cell of the same operator shares (forces
re-registration — a catcher tell), or a **signal** far stronger than the other cells (very, or
artificially, close). It also reads SI3 **access parameters** — whether the cell is **Cell
Barred** (a test/rogue cell phones must not use should be; an unbarred one lets live handsets camp)
and the **T3212** periodic-updating timer (an abnormally short one forces frequent re-registration).
It keeps a **history** of cells seen (`--history FILE`, default `/var/lib/cellcap/cell-history.tsv`)
and flags a cell that **newly appears** in otherwise-static infrastructure. It collects for 180 s by
default and saves every frame to a pcapng (`--output-dir`, default `/var/lib/cellcap/audits`) so the
evidence is kept automatically — so a full audit is just:

```bash
cellcap audit-cell --arfcn 1015 --device hackrf=0
```

Pass an empty `--history ""` / `--output-dir ""` to turn either off, or `--no-scan` to skip the
pre-scan (keeps the SI3/cipher/auth/identity checks, drops the LAC/signal/history comparison).

The checks are heuristics on passively observed behaviour, not proof: a real cell can miss a check
in a short window, and a sophisticated catcher can fake one. Keep the pcapng (`cellcap run
--arfcn N --output-dir …`) and corroborate before reporting. Strongest single tells: **A5/0
ciphering** and **forced IMSI identification** on a commercial network.

### UHD / USRP (and B210 clones)

A USRP (or UHD-compatible B210 clone) works like any other device — pass `--device uhd`:

```bash
cellcap scan --device uhd
cellcap run  --device uhd --arfcn 11
```

**Kintex-7 B210 clones** (EEPROM name `Custom_SDR_B210`) need their maker's FPGA image. The stock
Ettus image is for a Spartan-6 and leaves these boards unusable until they are unplugged, so do not
run `uhd_images_downloader` for them. Give cellcap the maker's file once, in either way:

```bash
install -D -m 0644 usrp_b210_fpga.bin /usr/local/share/cellcap/usrp_b210_fpga.bin
export CELLCAP_UHD_FPGA=/path/to/usrp_b210_fpga.bin
```

cellcap then identifies the board, adds the image to the UHD arguments, and refuses one built for a
different FPGA. This applies to `cellcap lte` too. `cellcap check` shows which image is in use.

GSM uses the first receive input; add `subdev=A:B` for the second
(`--device uhd,subdev=A:B`). GSM works over USB 2, but LTE needs a USB 3 port and cable.

`run --freq`/`--arfcn` and `decode` pass `--device` to gr-gsm, so they work on any
gr-osmosdr device. A B210's wider bandwidth also makes it the base for LTE capture.

### Several cells and several SDRs at once

Every cell that fits in an SDR's bandwidth is decoded **at the same time**: about 16 MHz with a
HackRF or a USRP on USB 3, 1.1 MHz with an RTL-SDR. Only cells further apart than that take turns
(`--dwell`).

```bash
cellcap run --device hackrf=0 --arfcn 7 --arfcn 11 --arfcn 1016    # three cells, one SDR
cellcap run --device uhd --cells 5                                 # scan, then the best five
```

Give `--radio` once per SDR to run several side by side, on the same or on different bands:

```bash
cellcap run -i --radio "uhd cells=5 antennas=2" --radio "hackrf=0 band=DCS1800 cells=3"
cellcap run --stream --radio "uhd arfcn=1012,1016" --radio "hackrf=0 gain=50 arfcn=7,11"
```

A radio is its device followed by settings: `name`, `gain`, `ppm`, `band`, `arfcn`, `freq`, `cells`,
`plmn`, `antennas`, `amp`. Anything left out comes from the ordinary options (`--gain`, `--cells`,
...). All radios write to one capture file, each as its own interface; in Wireshark, filter on
`frame.interface_name == "hackrf"`. If one radio fails, the others continue.

- **Two antennas:** `antennas=2` (or `--antennas 2`) decodes each cell from both receive inputs of a
  B210 and keeps every frame that either one got. It brings in weak cells; strong ones gain nothing.
  Both inputs share one tuner, so they always listen to the same band. For two bands at once, use
  two SDRs.
- **HackRF gain** is shared between its IF and baseband stages. The front-end amplifier stays off
  unless you add `amp=1` (or `--amp`).
- Decoding takes most of a processor core per cell and antenna.

---

## Beyond GSM (LTE / 3G / 5G)

cellcap decodes messages from **GSM (2G)** itself. Beyond that:

| | Find cells (`survey`) | Capture messages |
| --- | --- | --- |
| **LTE (4G)** | yes | `cellcap lte`, through LTESniffer: downlink, MAC-LTE pcap |
| **5G NR** | yes | no |
| **UMTS (3G)** | yes | no |

- **5G:** [5GSniffer](https://github.com/spritelab/5GSniffer) (Sprite Lab) decodes the 5G downlink
  control channel. It is research software that works best from a recorded I/Q file, and live B210
  capture is limited to narrow (~10 MHz) FDD carriers. It is not wired into cellcap; run it directly
  against a recording, on a frequency from `cellcap survey`.
- **3G:** there is no open-source passive WCDMA downlink sniffer.

## The service

Settings live in `/etc/default/cellcap` as the arguments of `cellcap run`. After a change:
`sudo systemctl restart cellcap`. Logs: `journalctl -u cellcap -f`. The service runs as the
unprivileged user `cellcap` (in group `plugdev` for SDR access).

## Getting the captures into Wireshark

GSM files are `cellcap-gsm-<UTC time>.pcapng` in `/var/lib/cellcap/captures`; the newest is
flushed every two seconds, so a copy taken any time opens fine.

```bash
scp 'root@host:/var/lib/cellcap/captures/*.pcapng' .
wireshark cellcap-gsm-*.pcapng
```

Useful display filters:

| Filter | Shows |
| --- | --- |
| `gsm_a.dtap.msg_rr_type == 0x1b` | System Information 3: network/area/cell identity |
| `gsm_a.dtap.msg_rr_type == 0x21` | Paging requests |
| `gsm_a.dtap.msg_rr_type == 0x3f` | Immediate assignments |
| `gsmtap.chan_type == 1` | Broadcast channel only |
| `gsm_a.imsi == "<imsi>"` | Only your own device (from `sim-info`) |
| `gsmtap.arfcn == 11` | One channel |
| `mac-lte` | LTE downlink (from `cellcap lte`) |

Wireshark's **Telephony → GSM** menu summarises the same data.

## What is and is not in a capture

- **In a GSM `run`:** system information, paging, immediate assignments; on a combined-C0 cell the
  SDCCH/4 and SACCH too (Location Updating, authentication, SMS on signalling, in the clear until
  ciphering starts).
- **With `decode` and a key:** ciphered SDCCH/8 and traffic channels.
- **With `lte`:** the LTE downlink control plane (and unciphered user plane).
- **Only the downlink** is received — what base stations send, not what phones send.

## Privacy and law

Paging messages contain the temporary (TMSI) and sometimes permanent (IMSI) identities of other
people's phones. Treat capture files as personal data: keep them private and do not publish them;
`--drop-paging` leaves these messages out. Receiving is passive, but rules on intercepting and
storing radio traffic differ by country — see the **Disclaimer** below.

## Limits

- Messages are decoded for GSM, and for LTE through LTESniffer; of 3G and 5G only the cells are
  listed.
- An RTL-SDR with an R820T tuner cannot reach the 1800 MHz band; a HackRF or UHD/B210 can.
- The GSM scan needs `rtl_power` (RTL-SDR), `hackrf_sweep` (HackRF) or `uhd_rx_cfile` (USRP, part
  of GNU Radio). Other devices are scanned with `grgsm_scanner`.
- **No GPRS/PDTCH decode**; **frequency-hopping** traffic channels are not dehopped.
- `decode` relies on the generated `cellcap-decode` (the packaged `grgsm_decode` is broken against
  current GNU Radio).
- Deciphering uses the session key Kc (A5), not the SIM master key Ki.

## Disclaimer

**cellcap is a passive receiver — it never transmits — but how you may receive, record, decode,
decrypt and store cellular traffic is regulated, and in many countries doing so without
authorisation is a criminal offence, regardless of whether the content looks sensitive.**

By using cellcap you confirm that:

- You have the authorisation you need to receive and record the traffic in your location — your
  own test network, a lab, or a written engagement with the operator. When in doubt, assume you
  need permission.
- You will only read SIM/UICC cards (`extract-kc`, `sim-info`, `audit-sim`) that you own or are
  explicitly authorised to test, with known test keys.
- A capture can contain **other people's identifiers** (paging TMSI/IMSI) — personal data. Keep
  capture files private, do not publish them, use `--drop-paging` when you don't need them, and
  never decipher other people's traffic without authorisation.
- You, the operator, are solely responsible for complying with the laws that apply to you.
  Decryption (A5 via a known Kc) is for authorised debugging of networks and test SIMs you are
  permitted to work with.

cellcap is provided under the MIT licence, **without warranty of any kind**; the authors accept no
liability for how it is used. Run `cellcap --disclaimer` to print this notice. If you are not sure
whether something is permitted where you are, do not run it until you have checked.

— THUGSred · https://thugs.red
