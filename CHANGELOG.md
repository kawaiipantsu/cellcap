# Changelog

All notable changes to cellcap. Versions follow [Semantic Versioning](https://semver.org).

## [1.10.0] — 2026-12-26

### Added
- **Experimental live 5G** in `cellcap monitor --nr "uhd freq=3420.48M"`. cellcap drives 5GSniffer to
  sync to the SSB and decode the **MIB** — cell identity, system frame number, subcarrier spacing —
  and shows it in the shared dashboard, tagged `5g`, alongside GSM and LTE. New module `src/nr.rs`.
- `cellcap check` reports whether 5GSniffer is present.

### Notes
- 5G is honestly scoped: **MIB only**. Recovering 5G user traffic (PDCCH/DCI) needs the cell's CORESET
  configuration, which is carried in UE-specific RRC (from a handset's diagnostic interface), not in
  anything broadcast — out of reach for a passive receiver. 3G cannot be decoded live at all.
- Tested on air: a HackRF on GSM and a B210 clone on 5G n78 (cell 360, 30 kHz, SFN advancing) at once.

## [1.9.0] — 2026-12-26

### Added
- **`cellcap monitor`** — one live dashboard showing **GSM and LTE traffic at once**, each SDR on
  its own technology (e.g. HackRF on GSM, USRP on an LTE carrier). The feed is merged and tagged by
  technology (a `TECH` column) and radio; `/gsm` or `/lte` filters it. New module plumbing in
  `src/lte.rs` (`monitor`) and `src/main.rs` (`monitor` command).
- The LTE source drives LTESniffer and surfaces, live: the cell it locks onto (PCI, bandwidth), a
  once-a-second count of active handsets, and the decoded control-plane messages (SIB with the
  operator, paging, RRC) read back from the MAC-LTE pcap with `tshark`. Payload stays ciphered.
- The dashboard feed is now technology-agnostic: it carries a technology tag, a free-form channel
  and an optional signal, so GSM, LTE (and, next, 5G) share one view.

### Notes
- One SDR does one thing at a time, so GSM + LTE together need one SDR each. Experimental live 5G
  (`--nr`) and a multi-technology cell list are being added next; 3G cannot be decoded live.

## [1.8.0] — 2026-12-26

### Added
- **New interface** for the control panel and the dashboard, in the style of torrentdigger: tab pills,
  tiles, signal bars, a reception graph, and a status line that says what is going on.
- **Live dashboard** in the control panel: starts a capture on one or two SDRs full screen, and returns
  to the panel afterwards.
- **Radios tab**: state, channels, frames and reception over time for each SDR.
- Dashboard: `/` filters the live feed, `s` sorts the cells, and `Enter` on a capture file summarises it.
  The Cells tab shows details of the selected cell, including which SDRs hear it.
- **Colour themes** (`t`), 11 in all, and optional Nerd Font icons (`F2`), remembered in
  `~/.config/cellcap/ui.conf`.
- The options form shows the command it will run. `F1` or `?` lists the keys.

### Changed
- With several SDRs, the scan's progress lines say which one they are about.
- The dashboard needs a terminal of at least 60×16.

### Fixed
- The feed's columns stay aligned for long channel and message names.
- The field guide describes several SDRs, the survey and the new interface.

## [1.7.0] — 2026-12-26

### Added
- **`cellcap survey`** — lists the 3G, 4G and 5G cells on air with band, frequency, channel number and
  physical cell id, from their synchronisation signals. Covers the European bands from 700 MHz to
  3.8 GHz in about 30 seconds with a USRP; also runs on a HackRF. `--antennas 2` combines both inputs
  of a B210. New module `src/survey.rs`.
- The survey measures the SDR's clock error against the cells. On a HackRF, which can be too far off
  to see any cell, it does so first and allows for it.
- `cellcap check` reports whether the survey can use a USRP.

The 3G search has only been tested on synthetic signals.

## [1.6.0] — 2026-12-26

### Added
- **Several SDRs at once** — `run --radio SPEC`, once per SDR, each with its own band, channels and
  gain (e.g. `--radio "uhd cells=5" --radio "hackrf=0 arfcn=7,11"`). They share one capture file, as
  separate named interfaces, and the dashboard and `--stream` show which radio heard what.
- **Several cells at once on one SDR** — all chosen channels within the SDR's bandwidth are decoded
  together instead of taking turns, with a new receiver (`src/rx.py`) built on gr-gsm.
- **Two-antenna reception on a B210** — `antennas=2` / `--antennas 2` decodes every cell from both
  receive inputs and merges the frames.
- `--amp` switches on the HackRF's front-end amplifier.

### Changed
- Scans probe the channels they find together, not one by one: about 20 s instead of 60 s for GSM900
  on a HackRF or USRP.
- On a HackRF, `--gain` now sets the IF and baseband gain. It used to switch the front-end amplifier
  on (14 and up) or off, and nothing else.

## [1.5.0] — 2026-12-26

### Added
- **Kintex-7 B210 clones** — `--device uhd` and `lte` identify the board, load the maker's FPGA image
  (`CELLCAP_UHD_FPGA` or `/usr/local/share/cellcap/usrp_b210_fpga.bin`) and refuse an image built
  for another FPGA, which would hang the board. New module `src/uhd.rs`.
- GSM on a B210 uses the first receive input by default; `subdev=A:B` selects the second.
- **Native USRP scan** — `scan`, `run` and `audit-cell` sweep a band with a USRP in a few seconds and
  then probe the strongest channels, as they do with an RTL-SDR or HackRF.

### Fixed
- Scanning with a USRP could hang: `grgsm_scanner` stalls when it reopens a UHD device.
- `lte` reported that no pcap was written with current LTESniffer versions, which name the file
  `ltesniffer_dl_mode.pcap`.
- `lte` cut the pcap short when stopped: LTESniffer only saves it on SIGINT. A capture without
  packets is now reported as such.
- `check` reported the stock B210 image as usable for a clone, and looked in a folder UHD does not
  use by default.

## [1.4.0] — 2026-11-28

### Added
- **`cellcap lookup`** — resolve an MCC, MCC+MNC, or country name to operator/country names, with
  no SDR (`cellcap lookup 238 01`, `cellcap lookup 238`, `cellcap lookup Denmark`).
- **Full MCC/MNC operator table** — the hand-curated names in `src/e212.rs` (cellcap's preferred
  labels, e.g. "Telenor (test)") are now backed by a generated table of 2600+ networks from
  [mcc-mnc.org](https://mcc-mnc.org/downloads) (free for commercial/non-commercial use). Curated
  names take precedence; everything else falls back to the generated data, so the capture and audit
  views name far more cells. Generated by `tools/gen-e212.py`; refresh with `make e212-data`.

## [1.3.0] — 2026-11-28

### Added
- **`cellcap audit-cell` — rogue/IMSI-catcher scoring for one cell.** Camps on a cell
  (`--arfcn`/`--freq`, `--seconds`, default 180) and scores it across five areas — identity
  exposure, encryption, authentication, network identity/neighbours, registration behaviour —
  printing a colour ✓/✗/⚠ checklist and a 0–100 confidence verdict (LIKELY LEGITIMATE →
  LIKELY ROGUE / IMSI CATCHER). Detects forced IMSI/IMEI identification, A5/0 (no ciphering),
  missing authentication, clear IMSIs, hidden neighbour lists and unknown PLMNs. Also flags a
  **mislabelled/over-powered test cell** that lures live handsets from other networks (decoded
  from the IMSI home PLMN in each Location Updating Request) and rejects them. Heuristic, passive,
  and self-describing about its limits. New module `src/audit.rs`.
  - **Neighbourhood pre-scan** (default on; `--no-scan` to skip): sweeps the band first so the
    audit can compare the target against its neighbours — **LAC consistency** (a cell whose LAC no
    sibling of the same operator shares forces re-registration, a catcher tell) and a **signal
    outlier** check (a cell far stronger than its neighbours is very/artificially close).
  - **History baseline** (`--history FILE`, default `/var/lib/cellcap/cell-history.tsv`): remembers
    cells across audits (new module `src/history.rs`), so a cell that **newly appears** in otherwise
    static infrastructure — claiming an existing operator — is flagged. New module `src/history.rs`.
  - `collect()` restarts the decoder on silence as well as exit, so a pre-scan that briefly held the
    SDR cannot wedge the audit.
  - **SI3 access parameters** (`gsmtap::si3_params`, validated against a real captured SI3 and
    tshark): **Cell Barred** — a test/rogue cell that phones must not use should be barred; this is
    the direct reason an unbarred test cell lures live handsets — and **T3212**, where an abnormally
    short periodic-updating timer forces frequent re-registration (an identity-harvesting tell).
  - **`--output-dir`** saves every collected frame to a pcapng, so an audit automatically keeps the
    evidence and the raw bytes needed to validate or extend the SI parsing offline.
- **Null-LAI label** — a Location Updating Request carrying the "no valid LAI" wildcard
  (all-F MCC/MNC, LAC 0xFFFE) now reads `no valid LAI (initial attach)` in the live feed, and a
  real LAI reads `from <operator> LAC <n>`, via a new `pretty_lai` helper.

- **Rescan key in the live dashboard** — press `r` in the `run -i` dashboard to re-sweep the bands
  and re-pick cells without restarting. The first sweep can miss weaker cells to RF variance; a
  rescan lets the capture rotation catch up to the full set as conditions change.
- **Live status in the dashboard footer** — an animated braille spinner plus a plain-language state
  (*Initialising*, *Scanning for cells*, *Monitoring &lt;channel&gt;*, *Stalled — restarting*,
  *Stopping*), colour-coded by phase, so the operator can see at a glance that it is working.
- **Cells tab fills during scanning** — each cell the scan identifies now appears in the *Cells* tab
  as soon as it is probed (via a new `on_found` callback through `scan::scan`), instead of the tab
  staying blank until capture begins. The scan signal is the sweep power, refined to the real GSMTAP
  level once capture starts.

## [1.2.0] — 2026-11-27

### Added
- **"What's in the packet" detail** — the live feed names the kind of data a message carries, not
  just the message name: Paging already lists each identity kind (`by TMSI + IMSI`, with an IMSI in
  the clear flagged); now *Identity Request* shows which identity it asks for (an IMSI-catcher tell),
  *Ciphering Mode Command* shows the A5 algorithm it starts (or "no ciphering"), *Authentication
  Request* notes the RAND challenge, and TMSI reallocation / MM information / call setup / SMS are
  annotated. *Location Updating Accept* names the LAI it registers to; *Location Updating Reject* /
  *CM Service Reject* give the cause (IMSI unknown in HLR, PLMN not allowed, …); *Channel Release*
  gives the RR cause. Best-effort and byte-guarded; Wireshark remains authoritative.

## [1.1.0] — 2026-11-27

### Added
- **Operator / country names** — MCC/MNC are resolved through an E.212 lookup (`src/e212.rs`) and
  shown as e.g. `TDC A/S · Denmark · 238/01` in the live feed, the scan table's NETWORK column, and
  the dashboard's Cells tab. The raw codes are always kept; the name is data in one table, not logic
  (ARFCN is never assumed to belong to an operator — the operator comes from the broadcast MNC).
- **Decoded events in the live view** — dedicated-channel signalling (SDCCH/SACCH/FACCH) is parsed
  into readable, colour-coded events: Location Updating, Authentication, Ciphering Mode, Identity,
  CM Service, SMS (CP), call control (Setup/Alerting/Connect/Release), and more. Best-effort, to
  confirm the flow matches Wireshark; Wireshark stays authoritative.
- **Channel column** — every live line (stream and dashboard) shows the GSMTAP channel
  (BCCH/CCCH/SDCCH/SACCH…).

## [1.0.0] — 2026-11-27

cellcap grew from a GSM-only pcap writer into a multi-RAT capture suite with an interactive
control panel. First stable release.

### Added
- **Interactive control panel** — run `cellcap` with no arguments (or `cellcap ui`): a home
  menu of every mode, a form to set its options, and a live scrollable output pane, all in one
  TUI. It drives the same subcommands under the hood.
- **LTE (4G) capture** — `cellcap lte` drives LTESniffer to write the downlink control plane as a
  Wireshark MAC-LTE pcap. `--earfcn` (FDD bands 1–66) or `--freq`, `--antennas`, `--cell-id`/`--prb`.
- **UHD / USRP support** — `--device uhd` across `scan`/`run`/`decode`; `scan` falls back to
  `grgsm_scanner` for devices with no power-sweep tool. B210 and clones.
- **Remote live Wireshark** — `cellcap run --gsmtap-udp HOST:PORT` mirrors every GSMTAP frame to a
  remote UDP endpoint (direct on 4729, or Wireshark's `udpdump` listener on 5555).
- **SIM tools** — `extract-kc`, `sim-info`, and `audit-sim` (SIM toolkit / OTA attack-surface
  audit from EF_SST, Simjacker/WIB class) over a serial modem.
- **`decode`** — dedicated/ciphered channels (SDCCH, TCH) from the SDR or a cfile, with optional
  A5 decryption given the session key Kc.
- **`inspect`** — summarise a capture file without an SDR; **`check`** — host/SDR preflight.
- **`--disclaimer`** / `cellcap disclaimer` — legal/ethical notice.
- Documented README with screenshots and per-mode guides; `tools/build-ltesniffer.sh` and
  `tools/build-5gsniffer.sh` for the out-of-tree LTE/5G tooling.

### Notes
- cellcap remains **receive-only** — it never transmits. See the Disclaimer.
- Live LTE, UHD, and the control panel's live-capture path are built and unit-tested; full
  on-air validation with a USRP B210 is pending that hardware.

## [0.1.0] — 2026-11-26

- Initial release: passive GSM broadcast/control-channel capture to pcapng (`scan`, `run`),
  a live dashboard (`run --interactive`), pcapng rotation, and the systemd service.
