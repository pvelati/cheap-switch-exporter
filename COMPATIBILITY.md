# Compatibility

What works with what: the verified devices and the firmware versions they were
tested on, plus the metrics each firmware family publishes.

## Devices

| Manufacturer | Model | Family | Firmware version | Status | Contributor |
|--------------|-------|--------|------------------|--------|-------------|
| Ampcom | WAMJHJ-8125MNG | `html` | not recorded | Verified | @askainet |
| Horaco | ZX-SWTGW215AS | `html` | not recorded | Verified | @askainet |
| Horaco | ZX-SWTGW218AS | `html` | not recorded | Verified | @pvelati |
| Horaco | HC-SWTGW218AS | `html` | not recorded | Verified | @arthurbarton |
| Horaco | HC-SWTGW124AS | `html` | not recorded | Verified | @arthurbarton |
| KeepLink | KP-9000-9XHPML-X | `html` | June 7, 2025 build | Verified | @jfallot and @adamchabin |
| Lianguo | ZX-SWTGW215AS | `html` | not recorded | Verified | @madworx |
| Sodola | SL-SWTG124AS | `html` | not recorded | Verified | @dennyreiter |
| Goodtop | ZX310S-8T2XS | `json` | not recorded | Untested | @jauling |
| UGREEN | CM933 (65956) | `reasy` | 1.1.59.4319 | Verified | @AdaptiveThinking |

`not recorded` means the contributor never wrote down the version. Checking your
switch's web UI (login or status page) and opening a one-line PR is a good first
contribution.

## Metrics per firmware family

| Metric | `html` | `json` | `reasy` |
|--------|:------:|:------:|:-------:|
| `port_state` | ✓ | ✓ | — |
| `port_link_status` | ✓ | ✓ | ✓ |
| `port_link_speed_mbps` | — | ✓ | ✓ |
| `port_tx_good_pkt` / `port_rx_good_pkt` | ✓ | ✓ | — |
| `port_tx_bad_pkt` / `port_rx_bad_pkt` | ✓ | ✓ | ✓ |
| `port_tx_bytes` / `port_rx_bytes` | layout¹ | ✓ | ✓ |
| PoE metrics (`poe: true`) | ✓ | ✗ | ✗ |
| STP metrics (`stp: true`) | ✓ | ✗ | ✗ |

✓ published when the device reports it · — not published by this family · ✗ not
supported at all (refused at startup if enabled in the config).

¹ `html` devices must serve either the nine-column statistics table (the classic
seven columns plus `TxBytes` and `RxBytes`) or the seven-column HC-SWTGW218AS
layout with good-packet and byte columns.

Why the gaps exist:

- **`html`** never exposes the negotiated speed, so there is nothing to publish.
- **`reasy`** reports no administrative port state (only link state), and its
  packet counters are labelled "Sent"/"Received" without stating whether errored
  frames are excluded — publishing them as `*_good_pkt` would be a guess.
- **`json`/`reasy`** have no PoE or STP endpoint; enabling either is refused at
  startup rather than failing every scrape.

For endpoints and credential schemes per family, see
[Firmware families](README.md#firmware-families) in the README.

## Updating this file

When a device is added or a firmware version is confirmed, update the table in
this file **and** the compact list in the
[README](README.md#supported-devices). Both are documentation, so a plain edit
and a PR are enough — `make check` will not catch a missing row.
