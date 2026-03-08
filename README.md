# acer_PH18-73_rgb

Linux-side reverse-engineering notes and HID tooling for the RGB lighting found on an Acer PH18-73 class machine.

This repository currently focuses on three lighting zones exposed as HID devices:

- rear ring (`InfiniteRing`)
- lid logo (`Cover Logo`)
- rear light bar (`Cover Logo`, selector `0x05`)

The control packets in this repo are derived from USB captures and replay experiments. This is useful if you want a small, dependency-free way to inspect the devices and drive a few known lighting modes from Linux.

## Status

This is an experimental project, not a polished end-user utility.

- Linux only
- Python standard library only
- packet formats are capture-derived, not vendor-documented
- device autodetection is based on the HID product names currently seen in `/sys/class/hidraw`

## Repository Layout

- `py/acer_rgb_led_cli.py`  
  Main CLI for listing controllers and applying known LED modes.
- `pcap/pcap_only_protocol.md`  
  Notes about the observed HID packet families, limited to what is visible in packet captures.
- `pcap/replay_hid_capture.py`  
  Helper for parsing Wireshark plain-text exports and replaying selected HID packets.
- `pcap/*.pcapng`  
  Raw USB captures used during reverse engineering.
- `pcap/replay_behavior_*.jsonl`  
  Behavior logs recorded during replay experiments.

## Requirements

- Linux with `hidraw` support
- Python 3.10 or newer
- permission to open and write `/dev/hidraw*` nodes

In practice you will usually run the write commands with `sudo` unless your udev rules already grant access.

## Quick Start

List currently detected HID controllers:

```bash
python3 py/acer_rgb_led_cli.py list
```

Preview the packets for a static red rear ring without sending anything:

```bash
python3 py/acer_rgb_led_cli.py apply rear static --color ff0000 --dry-run
```

Set all known zones to a static cyan color:

```bash
sudo python3 py/acer_rgb_led_cli.py apply all static --color 00c8ff --brightness 0x19
```

Turn the lid logo off:

```bash
sudo python3 py/acer_rgb_led_cli.py apply logo off
```

Enable a capture-derived progressbar effect:

```bash
sudo python3 py/acer_rgb_led_cli.py apply rear progressbar
sudo python3 py/acer_rgb_led_cli.py apply bar progressbar
```

## Supported Zones And Modes

Zones:

- `rear`
- `logo`
- `bar`
- `all`

Modes:

- `static`
- `off`
- `progressbar`
- `partial-blink` for `rear` only
- `logo-hard-off` for `logo` only

`all` is supported for `static`, `off`, and `progressbar`.

## How The CLI Works

`py/acer_rgb_led_cli.py` does two things:

1. It discovers likely RGB HID controllers by walking `/sys/class/hidraw`.
2. It sends a 64-byte init output report followed by one or more 8-byte HID feature reports.

Autodetection currently looks for:

- a rear controller whose product label contains `InfiniteRing`
- a cover controller whose label contains `Logo`

If autodetection is wrong on your machine, you can override the nodes manually:

```bash
sudo python3 py/acer_rgb_led_cli.py apply rear static \
  --rear-device /dev/hidraw4 \
  --color ff6600
```

Useful flags:

- `--dry-run` prints the packets without sending them
- `--no-init` skips the `41 01 ...` initialization output report
- `--report-delay` adds spacing between writes
- `--cover-device` and `--rear-device` bypass autodetection

## Capture Analysis Workflow

The replay helper works on a Wireshark plain-text export, not directly on `.pcapng`.

Typical workflow:

1. Open a `.pcapng` file in Wireshark.
2. Export it as plain text.
3. Feed that text file to `pcap/replay_hid_capture.py`.

Example:

```bash
python3 pcap/replay_hid_capture.py --capture capture.txt --profile acer-rgb --show 20
```

Replay selected packets to a specific device:

```bash
sudo python3 pcap/replay_hid_capture.py \
  --capture capture.txt \
  --profile acer-rgb \
  --device /dev/hidraw4 \
  --send
```

The behavior JSONL files in `pcap/` are logs from that replay workflow.

## What Is Currently Understood

From the captures in this repo:

- interface-0 RGB programming uses 8-byte feature reports
- the last byte is a checksum: `~sum(bytes[0:7]) & 0xff`
- a 64-byte output report starting with `41 01` appears to initialize or reset the RGB interfaces
- selectors `0x00` and `0x05` appear to address different zones or subfunctions on the cover controller

More detail is documented in `pcap/pcap_only_protocol.md`.

## Safety / Limitations

- These commands write directly to HID devices.
- Lighting behavior may differ across BIOS versions, firmware versions, or nearby laptop models.
- Some packets were inferred from captures and may not be fully understood.
- No warranty is implied; use this on your own hardware and test with `--dry-run` first.

## License

Licensed under the MIT License. See `LICENSE`.
