#!/usr/bin/env python3
from __future__ import annotations

import argparse
import collections
import dataclasses
import fcntl
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, TextIO


DEFAULT_CAPTURE = "usb_poweron_a_lot_test_poweroff.txt"

FRAME_RE = re.compile(r"^Frame (\d+):")
SOURCE_RE = re.compile(r"^\s+\[Source: ([^\]]+)\]")
TIME_RE = re.compile(r"^\s+\[Time since reference or first frame: ([0-9.]+) seconds\]")
DEVICE_RE = re.compile(r"^\s+Device address: (\d+)")
ENDPOINT_RE = re.compile(r"^\s+Endpoint: 0x([0-9a-fA-F]+), Direction: (OUT|IN)")
TRANSFER_RE = re.compile(r"^\s+URB transfer type: (\S+)")
CONTROL_STAGE_RE = re.compile(r"^\s+Control transfer stage: ([^(]+)\((\d+)\)")
REQUEST_RE = re.compile(r"^\s+bRequest: ([A-Z_]+)")
WVALUE_RE = re.compile(r"^\s+wValue: 0x([0-9a-fA-F]+)")
WINDEX_RE = re.compile(r"^\s+wIndex: (\d+)")
WLENGTH_RE = re.compile(r"^\s+wLength: (\d+)")
DATA_FRAGMENT_RE = re.compile(r"^\s+Data Fragment: ([0-9a-fA-F]+)")
HID_DATA_RE = re.compile(r"^\s*HID Data: ([0-9a-fA-F]+)")
ID_VENDOR_RE = re.compile(r"^\s+idVendor: .*?\(0x([0-9a-fA-F]+)\)")
ID_PRODUCT_RE = re.compile(r"^\s+idProduct: .*?\(0x([0-9a-fA-F]+)\)")
INTERFACE_DESCRIPTOR_RE = re.compile(r"^\s*INTERFACE DESCRIPTOR \((\d+)\.\d+\):")
ENDPOINT_DESCRIPTOR_RE = re.compile(r"^\s+bEndpointAddress: 0x([0-9a-fA-F]+)\s+(IN|OUT)\s+Endpoint:")
HID_INTERFACE_CLASS_RE = re.compile(r"^\s+\[bInterfaceClass: HID \(0x03\)\]")


IOC_NRBITS = 8
IOC_TYPEBITS = 8
IOC_SIZEBITS = 14
IOC_DIRBITS = 2

IOC_NRSHIFT = 0
IOC_TYPESHIFT = IOC_NRSHIFT + IOC_NRBITS
IOC_SIZESHIFT = IOC_TYPESHIFT + IOC_TYPEBITS
IOC_DIRSHIFT = IOC_SIZESHIFT + IOC_SIZEBITS

IOC_NONE = 0
IOC_WRITE = 1
IOC_READ = 2


def _ioc(direction: int, type_: int, number: int, size: int) -> int:
    return (
        (direction << IOC_DIRSHIFT)
        | (type_ << IOC_TYPESHIFT)
        | (number << IOC_NRSHIFT)
        | (size << IOC_SIZESHIFT)
    )


def hidiocsfeature(length: int) -> int:
    return _ioc(IOC_WRITE | IOC_READ, ord("H"), 0x06, length)


@dataclasses.dataclass
class HidPacket:
    frame_number: int
    time_since_start: float | None = None
    source: str | None = None
    device_address: int | None = None
    interface_number: int | None = None
    vid: int | None = None
    pid: int | None = None
    endpoint: int | None = None
    direction: str | None = None
    transfer_type: str | None = None
    control_stage: str | None = None
    brequest: str | None = None
    wvalue: int | None = None
    windex: int | None = None
    wlength: int | None = None
    payload: bytes = b""
    payload_source: str | None = None
    is_hid: bool = False

    @property
    def kind(self) -> str:
        if self.payload_source == "hid":
            return "output"
        if self.brequest == "SET_REPORT":
            if self.wvalue is not None and (self.wvalue >> 8) == 0x03:
                return "feature"
            if self.wvalue is not None and (self.wvalue >> 8) == 0x02:
                return "output-control"
            return "control"
        return "unknown"

    @property
    def payload_hex(self) -> str:
        return self.payload.hex()

    @property
    def is_host_to_device(self) -> bool:
        return self.source == "host" and self.direction == "OUT"

    @property
    def capture_target(self) -> tuple[int, int, int] | None:
        if self.vid is None or self.pid is None or self.interface_number is None:
            return None
        return (self.vid, self.pid, self.interface_number)

    def short(self) -> str:
        pieces = [f"frame={self.frame_number}"]
        if self.time_since_start is not None:
            pieces.append(f"t={self.time_since_start:.6f}s")
        pieces.append(f"kind={self.kind}")
        if self.endpoint is not None:
            pieces.append(f"ep=0x{self.endpoint:02x}")
        if self.windex is not None:
            pieces.append(f"if={self.windex}")
        pieces.append(f"len={len(self.payload)}")
        return " ".join(pieces)

    def hexdump(self, *, indent: str = "    ", width: int = 16) -> str:
        return format_hexdump(self.payload, indent=indent, width=width)


@dataclasses.dataclass
class CapturedHidDevice:
    device_address: int
    vid: int | None = None
    pid: int | None = None
    endpoint_to_interface: dict[int, int] = dataclasses.field(default_factory=dict)

    def short(self) -> str:
        vid = f"0x{self.vid:04x}" if self.vid is not None else "unknown"
        pid = f"0x{self.pid:04x}" if self.pid is not None else "unknown"
        return f"addr={self.device_address} vid={vid} pid={pid}"


@dataclasses.dataclass
class ParsedCapture:
    packets: list[HidPacket]
    devices: dict[int, CapturedHidDevice]


@dataclasses.dataclass
class ReplayItem:
    index: int
    total: int
    target: str
    packet: HidPacket


def _get_or_create_device(
    devices: dict[int, CapturedHidDevice],
    device_address: int | None,
) -> CapturedHidDevice | None:
    if device_address is None:
        return None
    device = devices.get(device_address)
    if device is None:
        device = CapturedHidDevice(device_address=device_address)
        devices[device_address] = device
    return device


def _attach_packet_device_info(packet: HidPacket, devices: dict[int, CapturedHidDevice]) -> None:
    device = devices.get(packet.device_address) if packet.device_address is not None else None
    if device is None:
        return
    packet.vid = device.vid
    packet.pid = device.pid
    if packet.windex is not None:
        packet.interface_number = packet.windex
    elif packet.endpoint not in {None, 0x00}:
        packet.interface_number = device.endpoint_to_interface.get(packet.endpoint)


def load_capture(path: Path) -> ParsedCapture:
    packets: list[HidPacket] = []
    devices: dict[int, CapturedHidDevice] = {}
    current: HidPacket | None = None
    current_interface_descriptor: int | None = None

    def finish_packet() -> None:
        nonlocal current
        if current is None:
            return
        _attach_packet_device_info(current, devices)
        if current.is_host_to_device and current.payload and current.is_hid:
            packets.append(current)
        current = None

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.rstrip("\n")
            frame_match = FRAME_RE.match(line)
            if frame_match:
                finish_packet()
                current = HidPacket(frame_number=int(frame_match.group(1)))
                current_interface_descriptor = None
                continue

            if current is None:
                continue

            if match := SOURCE_RE.match(line):
                current.source = match.group(1)
                continue
            if match := TIME_RE.match(line):
                current.time_since_start = float(match.group(1))
                continue
            if match := DEVICE_RE.match(line):
                current.device_address = int(match.group(1))
                _get_or_create_device(devices, current.device_address)
                continue
            if match := ENDPOINT_RE.match(line):
                current.endpoint = int(match.group(1), 16)
                current.direction = match.group(2)
                continue
            if match := TRANSFER_RE.match(line):
                current.transfer_type = match.group(1)
                continue
            if match := CONTROL_STAGE_RE.match(line):
                current.control_stage = match.group(1).strip()
                continue
            if match := REQUEST_RE.match(line):
                current.brequest = match.group(1)
                continue
            if match := WVALUE_RE.match(line):
                current.wvalue = int(match.group(1), 16)
                continue
            if match := WINDEX_RE.match(line):
                current.windex = int(match.group(1))
                continue
            if match := WLENGTH_RE.match(line):
                current.wlength = int(match.group(1))
                continue
            if match := ID_VENDOR_RE.match(line):
                device = _get_or_create_device(devices, current.device_address)
                if device is not None:
                    device.vid = int(match.group(1), 16)
                continue
            if match := ID_PRODUCT_RE.match(line):
                device = _get_or_create_device(devices, current.device_address)
                if device is not None:
                    device.pid = int(match.group(1), 16)
                continue
            if match := INTERFACE_DESCRIPTOR_RE.match(line):
                current_interface_descriptor = int(match.group(1))
                continue
            if match := ENDPOINT_DESCRIPTOR_RE.match(line):
                device = _get_or_create_device(devices, current.device_address)
                if device is not None and current_interface_descriptor is not None:
                    endpoint = int(match.group(1), 16)
                    device.endpoint_to_interface[endpoint] = current_interface_descriptor
                continue
            if HID_INTERFACE_CLASS_RE.match(line):
                current.is_hid = True
                continue
            if match := DATA_FRAGMENT_RE.match(line):
                current.payload = bytes.fromhex(match.group(1))
                current.payload_source = "control"
                continue
            if match := HID_DATA_RE.match(line):
                current.payload = bytes.fromhex(match.group(1))
                current.payload_source = "hid"
                current.is_hid = True
                continue

    finish_packet()
    return ParsedCapture(packets=packets, devices=devices)


def parse_capture(path: Path) -> list[HidPacket]:
    return load_capture(path).packets


def matches_profile(packet: HidPacket, profile: str) -> bool:
    if profile == "all-out":
        return True
    if profile == "acer-rgb":
        if packet.kind == "feature":
            return packet.wvalue == 0x0300 and len(packet.payload) == 8
        if packet.kind == "output":
            return packet.endpoint in {0x04, 0x06} and len(packet.payload) == 64
        return False
    raise ValueError(f"unknown profile: {profile}")


def packet_key(packet: HidPacket) -> tuple[object, ...]:
    return (
        packet.kind,
        packet.endpoint,
        packet.wvalue,
        packet.windex,
        packet.payload,
    )


def filter_packets(
    packets: Iterable[HidPacket],
    *,
    profile: str,
    kinds: set[str],
    frame_start: int | None,
    frame_end: int | None,
    endpoint_filters: set[int],
    windex_filters: set[int],
    unique: bool,
    limit: int | None,
) -> list[HidPacket]:
    filtered: list[HidPacket] = []
    seen: set[tuple[object, ...]] = set()
    for packet in packets:
        if not matches_profile(packet, profile):
            continue
        if kinds and packet.kind not in kinds:
            continue
        if frame_start is not None and packet.frame_number < frame_start:
            continue
        if frame_end is not None and packet.frame_number > frame_end:
            continue
        if endpoint_filters and (packet.endpoint or -1) not in endpoint_filters:
            continue
        if windex_filters and (packet.windex if packet.windex is not None else -1) not in windex_filters:
            continue
        if unique:
            key = packet_key(packet)
            if key in seen:
                continue
            seen.add(key)
        filtered.append(packet)
        if limit is not None and len(filtered) >= limit:
            break
    return filtered


def format_hexdump(payload: bytes, *, indent: str = "", width: int = 16) -> str:
    if width <= 0:
        raise ValueError("width must be > 0")

    if not payload:
        return f"{indent}0000"

    lines: list[str] = []
    hex_width = width * 3 - 1
    for offset in range(0, len(payload), width):
        chunk = payload[offset:offset + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk).ljust(hex_width)
        ascii_part = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
        lines.append(f"{indent}{offset:04x}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines)


def print_summary(packets: list[HidPacket], *, show: int) -> None:
    print(f"selected packets: {len(packets)}")
    if not packets:
        return

    by_kind = collections.Counter(packet.kind for packet in packets)
    by_endpoint = collections.Counter(packet.endpoint for packet in packets if packet.endpoint is not None)
    by_windex = collections.Counter(packet.windex for packet in packets if packet.windex is not None)

    print("kinds:")
    for kind, count in sorted(by_kind.items()):
        print(f"  {kind:14} {count}")

    print("endpoints:")
    for endpoint, count in sorted(by_endpoint.items()):
        print(f"  0x{endpoint:02x}            {count}")

    if by_windex:
        print("interfaces:")
        for windex, count in sorted(by_windex.items()):
            print(f"  {windex:14} {count}")

    top_unique = collections.Counter(packet_key(packet) for packet in packets).most_common(show)
    if top_unique:
        first_by_key: dict[tuple[object, ...], HidPacket] = {}
        for packet in packets:
            first_by_key.setdefault(packet_key(packet), packet)
        print("top unique packets:")
        for key, count in top_unique:
            packet = first_by_key[key]
            print(f"  count={count:4} {packet.short()}")
            print(packet.hexdump(indent="    "))


def read_first_existing(base: Path, names: list[str]) -> str | None:
    for name in names:
        candidate = base / name
        if candidate.exists():
            try:
                value = candidate.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                continue
            if value:
                return value
    return None


def collect_hidraw_info() -> list[dict[str, object]]:
    devices: list[dict[str, object]] = []
    for class_path in sorted(Path("/sys/class/hidraw").glob("hidraw*")):
        dev_node = Path("/dev") / class_path.name
        device_path = (class_path / "device").resolve()
        info: dict[str, object] = {
            "node": str(dev_node),
            "sysfs": str(device_path),
            "vid": None,
            "pid": None,
            "interface": None,
            "manufacturer": None,
            "product": None,
            "hid_name": None,
        }

        for parent in [device_path, *device_path.parents]:
            if info["vid"] is None and (parent / "idVendor").exists():
                try:
                    info["vid"] = int((parent / "idVendor").read_text().strip(), 16)
                except (OSError, ValueError):
                    pass
            if info["pid"] is None and (parent / "idProduct").exists():
                try:
                    info["pid"] = int((parent / "idProduct").read_text().strip(), 16)
                except (OSError, ValueError):
                    pass
            if info["interface"] is None and (parent / "bInterfaceNumber").exists():
                try:
                    info["interface"] = int((parent / "bInterfaceNumber").read_text().strip(), 16)
                except (OSError, ValueError):
                    pass
            if info["manufacturer"] is None:
                info["manufacturer"] = read_first_existing(parent, ["manufacturer"])
            if info["product"] is None:
                info["product"] = read_first_existing(parent, ["product"])
            if info["hid_name"] is None and (parent / "uevent").exists():
                try:
                    for line in (parent / "uevent").read_text(encoding="utf-8", errors="replace").splitlines():
                        if line.startswith("HID_NAME="):
                            info["hid_name"] = line.partition("=")[2]
                            break
                except OSError:
                    pass
        devices.append(info)
    return devices


def print_hidraw_devices() -> None:
    devices = collect_hidraw_info()
    if not devices:
        print("no /dev/hidraw* devices found")
        return
    for info in devices:
        vid = info["vid"]
        pid = info["pid"]
        interface = info["interface"]
        label_parts = [str(info["node"])]
        if vid is not None and pid is not None:
            label_parts.append(f"vid=0x{vid:04x}")
            label_parts.append(f"pid=0x{pid:04x}")
        if interface is not None:
            label_parts.append(f"interface={interface}")
        if info["manufacturer"]:
            label_parts.append(f"manufacturer={info['manufacturer']}")
        if info["product"]:
            label_parts.append(f"product={info['product']}")
        elif info["hid_name"]:
            label_parts.append(f"name={info['hid_name']}")
        print(" ".join(label_parts))


def find_hidraw_matches(vid: int, pid: int, interface: int) -> list[str]:
    matches: list[str] = []
    for info in collect_hidraw_info():
        if info["vid"] != vid:
            continue
        if info["pid"] != pid:
            continue
        if info["interface"] != interface:
            continue
        matches.append(str(info["node"]))
    return matches


def resolve_hidraw_device(device: str | None, vid: int | None, pid: int | None, interface: int | None) -> str | None:
    if device:
        return device
    matches: list[str] = []
    for info in collect_hidraw_info():
        if vid is not None and info["vid"] != vid:
            continue
        if pid is not None and info["pid"] != pid:
            continue
        if interface is not None and info["interface"] != interface:
            continue
        matches.append(str(info["node"]))
    if len(matches) == 1:
        return matches[0]
    if not matches:
        return None
    raise SystemExit(
        "multiple hidraw devices matched; pass --device explicitly or tighten --vid/--pid/--interface-number"
    )


def format_capture_target(target: tuple[int, int, int] | None) -> str:
    if target is None:
        return "unmapped-capture-target"
    vid, pid, interface = target
    return f"vid=0x{vid:04x} pid=0x{pid:04x} interface={interface}"


def resolve_multi_device_targets(
    packets: list[HidPacket],
) -> tuple[dict[tuple[int, int, int], str], list[str]]:
    packet_groups = collections.Counter(packet.capture_target for packet in packets)
    target_by_capture: dict[tuple[int, int, int], str] = {}
    notices: list[str] = []

    for capture_target, count in sorted(packet_groups.items(), key=lambda item: (item[0] is None, item[0])):
        if capture_target is None:
            notices.append(f"skip {count} packets with incomplete capture device metadata")
            continue

        vid, pid, interface = capture_target
        matches = find_hidraw_matches(vid, pid, interface)
        if len(matches) == 1:
            target_by_capture[capture_target] = matches[0]
            continue
        if not matches:
            notices.append(f"skip {count} packets for {format_capture_target(capture_target)}: no matching hidraw node")
            continue
        raise SystemExit(
            f"multiple hidraw devices matched {format_capture_target(capture_target)}: {', '.join(matches)}"
        )

    return target_by_capture, notices


def send_output_report(fd: int, packet: HidPacket, prepend_zero: bool) -> None:
    payload = packet.payload
    if prepend_zero:
        payload = b"\x00" + payload
    os.write(fd, payload)


def send_feature_report(fd: int, packet: HidPacket, prepend_zero: bool) -> None:
    payload = packet.payload
    if prepend_zero:
        payload = b"\x00" + payload
    buffer = bytearray(payload)
    fcntl.ioctl(fd, hidiocsfeature(len(buffer)), buffer, True)


def send_packet(
    fd: int,
    packet: HidPacket,
    *,
    prepend_zero_feature: bool,
    prepend_zero_output: bool,
) -> None:
    if packet.kind == "feature":
        send_feature_report(fd, packet, prepend_zero_feature)
        return
    if packet.kind in {"output", "output-control"}:
        send_output_report(fd, packet, prepend_zero_output)
        return
    raise SystemExit(f"unsupported packet kind for replay: {packet.kind}")


def default_behavior_log_path() -> Path:
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Path(f"replay_behavior_{stamp}.jsonl")


def normalize_observation(observation: object) -> str | None:
    if observation is None:
        return None
    text = str(observation).strip()
    if not text:
        return None
    if text.lower() in {"q", "/q", "quit", "/quit"}:
        return None
    return text


def build_behavior_entry(
    *,
    index: int,
    total: int,
    target: str,
    packet: HidPacket,
    observation: str | None,
    behavior_prompt_action: str = "unprompted",
    observation_scope: str = "packet",
    observation_batch_id: int | None = None,
    observation_batch_index: int | None = None,
    observation_batch_size: int | None = None,
) -> dict[str, object]:
    return {
        "logged_at_utc": datetime.now(timezone.utc).isoformat(),
        "index": index,
        "total": total,
        "target": target,
        "frame_number": packet.frame_number,
        "time_since_start": packet.time_since_start,
        "device_address": packet.device_address,
        "interface_number": packet.interface_number,
        "vid": packet.vid,
        "pid": packet.pid,
        "kind": packet.kind,
        "endpoint": packet.endpoint,
        "wvalue": packet.wvalue,
        "windex": packet.windex,
        "wlength": packet.wlength,
        "payload_hex": packet.payload_hex,
        "payload_hexdump": format_hexdump(packet.payload),
        "observation": normalize_observation(observation),
        "behavior_prompt_action": behavior_prompt_action,
        "observation_scope": observation_scope,
        "observation_batch_id": observation_batch_id,
        "observation_batch_index": observation_batch_index,
        "observation_batch_size": observation_batch_size,
    }


def append_behavior_entry(log_handle: TextIO, entry: dict[str, object]) -> None:
    log_handle.write(json.dumps(entry, sort_keys=True) + "\n")
    log_handle.flush()


def prompt_replay_continue(index: int, total: int, packet: HidPacket, target: str) -> bool | None:
    print(f"[{index}/{total}] send to {target} {packet.short()}")
    print(packet.hexdump(indent="    "))
    prompt = "[Enter/y=yes, a=all, q=quit]: "
    try:
        response = input(prompt).strip().lower()
    except EOFError:
        return False
    except KeyboardInterrupt:
        print()
        return False

    if response in {"", "y", "yes"}:
        return True
    if response in {"a", "all"}:
        return None
    if response in {"q", "quit", "n", "no"}:
        return False

    print("unrecognized reply, stopping replay")
    return False


def prompt_behavior_observation(batch: list[ReplayItem]) -> tuple[str | None, bool, str]:
    first = batch[0]
    last = batch[-1]
    if len(batch) == 1:
        print(f"[{first.index}/{first.total}] observed behavior after {first.target} {first.packet.short()}")
        print(first.packet.hexdump(indent="    "))
    else:
        print(
            f"[{first.index}-{last.index}/{first.total}] observed behavior after batch of "
            f"{len(batch)} packets"
        )
        for item in batch:
            print(f"  [{item.index}/{item.total}] {item.target} {item.packet.short()}")
            print(item.packet.hexdump(indent="      "))
    prompt = "[text, Enter=none, q=quit]: "
    try:
        response = input(prompt)
    except EOFError:
        return None, False, "quit"
    except KeyboardInterrupt:
        print()
        return None, False, "quit"

    response = response.strip()
    if response.lower() in {"q", "/q", "quit", "/quit"}:
        return None, False, "quit"
    if response == "":
        return None, True, "none"
    return response, True, "noted"


def flush_behavior_batch(
    batch: list[ReplayItem],
    *,
    behavior_log_handle: TextIO | None,
    observation: str | None,
    batch_id: int,
    prompt_action: str,
) -> None:
    if behavior_log_handle is None:
        return
    scope = "packet" if len(batch) == 1 else "batch"
    normalized = normalize_observation(observation)
    for batch_index, item in enumerate(batch, start=1):
        append_behavior_entry(
            behavior_log_handle,
            build_behavior_entry(
                index=item.index,
                total=item.total,
                target=item.target,
                packet=item.packet,
                observation=normalized,
                behavior_prompt_action=prompt_action,
                observation_scope=scope,
                observation_batch_id=batch_id,
                observation_batch_index=batch_index,
                observation_batch_size=len(batch),
            ),
        )


def _payload_family(payload_hex: str | None, *, kind: str | None) -> str:
    if not payload_hex:
        return "empty"
    try:
        payload = bytes.fromhex(payload_hex)
    except ValueError:
        return str(payload_hex)
    if not payload:
        return "empty"
    if kind == "feature" and len(payload) == 8:
        pieces = [f"{byte:02x}" for byte in payload[:-1]]
        pieces.append("??")
        return " ".join(pieces)
    preview = payload[:12]
    pieces = [f"{byte:02x}" for byte in preview]
    if len(payload) > len(preview):
        pieces.append("...")
    return " ".join(pieces)


def analyze_behavior_log(path: Path, *, show: int) -> None:
    entries: list[tuple[int, dict[str, object]]] = []
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for lineno, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(entry, dict):
                raise SystemExit(f"{path}:{lineno}: expected a JSON object per line")
            entries.append((lineno, entry))

    print(f"log file: {path}")
    print(f"entries: {len(entries)}")
    if not entries:
        return

    by_kind = collections.Counter(str(entry.get("kind")) for _, entry in entries)
    by_target = collections.Counter(str(entry.get("target")) for _, entry in entries)
    observed_entries: list[tuple[int, dict[str, object], str]] = []
    ignored_observations: list[tuple[int, str]] = []
    ambiguous_exact: dict[
        tuple[object, ...],
        list[tuple[int, str]],
    ] = collections.defaultdict(list)
    family_groups: dict[
        tuple[object, ...],
        list[tuple[int, str, str]],
    ] = collections.defaultdict(list)

    for lineno, entry in entries:
        raw_observation = entry.get("observation")
        if isinstance(raw_observation, str) and raw_observation.strip().lower() in {"q", "/q", "quit", "/quit"}:
            ignored_observations.append((lineno, raw_observation.strip()))
        observation = normalize_observation(raw_observation)
        if observation is None:
            continue
        observed_entries.append((lineno, entry, observation))
        exact_key = (
            entry.get("target"),
            entry.get("kind"),
            entry.get("endpoint"),
            entry.get("windex"),
            entry.get("payload_hex"),
        )
        ambiguous_exact[exact_key].append((lineno, observation))
        family_key = (
            entry.get("target"),
            entry.get("kind"),
            _payload_family(entry.get("payload_hex"), kind=str(entry.get("kind"))),
        )
        family_groups[family_key].append((lineno, observation, str(entry.get("payload_hex"))))

    print("kinds:")
    for kind, count in sorted(by_kind.items()):
        print(f"  {kind:14} {count}")

    print("targets:")
    for target, count in sorted(by_target.items()):
        print(f"  {target:14} {count}")

    print(f"observed entries: {len(observed_entries)}")
    if ignored_observations:
        preview = ", ".join(f"line {lineno}={value}" for lineno, value in ignored_observations[:show])
        print(f"ignored control observations: {len(ignored_observations)}")
        print(f"  {preview}")

    ambiguous_rows: list[tuple[tuple[object, ...], list[tuple[int, str]]]] = []
    for key, rows in ambiguous_exact.items():
        if len({observation for _, observation in rows}) > 1:
            ambiguous_rows.append((key, rows))
    ambiguous_rows.sort(key=lambda item: (-len({observation for _, observation in item[1]}), -len(item[1]), str(item[0])))

    if ambiguous_rows:
        print("ambiguous exact packets:")
        for key, rows in ambiguous_rows[:show]:
            target, kind, endpoint, windex, payload_hex = key
            observations = collections.Counter(observation for _, observation in rows)
            line_list = ", ".join(str(lineno) for lineno, _ in rows)
            observation_text = ", ".join(f"{name} x{count}" for name, count in observations.most_common())
            print(
                f"  {target} kind={kind} ep={endpoint} if={windex} payload={payload_hex} "
                f"-> {observation_text} (lines {line_list})"
            )

    family_rows: list[tuple[tuple[object, ...], list[tuple[int, str, str]]]] = []
    for key, rows in family_groups.items():
        family_rows.append((key, rows))
    family_rows.sort(key=lambda item: (-len(item[1]), str(item[0])))

    if family_rows:
        print("likely command families:")
        for key, rows in family_rows[:show]:
            target, kind, family = key
            observations = collections.Counter(observation for _, observation, _ in rows)
            sample_payloads = list(dict.fromkeys(payload_hex for _, _, payload_hex in rows))
            observation_text = ", ".join(f"{name} x{count}" for name, count in observations.most_common())
            sample_text = ", ".join(sample_payloads[:2])
            if len(sample_payloads) > 2:
                sample_text += ", ..."
            print(
                f"  {target} kind={kind} family={family} -> {observation_text}; "
                f"samples: {sample_text}"
            )


def replay_packets(
    packets: list[HidPacket],
    *,
    device: str,
    prepend_zero_feature: bool,
    prepend_zero_output: bool,
    ask_continue: bool,
    ask_behavior: bool,
    behavior_log_handle: TextIO | None,
    behavior_batch_size: int,
    timed: bool,
    speed: float,
) -> None:
    if speed <= 0:
        raise SystemExit("--speed must be > 0")
    if behavior_batch_size <= 0:
        raise SystemExit("--behavior-batch-size must be > 0")

    with open(device, "r+b", buffering=0) as handle:
        fd = handle.fileno()
        previous_time: float | None = None
        prompt_each = ask_continue
        pending_batch: list[ReplayItem] = []
        next_batch_id = 1
        for index, packet in enumerate(packets, start=1):
            if prompt_each:
                decision = prompt_replay_continue(index, len(packets), packet, device)
                if decision is False:
                    print("replay stopped by user")
                    break
                if decision is None:
                    prompt_each = False

            if timed and previous_time is not None and packet.time_since_start is not None:
                delta = packet.time_since_start - previous_time
                if delta > 0:
                    time.sleep(delta / speed)
            previous_time = packet.time_since_start

            print(f"[{index}/{len(packets)}] {device} {packet.short()}")
            print(packet.hexdump(indent="    "))
            send_packet(
                fd,
                packet,
                prepend_zero_feature=prepend_zero_feature,
                prepend_zero_output=prepend_zero_output,
            )
            current_item = ReplayItem(index=index, total=len(packets), target=device, packet=packet)
            if ask_behavior:
                pending_batch.append(current_item)
                if len(pending_batch) >= behavior_batch_size:
                    observation, continue_after_note, prompt_action = prompt_behavior_observation(pending_batch)
                    flush_behavior_batch(
                        pending_batch,
                        behavior_log_handle=behavior_log_handle,
                        observation=observation,
                        batch_id=next_batch_id,
                        prompt_action=prompt_action,
                    )
                    next_batch_id += 1
                    pending_batch = []
                    if not continue_after_note:
                        print("replay stopped by user")
                        break
            elif behavior_log_handle is not None:
                flush_behavior_batch(
                    [current_item],
                    behavior_log_handle=behavior_log_handle,
                    observation=None,
                    batch_id=next_batch_id,
                    prompt_action="unprompted",
                )
                next_batch_id += 1

        if ask_behavior and pending_batch:
            observation, continue_after_note, prompt_action = prompt_behavior_observation(pending_batch)
            flush_behavior_batch(
                pending_batch,
                behavior_log_handle=behavior_log_handle,
                observation=observation,
                batch_id=next_batch_id,
                prompt_action=prompt_action,
            )
            if not continue_after_note:
                print("replay stopped by user")


def replay_packets_all_devices(
    packets: list[HidPacket],
    *,
    target_by_capture: dict[tuple[int, int, int], str],
    prepend_zero_feature: bool,
    prepend_zero_output: bool,
    ask_continue: bool,
    ask_behavior: bool,
    behavior_log_handle: TextIO | None,
    behavior_batch_size: int,
    timed: bool,
    speed: float,
) -> None:
    if speed <= 0:
        raise SystemExit("--speed must be > 0")
    if behavior_batch_size <= 0:
        raise SystemExit("--behavior-batch-size must be > 0")

    sendable = [packet for packet in packets if packet.capture_target in target_by_capture]
    handles: dict[str, object] = {}
    previous_time: float | None = None
    prompt_each = ask_continue
    pending_batch: list[ReplayItem] = []
    next_batch_id = 1

    try:
        for index, packet in enumerate(sendable, start=1):
            target = target_by_capture[packet.capture_target]
            if prompt_each:
                decision = prompt_replay_continue(index, len(sendable), packet, target)
                if decision is False:
                    print("replay stopped by user")
                    break
                if decision is None:
                    prompt_each = False

            if timed and previous_time is not None and packet.time_since_start is not None:
                delta = packet.time_since_start - previous_time
                if delta > 0:
                    time.sleep(delta / speed)
            previous_time = packet.time_since_start

            handle = handles.get(target)
            if handle is None:
                handle = open(target, "r+b", buffering=0)
                handles[target] = handle
            fd = handle.fileno()
            print(f"[{index}/{len(sendable)}] {target} {packet.short()}")
            print(packet.hexdump(indent="    "))
            send_packet(
                fd,
                packet,
                prepend_zero_feature=prepend_zero_feature,
                prepend_zero_output=prepend_zero_output,
            )
            current_item = ReplayItem(index=index, total=len(sendable), target=target, packet=packet)
            if ask_behavior:
                pending_batch.append(current_item)
                if len(pending_batch) >= behavior_batch_size:
                    observation, continue_after_note, prompt_action = prompt_behavior_observation(pending_batch)
                    flush_behavior_batch(
                        pending_batch,
                        behavior_log_handle=behavior_log_handle,
                        observation=observation,
                        batch_id=next_batch_id,
                        prompt_action=prompt_action,
                    )
                    next_batch_id += 1
                    pending_batch = []
                    if not continue_after_note:
                        print("replay stopped by user")
                        break
            elif behavior_log_handle is not None:
                flush_behavior_batch(
                    [current_item],
                    behavior_log_handle=behavior_log_handle,
                    observation=None,
                    batch_id=next_batch_id,
                    prompt_action="unprompted",
                )
                next_batch_id += 1
        if ask_behavior and pending_batch:
            observation, continue_after_note, prompt_action = prompt_behavior_observation(pending_batch)
            flush_behavior_batch(
                pending_batch,
                behavior_log_handle=behavior_log_handle,
                observation=observation,
                batch_id=next_batch_id,
                prompt_action=prompt_action,
            )
            if not continue_after_note:
                print("replay stopped by user")
    finally:
        for handle in handles.values():
            handle.close()


def parse_int_set(values: list[str], *, base: int = 10) -> set[int]:
    parsed: set[int] = set()
    for value in values:
        parsed.add(int(value, base))
    return parsed


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Parse and replay host-to-device HID packets from a Wireshark text export."
    )
    parser.add_argument(
        "--capture",
        default=DEFAULT_CAPTURE,
        help=f"text export to parse (default: {DEFAULT_CAPTURE})",
    )
    parser.add_argument(
        "--profile",
        choices=["acer-rgb", "all-out"],
        default="acer-rgb",
        help="packet filter profile",
    )
    parser.add_argument(
        "--kind",
        action="append",
        choices=["feature", "output", "output-control", "control"],
        help="limit to one or more packet kinds",
    )
    parser.add_argument("--frame-start", type=int, help="first frame number to include")
    parser.add_argument("--frame-end", type=int, help="last frame number to include")
    parser.add_argument(
        "--endpoint",
        action="append",
        default=[],
        help="restrict to endpoint addresses such as 0x04 or 0x06",
    )
    parser.add_argument(
        "--windex",
        action="append",
        default=[],
        help="restrict to interface numbers used in SET_REPORT packets",
    )
    parser.add_argument(
        "--unique",
        action="store_true",
        help="keep only the first occurrence of each unique payload",
    )
    parser.add_argument("--limit", type=int, help="cap the number of selected packets")
    parser.add_argument(
        "--show",
        type=int,
        default=12,
        help="number of representative unique packets to print in summary mode",
    )
    parser.add_argument(
        "--list-hidraw",
        action="store_true",
        help="list current /dev/hidraw devices and exit",
    )
    parser.add_argument(
        "--analyze-behavior-log",
        help="analyze a replay behavior JSONL log and exit",
    )
    parser.add_argument(
        "--analysis-show",
        type=int,
        default=12,
        help="number of ambiguous packets and command families to show during behavior-log analysis",
    )
    parser.add_argument("--device", help="target hidraw node, for example /dev/hidraw3")
    parser.add_argument("--vid", type=lambda s: int(s, 0), help="match hidraw device by USB VID")
    parser.add_argument("--pid", type=lambda s: int(s, 0), help="match hidraw device by USB PID")
    parser.add_argument(
        "--interface-number",
        type=int,
        help="match hidraw device by USB interface number",
    )
    parser.add_argument(
        "--send",
        action="store_true",
        help="actually replay the selected packets to the target device",
    )
    parser.add_argument(
        "--send-all-device",
        action="store_true",
        help="replay selected packets to matching hidraw nodes for each captured device/interface",
    )
    parser.add_argument(
        "--ask-continue",
        action="store_true",
        help="prompt before each packet while replaying; enter 'a' to continue without more prompts",
    )
    parser.add_argument(
        "--ask-behavior",
        action="store_true",
        help="after each sent packet, ask what behavior you observed",
    )
    parser.add_argument(
        "--behavior-batch-size",
        type=int,
        default=1,
        help="when --ask-behavior is used, ask once after this many packets and apply the note to the whole batch",
    )
    parser.add_argument(
        "--behavior-log",
        help="write sent packet metadata and observed behavior to this JSONL file",
    )
    parser.add_argument(
        "--timed",
        action="store_true",
        help="preserve the captured packet spacing while replaying",
    )
    parser.add_argument(
        "--speed",
        type=float,
        default=1.0,
        help="timing multiplier when --timed is used (default: 1.0)",
    )
    parser.add_argument(
        "--prepend-zero-feature",
        action="store_true",
        help="prepend report ID 0x00 before feature reports",
    )
    parser.add_argument(
        "--prepend-zero-output",
        action="store_true",
        help="prepend report ID 0x00 before output reports",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)

    if args.send and args.send_all_device:
        raise SystemExit("use either --send or --send-all-device, not both")
    if args.behavior_batch_size <= 0:
        raise SystemExit("--behavior-batch-size must be > 0")
    if (args.ask_behavior or args.behavior_log) and not (args.send or args.send_all_device):
        raise SystemExit("--ask-behavior and --behavior-log require --send or --send-all-device")
    if args.analyze_behavior_log and (args.send or args.send_all_device or args.list_hidraw):
        raise SystemExit("--analyze-behavior-log cannot be combined with replay or --list-hidraw")

    if args.list_hidraw:
        print_hidraw_devices()
        return 0
    if args.analyze_behavior_log:
        analyze_behavior_log(Path(args.analyze_behavior_log), show=args.analysis_show)
        return 0

    capture_path = Path(args.capture)
    if not capture_path.exists():
        raise SystemExit(f"capture file not found: {capture_path}")

    endpoint_filters = {int(value, 0) for value in args.endpoint}
    windex_filters = parse_int_set(args.windex) if args.windex else set()
    kinds = set(args.kind or [])

    parsed_capture = load_capture(capture_path)
    packets = parsed_capture.packets
    selected = filter_packets(
        packets,
        profile=args.profile,
        kinds=kinds,
        frame_start=args.frame_start,
        frame_end=args.frame_end,
        endpoint_filters=endpoint_filters,
        windex_filters=windex_filters,
        unique=args.unique,
        limit=args.limit,
    )

    if not args.send and not args.send_all_device:
        print_summary(selected, show=args.show)
        return 0

    if not selected:
        raise SystemExit("no packets selected; adjust the filters before replaying")

    behavior_log_path: Path | None = None
    if args.ask_behavior or args.behavior_log:
        behavior_log_path = Path(args.behavior_log) if args.behavior_log else default_behavior_log_path()
        behavior_log_path.parent.mkdir(parents=True, exist_ok=True)
        print(f"behavior log: {behavior_log_path}")

    if args.send_all_device:
        if args.device or args.vid is not None or args.pid is not None or args.interface_number is not None:
            raise SystemExit("--send-all-device cannot be combined with --device, --vid, --pid, or --interface-number")

        target_by_capture, notices = resolve_multi_device_targets(selected)
        for capture_target, target in sorted(target_by_capture.items()):
            print(f"map {format_capture_target(capture_target)} -> {target}")
        for notice in notices:
            print(notice)

        sendable_count = sum(1 for packet in selected if packet.capture_target in target_by_capture)
        if sendable_count == 0:
            raise SystemExit("no selected packets could be mapped to current hidraw devices")

        print(f"replaying {sendable_count} packets across {len(set(target_by_capture.values()))} hidraw devices")
        with behavior_log_path.open("a", encoding="utf-8") if behavior_log_path is not None else open(os.devnull, "w", encoding="utf-8") as behavior_log_handle:
            replay_packets_all_devices(
                selected,
                target_by_capture=target_by_capture,
                prepend_zero_feature=args.prepend_zero_feature,
                prepend_zero_output=args.prepend_zero_output,
                ask_continue=args.ask_continue,
                ask_behavior=args.ask_behavior,
                behavior_log_handle=None if behavior_log_path is None else behavior_log_handle,
                behavior_batch_size=args.behavior_batch_size,
                timed=args.timed,
                speed=args.speed,
            )
        return 0

    device = resolve_hidraw_device(args.device, args.vid, args.pid, args.interface_number)
    if device is None:
        raise SystemExit("no hidraw device matched; use --list-hidraw to inspect the current system")

    print(f"replaying {len(selected)} packets to {device}")
    with behavior_log_path.open("a", encoding="utf-8") if behavior_log_path is not None else open(os.devnull, "w", encoding="utf-8") as behavior_log_handle:
        replay_packets(
            selected,
            device=device,
            prepend_zero_feature=args.prepend_zero_feature,
            prepend_zero_output=args.prepend_zero_output,
            ask_continue=args.ask_continue,
            ask_behavior=args.ask_behavior,
            behavior_log_handle=None if behavior_log_path is None else behavior_log_handle,
            behavior_batch_size=args.behavior_batch_size,
            timed=args.timed,
            speed=args.speed,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
