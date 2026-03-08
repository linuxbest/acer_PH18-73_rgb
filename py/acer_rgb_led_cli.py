#!/usr/bin/env python3
from __future__ import annotations

import argparse
import dataclasses
import fcntl
import os
import sys
import time
from pathlib import Path


IOC_NRBITS = 8
IOC_TYPEBITS = 8
IOC_SIZEBITS = 14
IOC_DIRBITS = 2

IOC_NRSHIFT = 0
IOC_TYPESHIFT = IOC_NRSHIFT + IOC_NRBITS
IOC_SIZESHIFT = IOC_TYPESHIFT + IOC_TYPEBITS
IOC_DIRSHIFT = IOC_SIZESHIFT + IOC_SIZEBITS

IOC_WRITE = 1
IOC_READ = 2

DEFAULT_STATIC_BRIGHTNESS = 0x19
DEFAULT_REPORT_DELAY = 0.03
DEFAULT_INIT_PREFIX = bytes([0x41, 0x01])


def _ioc(direction: int, type_: int, number: int, size: int) -> int:
    return (
        (direction << IOC_DIRSHIFT)
        | (type_ << IOC_TYPESHIFT)
        | (number << IOC_NRSHIFT)
        | (size << IOC_SIZESHIFT)
    )


def hidiocsfeature(length: int) -> int:
    return _ioc(IOC_WRITE | IOC_READ, ord("H"), 0x06, length)


@dataclasses.dataclass(frozen=True)
class HidrawInfo:
    node: str
    vid: int | None
    pid: int | None
    interface: int | None
    manufacturer: str | None
    product: str | None
    hid_name: str | None

    @property
    def label(self) -> str:
        parts = [self.node]
        if self.vid is not None and self.pid is not None:
            parts.append(f"vid=0x{self.vid:04x}")
            parts.append(f"pid=0x{self.pid:04x}")
        if self.interface is not None:
            parts.append(f"if={self.interface}")
        if self.product:
            parts.append(self.product)
        elif self.hid_name:
            parts.append(self.hid_name)
        return " ".join(parts)


@dataclasses.dataclass(frozen=True)
class Packet:
    kind: str
    target: str
    payload: bytes
    note: str


def read_first_existing(base: Path, names: list[str]) -> str | None:
    for name in names:
        candidate = base / name
        if not candidate.exists():
            continue
        try:
            value = candidate.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if value:
            return value
    return None


def collect_hidraw_info() -> list[HidrawInfo]:
    devices: list[HidrawInfo] = []
    for class_path in sorted(Path("/sys/class/hidraw").glob("hidraw*")):
        device_path = (class_path / "device").resolve()
        vid: int | None = None
        pid: int | None = None
        interface: int | None = None
        manufacturer: str | None = None
        product: str | None = None
        hid_name: str | None = None

        for parent in [device_path, *device_path.parents]:
            if vid is None and (parent / "idVendor").exists():
                try:
                    vid = int((parent / "idVendor").read_text().strip(), 16)
                except (OSError, ValueError):
                    pass
            if pid is None and (parent / "idProduct").exists():
                try:
                    pid = int((parent / "idProduct").read_text().strip(), 16)
                except (OSError, ValueError):
                    pass
            if interface is None and (parent / "bInterfaceNumber").exists():
                try:
                    interface = int((parent / "bInterfaceNumber").read_text().strip(), 16)
                except (OSError, ValueError):
                    pass
            if manufacturer is None:
                manufacturer = read_first_existing(parent, ["manufacturer"])
            if product is None:
                product = read_first_existing(parent, ["product"])
            if hid_name is None and (parent / "uevent").exists():
                try:
                    for line in (parent / "uevent").read_text(encoding="utf-8", errors="replace").splitlines():
                        if line.startswith("HID_NAME="):
                            hid_name = line.partition("=")[2]
                            break
                except OSError:
                    pass

        devices.append(
            HidrawInfo(
                node=f"/dev/{class_path.name}",
                vid=vid,
                pid=pid,
                interface=interface,
                manufacturer=manufacturer,
                product=product,
                hid_name=hid_name,
            )
        )
    return devices


def format_hexdump(payload: bytes, *, indent: str = "    ", width: int = 16) -> str:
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


def checksum8(prefix: list[int]) -> int:
    return (~(sum(prefix) & 0xFF)) & 0xFF


def build_feature(prefix: list[int]) -> bytes:
    if len(prefix) != 7:
        raise ValueError("feature prefix must be 7 bytes before checksum")
    return bytes(prefix + [checksum8(prefix)])


def build_static_color_packet(zone_selector: int, rgb: tuple[int, int, int]) -> bytes:
    r, g, b = rgb
    return build_feature([0x14, 0x01, zone_selector, r, g, b, 0x00])


def build_static_apply_packet(zone_selector: int, brightness: int) -> bytes:
    return build_feature([0x08, zone_selector, 0x01, 0x05, brightness & 0xFF, 0x00, 0x01])


def build_off_packet(zone_selector: int) -> bytes:
    return build_feature([0x08, zone_selector, 0x01, 0x05, 0x00, 0x00, 0x01])


def build_progressbar_packet(zone_selector: int, effect: int) -> bytes:
    return build_feature([0x08, zone_selector, effect & 0xFF, 0x05, 0x64, 0x08, 0x01])


def build_logo_hard_off_packet() -> bytes:
    return build_feature([0x14, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01])


def build_zone_packets(
    *,
    zone: str,
    mode: str,
    rgb: tuple[int, int, int],
    brightness: int,
    rear_device: str,
    cover_device: str,
) -> list[Packet]:
    if not 0 <= brightness <= 0xFF:
        raise ValueError("--brightness must be in range 0..255")

    if zone == "rear":
        if mode == "static":
            return [
                Packet("feature", rear_device, build_static_color_packet(0x00, rgb), "rear color"),
                Packet("feature", rear_device, build_static_apply_packet(0x00, brightness), "rear static apply"),
            ]
        if mode == "off":
            return [Packet("feature", rear_device, build_off_packet(0x00), "rear off")]
        if mode == "progressbar":
            return [Packet("feature", rear_device, build_progressbar_packet(0x00, 0x5D), "rear progressbar")]
        if mode == "partial-blink":
            return [Packet("feature", rear_device, build_progressbar_packet(0x00, 0x5B), "rear partial blink")]

    if zone == "logo":
        if mode == "static":
            return [
                Packet("feature", cover_device, build_static_color_packet(0x00, rgb), "logo color"),
                Packet("feature", cover_device, build_static_apply_packet(0x00, brightness), "logo static apply"),
            ]
        if mode == "off":
            return [Packet("feature", cover_device, build_off_packet(0x00), "logo off")]
        if mode == "logo-hard-off":
            return [Packet("feature", cover_device, build_logo_hard_off_packet(), "logo hard off")]
        if mode == "progressbar":
            return [Packet("feature", cover_device, build_progressbar_packet(0x00, 0x03), "logo progressbar")]

    if zone == "bar":
        if mode == "static":
            return [
                Packet("feature", cover_device, build_static_color_packet(0x05, rgb), "bar color"),
                Packet("feature", cover_device, build_static_apply_packet(0x05, brightness), "bar static apply"),
            ]
        if mode == "off":
            return [Packet("feature", cover_device, build_off_packet(0x05), "bar off")]
        if mode == "progressbar":
            return [Packet("feature", cover_device, build_progressbar_packet(0x05, 0x5D), "bar progressbar")]

    raise ValueError(f"unsupported mode '{mode}' for zone '{zone}'")


def parse_rgb(raw: str) -> tuple[int, int, int]:
    text = raw.strip().lower().replace("#", "")
    if len(text) != 6:
        raise ValueError("RGB must be 6 hex chars, for example ff00aa")
    return int(text[0:2], 16), int(text[2:4], 16), int(text[4:6], 16)


def parse_byte(raw: str) -> int:
    value = int(raw, 0)
    if not 0 <= value <= 0xFF:
        raise ValueError("value must be in range 0..255")
    return value


def find_single_controller(devices: list[HidrawInfo], *, matcher: str) -> HidrawInfo | None:
    matches = find_matching_controllers(devices, matcher=matcher)
    if len(matches) == 1:
        return matches[0]
    if not matches:
        return None
    raise SystemExit(
        f"multiple interface-0 devices matched {matcher}: {', '.join(info.node for info in matches)}"
    )


def find_matching_controllers(devices: list[HidrawInfo], *, matcher: str) -> list[HidrawInfo]:
    matches: list[HidrawInfo] = []
    for info in devices:
        if info.interface != 0:
            continue
        label = " ".join(part for part in [info.product, info.hid_name] if part).lower()
        if matcher == "rear" and "infinitering" in label:
            matches.append(info)
        if matcher == "cover" and "logo" in label:
            matches.append(info)
    return matches


def resolve_controller(
    *,
    explicit_node: str | None,
    devices: list[HidrawInfo],
    matcher: str,
    label: str,
) -> HidrawInfo:
    if explicit_node:
        for info in devices:
            if info.node == explicit_node:
                return info
        raise SystemExit(f"{label} device not found: {explicit_node}")
    auto = find_single_controller(devices, matcher=matcher)
    if auto is None:
        raise SystemExit(f"unable to auto-detect {label}; use the override flag")
    return auto


def write_output_report(node: str, payload: bytes) -> None:
    with open(node, "r+b", buffering=0) as handle:
        os.write(handle.fileno(), payload)


def write_feature_report(node: str, payload: bytes) -> None:
    buffer = bytearray(payload)
    with open(node, "r+b", buffering=0) as handle:
        fcntl.ioctl(handle.fileno(), hidiocsfeature(len(buffer)), buffer, True)


def build_init_payload() -> bytes:
    payload = bytearray(64)
    payload[0:2] = DEFAULT_INIT_PREFIX
    return bytes(payload)


def print_packet(packet: Packet) -> None:
    print(f"{packet.target} {packet.kind} {packet.note}")
    print(format_hexdump(packet.payload))


def maybe_init(node: str, *, dry_run: bool) -> None:
    init_payload = build_init_payload()
    print(f"{node} output init")
    print(format_hexdump(init_payload))
    if not dry_run:
        write_output_report(node, init_payload)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Control Acer rear/logo/bar LEDs using capture-derived HID packets."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("list", help="list detected hidraw controllers and zone mapping")

    apply_parser = subparsers.add_parser("apply", help="apply a capture-derived LED mode")
    apply_parser.add_argument("zone", choices=["rear", "logo", "bar", "all"])
    apply_parser.add_argument(
        "mode",
        choices=["off", "static", "progressbar", "partial-blink", "logo-hard-off"],
        help="mode to apply",
    )
    apply_parser.add_argument(
        "--color",
        default="ff0000",
        help="RGB color for static mode, for example ff00aa",
    )
    apply_parser.add_argument(
        "--brightness",
        type=parse_byte,
        default=DEFAULT_STATIC_BRIGHTNESS,
        help=f"brightness byte for static mode, default 0x{DEFAULT_STATIC_BRIGHTNESS:02x}",
    )
    apply_parser.add_argument(
        "--report-delay",
        type=float,
        default=DEFAULT_REPORT_DELAY,
        help=f"seconds to wait between packets, default {DEFAULT_REPORT_DELAY}",
    )
    apply_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the packets without sending them",
    )
    apply_parser.add_argument(
        "--no-init",
        action="store_true",
        help="skip the 64-byte 41 01 init output report",
    )
    apply_parser.add_argument(
        "--rear-device",
        help="override the autodetected InfiniteRing interface-0 hidraw node",
    )
    apply_parser.add_argument(
        "--cover-device",
        help="override the autodetected Cover Logo interface-0 hidraw node",
    )
    return parser.parse_args(argv)


def print_devices(devices: list[HidrawInfo]) -> None:
    print("Detected hidraw devices:")
    for info in devices:
        print(f"  {info.label}")


def print_zone_mapping(rear: HidrawInfo | None, cover: HidrawInfo | None) -> None:
    print("Zone mapping:")
    if rear is None:
        print("  rear -> not found")
    else:
        print(f"  rear -> {rear.label}")
    if cover is None:
        print("  logo -> not found")
        print("  bar  -> not found")
    else:
        print(f"  logo -> {cover.label}")
        print(f"  bar  -> {cover.label}")


def print_controller_candidates(devices: list[HidrawInfo]) -> None:
    rear_matches = find_matching_controllers(devices, matcher="rear")
    cover_matches = find_matching_controllers(devices, matcher="cover")
    if rear_matches:
        print("Rear controller candidates:")
        for info in rear_matches:
            print(f"  {info.label}")
    if cover_matches:
        print("Cover controller candidates:")
        for info in cover_matches:
            print(f"  {info.label}")


def expand_zones(zone: str, mode: str) -> list[str]:
    if zone != "all":
        return [zone]
    if mode == "partial-blink":
        raise SystemExit("'all' is not supported with partial-blink; use zone 'rear'")
    if mode == "logo-hard-off":
        raise SystemExit("'all' is not supported with logo-hard-off; use zone 'logo'")
    return ["rear", "logo", "bar"]


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    devices = collect_hidraw_info()
    rear_matches = find_matching_controllers(devices, matcher="rear")
    cover_matches = find_matching_controllers(devices, matcher="cover")
    rear_auto = rear_matches[0] if len(rear_matches) == 1 else None
    cover_auto = cover_matches[0] if len(cover_matches) == 1 else None

    if args.command == "list":
        print_devices(devices)
        print_zone_mapping(rear_auto, cover_auto)
        print_controller_candidates(devices)
        return 0

    rgb = (0xFF, 0x00, 0x00)
    if args.mode == "static":
        try:
            rgb = parse_rgb(args.color)
        except ValueError as exc:
            raise SystemExit(f"invalid --color: {exc}") from exc

    zones = expand_zones(args.zone, args.mode)
    rear_controller: HidrawInfo | None = None
    cover_controller: HidrawInfo | None = None
    if "rear" in zones:
        rear_controller = resolve_controller(
            explicit_node=args.rear_device,
            devices=devices,
            matcher="rear",
            label="rear controller",
        )
    if any(zone in {"logo", "bar"} for zone in zones):
        cover_controller = resolve_controller(
            explicit_node=args.cover_device,
            devices=devices,
            matcher="cover",
            label="cover controller",
        )

    packets: list[Packet] = []
    try:
        for zone in zones:
            packets.extend(
                build_zone_packets(
                    zone=zone,
                    mode=args.mode,
                    rgb=rgb,
                    brightness=args.brightness,
                    rear_device="" if rear_controller is None else rear_controller.node,
                    cover_device="" if cover_controller is None else cover_controller.node,
                )
            )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc

    init_targets: list[str] = []
    if not args.no_init:
        for packet in packets:
            if packet.target not in init_targets:
                init_targets.append(packet.target)

    for target in init_targets:
        maybe_init(target, dry_run=args.dry_run)
        if args.report_delay > 0:
            time.sleep(args.report_delay)

    for packet in packets:
        print_packet(packet)
        if not args.dry_run:
            try:
                if packet.kind == "feature":
                    write_feature_report(packet.target, packet.payload)
                else:
                    write_output_report(packet.target, packet.payload)
            except PermissionError as exc:
                raise SystemExit(f"permission denied for {packet.target}: {exc}") from exc
            except OSError as exc:
                raise SystemExit(f"failed to write {packet.target}: {exc}") from exc
        if args.report_delay > 0:
            time.sleep(args.report_delay)

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
