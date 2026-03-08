# Acer RGB HID Protocol From PCAP Only

This note is intentionally limited to what can be seen directly in these text
exports:

- `pcap/usb_poweron_a_lot_test_poweroff.txt`
- `pcap/usb_light_on_off_static_0308.txt`

It does not use HLIL, reverse engineering of the Windows DLL, or replay
observation notes.

The goal is to document the wire format and recurring packet families that are
visible in the captures.

## Scope

The captures include several HID devices. The RGB-relevant ones are:

- `0x0d62:0xa21a` `InfiniteRing`
- `0x0d62:0xa01a` `Cover Logo`
- `0x05af:0x867a` `Keyboard`

Device addresses change between captures, so the stable identifier is
`vid:pid:interface`, not USB address.

## Device Mapping Seen In The Captures

### `usb_light_on_off_static_0308.txt`

- address `2` -> `0x0d62:0xa21a`, interface `0`, endpoint `0x06`
- address `3` -> `0x0d62:0xa01a`, interface `0`, endpoint `0x06`
- address `5` -> `0x05af:0x867a`, interface `3`, endpoint `0x04`

### `usb_poweron_a_lot_test_poweroff.txt`

- address `3` -> `0x0d62:0xa21a`, interface `0`, endpoint `0x06`
- address `4` -> `0x0d62:0xa01a`, interface `0`, endpoint `0x06`
- address `2` -> `0x05af:0x867a`, interface `3`, endpoint `0x04`

## Traffic Types

Three host-to-device forms appear in the captures:

- 64-byte `output` reports on endpoint `0x06` for `InfiniteRing` and
  `Cover Logo`
- 64-byte `output` reports on endpoint `0x04` for keyboard interface `3`
- 8-byte `feature` reports sent as `SET_REPORT` with `wValue = 0x0300`

There are also a few short `output-control` transfers using `wValue = 0x0201`,
for example payload `01 00`.

## Interface-0 RGB Packet Body

For `InfiniteRing` interface `0` and `Cover Logo` interface `0`, the most
useful recurring control packets are 8-byte feature payloads.

Observed form:

```text
b0 b1 b2 b3 b4 b5 b6 checksum
```

Across the recurring families in both captures, the last byte matches:

```text
checksum = ~(b0 + b1 + b2 + b3 + b4 + b5 + b6) & 0xff
```

Examples from the captures:

- `14 01 00 00 ae c7 00 75`
- `08 00 01 05 00 00 01 f0`
- `08 00 01 05 64 00 01 8c`
- `08 05 01 05 00 00 01 eb`

So the checksum rule is strongly supported by pcap alone.

## Initialization Output Report

Both the large power-on capture and the smaller static capture show a 64-byte
output report beginning with:

```text
41 01 00 00 00 00 ...
```

Examples:

- `usb_light_on_off_static_0308.txt`, frame `143`, `0x0d62:0xa01a`, endpoint
  `0x06`
- `usb_poweron_a_lot_test_poweroff.txt`, frames `229`, `231`, `235`

In the larger capture, this packet is sent to:

- `Cover Logo` interface `0`
- `InfiniteRing` interface `0`
- keyboard interface `3`

Practical conclusion from pcap only:

- `41 01` is an init or reset-style output packet reused across RGB devices

## Interface-0 Packet Families

The following families are visible on `InfiniteRing` interface `0` and
`Cover Logo` interface `0`.

### Family A

```text
14 01 selector x y z 00 checksum
```

Examples:

- `14 01 00 00 ae c7 00 75`
- `14 01 05 00 ae c7 00 70`
- `14 01 00 ad c7 30 00 46`
- `14 01 00 c7 2c 26 00 d1`

Observed facts:

- the third byte varies between `0x00` and `0x05`
- bytes `3..5` look like data fields because they change together across
  repeated families
- the final byte follows the checksum rule above

Pcap-only interpretation:

- likely a parameter or color packet
- `selector = 0x00` and `selector = 0x05` appear to target different logical
  sub-functions or zones on interface `0`

### Family B

```text
08 selector 01 05 value 00 01 checksum
```

Examples:

- `08 00 01 05 00 00 01 f0`
- `08 00 01 05 19 00 01 d7`
- `08 00 01 05 64 00 01 8c`
- `08 05 01 05 00 00 01 eb`

Observed facts:

- the packet is common in both captures
- the second byte varies between `0x00` and `0x05`
- the fifth byte varies between `0x00`, `0x19`, and `0x64`

Pcap-only interpretation:

- likely an apply, enable, or brightness-style packet paired with Family A

### Family C

```text
14 5d selector x y z mode checksum
```

Examples from `usb_light_on_off_static_0308.txt`:

- `14 5d 00 00 ae c7 02 17`

Observed facts:

- this appears only in the smaller static capture
- it is followed by a Family D packet below

Pcap-only interpretation:

- another parameter packet using opcode `0x5d`

### Family D

```text
08 selector 5d 05 value mode 01 checksum
```

Examples:

- `08 00 5d 05 00 00 01 94`

Observed facts:

- paired with Family C in the smaller static capture
- shares the same `selector` position as Family B

Pcap-only interpretation:

- another apply-style family associated with opcode `0x5d`

### Other Recurring Interface-0 Packets

Seen repeatedly in the larger power-on capture:

- `16 00 00 00 00 00 00 e9`
- `05 00 00 00 00 00 00 fa`
- `15 00 00 00 00 00 00 ea`

These are common on both `InfiniteRing` and `Cover Logo`, but the captures
alone do not reveal their meaning.

## Small Static Capture Sequence

The smaller capture is useful because it shows a short and readable sequence.

### `Cover Logo` interface `0`

Observed sequence:

1. output `41 01 ...`
2. feature `14 01 00 00 ae c7 00 75`
3. feature `08 00 01 05 00 00 01 f0`
4. feature `14 5d 00 00 ae c7 02 17`
5. feature `08 00 5d 05 00 00 01 94`
6. repeated `14 01 00 00 ae c7 00 75`
7. repeated `08 00 01 05 00 00 01 f0`
8. later `08 00 01 05 64 00 01 8c`

Pcap-only conclusion:

- `41 01` init is followed by a short feature-report program
- `14 01 ...` and `08 00 01 ...` form a pair
- `14 5d ...` and `08 00 5d ...` form a second pair

### `InfiniteRing` interface `0`

Only a very small amount of host-to-device traffic appears in this capture:

- output-control payload `01 00` at frame `38`
- output-control payload `01 00` at frame `344`

From pcap only, the function of `01 00` is unknown.

## Large Power-On Capture: Early Interface-0 Sequence

Around frames `229` to `259` in
`usb_poweron_a_lot_test_poweroff.txt`, the host sends:

- `Cover Logo` output `41 01 ...`
- keyboard output `41 01 ...`
- `InfiniteRing` output `41 01 ...`
- `Cover Logo` feature `14 01 00 00 ae c7 00 75`
- `Cover Logo` feature `14 01 05 00 ae c7 00 70`
- `InfiniteRing` feature `14 01 00 00 ae c7 00 75`
- keyboard feature `b1 00 00 00 00 00 00 4e`
- `Cover Logo` feature `08 05 01 05 00 00 01 eb`
- `InfiniteRing` feature `08 00 01 05 00 00 01 f0`
- keyboard feature `08 02 00 00 00 00 00 f5`
- `Cover Logo` feature `08 00 01 05 00 00 01 f0`
- keyboard feature `08 02 01 0a 00 00 00 ea`
- keyboard feature `14 00 00 00 ae c7 00 76`

Pcap-only conclusion:

- the `selector` byte distinguishes at least two interface-0 targets on
  `Cover Logo`: `0x00` and `0x05`
- the same `14 01 00 ...` packet appears on both `InfiniteRing` and
  `Cover Logo`
- keyboard uses a different 8-byte feature family on interface `3`

## Keyboard Interface-3 Families

The keyboard's RGB-relevant traffic is concentrated on interface `3` and
endpoint `0x04`.

Most common host-to-device packets:

- output `64` bytes of all zeroes
- feature `12 00 00 08 00 00 00 e5`
- feature `08 02 b3 05 32 08 01 02`
- feature `08 02 b3 05 32 08 09 fa`
- feature `88 00 00 00 00 00 00 77`
- feature `b1 00 00 00 00 00 00 4e`
- feature `08 02 00 00 00 00 00 f5`
- feature `08 02 01 0a 00 00 00 ea`
- feature `14 00 00 00 ae c7 00 76`

The 64-byte endpoint `0x04` payloads look like raw matrix or frame data, but
the captures alone are not enough to decode the layout.

## What PCAP Alone Supports Well

The captures are strong enough to support these statements:

- `41 01 ...` is a shared 64-byte init-like output report
- interface-0 RGB control uses 8-byte feature payloads with a one-byte
  complement checksum
- `14 01 ...` and `08 .. 01 05 ...` are paired families
- `14 5d ...` and `08 .. 5d 05 ...` are another paired family
- `selector` is at byte `1` of the `08` packets and byte `2` of the `14`
  packets
- `selector = 0x00` and `selector = 0x05` are both used on `Cover Logo`
- keyboard traffic is materially different and mostly uses interface `3`

## What PCAP Alone Does Not Fully Explain

The captures do not, by themselves, fully decode:

- the exact human meaning of each selector value
- whether bytes `3..5` in Family A are RGB or another parameter block
- the meaning of opcodes `0x05`, `0x15`, and `0x16`
- the keyboard endpoint `0x04` matrix layout
- the exact function of short output-control payload `01 00`

So this note should be treated as a pcap-level wire description, not a complete
semantic protocol specification.
