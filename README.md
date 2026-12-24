# Layer2Discovery

A simple and lightweight Windows listener for CDP and LLDP packets. Plug into a wall port, run it, and it shows what the switch on the other end says about itself: its name, the port you are on, VLANs, PoE, management address and more.

# Requirements

Npcap needs to be installed. It can be downloaded from https://npcap.com/#download. If you have Wireshark installed it is already present on your system. Check the Npcap licence if you plan to install it on many machines.

Administrator rights are not needed with a default Npcap install (they are if Npcap was installed with "Restrict Npcap driver's access to Administrators only").

# Usage

Download the exe from the Releases page and run it.

```
PS > .\Layer2Discovery.exe
Listening on Ethernet - Realtek Gaming 2.5GbE Family Controller [connected, 1 Gbps]
LLDP is usually sent every 30 seconds and CDP every 60 seconds. Press Enter to stop.
```

If exactly one wired Ethernet adapter is connected it is used automatically. Otherwise you are shown a list and asked to pick one:

```
Adapters:
 1) Ethernet - Realtek Gaming 2.5GbE Family Controller [connected, 1 Gbps]
 2) Ethernet 2 - Intel(R) Ethernet Connection I219-LM [not connected]

Adapter to listen on (1-2, or Enter to quit):
```

Only wired Ethernet adapters are listed. Wi-Fi, Bluetooth, VPN, Hyper-V and other virtual adapters are hidden unless you add `--all`.

## Options

| Option | Meaning |
| --- | --- |
| `-i`, `--interface <n\|name>` | Adapter to listen on: its number from `--list`, or part of its name (`-i "Ethernet 2"`). |
| `-l`, `--list` | List the adapters and exit. |
| `-a`, `--all` | Include Wi-Fi, virtual and other non-Ethernet adapters. |
| `-1`, `--once` | Exit as soon as one neighbour has been shown. |
| `-t`, `--timeout <seconds>` | Stop after this long. |
| `-j`, `--json` | Write one JSON object per announcement (one per line). |
| `-e`, `--every` | Show every announcement. By default a repeat of one already shown is skipped; a changed announcement is always shown. |
| `--no-filter` | Do not install a capture filter; inspect every frame instead. |
| `-r`, `--read <file>` | Decode a pcap or pcapng file instead of capturing. |
| `-h`, `--help` | Show help. |
| `--version` | Show the version. |

Announcements are written to standard output and everything else (prompts, status, errors) to standard error, so the output can be redirected or piped cleanly.

Exit codes: `0` success, `1` error, `2` `--timeout` expired without receiving anything.

## Examples

Identify the switch port behind a wall socket and exit, giving up after 90 seconds:

```
.\Layer2Discovery.exe --once --timeout 90
```

Log everything a port announces as JSON:

```
.\Layer2Discovery.exe -i "Ethernet 2" --json --every > neighbours.jsonl
```

Decode a capture taken elsewhere:

```
.\Layer2Discovery.exe --read capture.pcapng
```

# Example output

## LLDP

```
[2026-03-04 09:30:15] LLDP from aa:bb:cc:00:00:01 on Ethernet
  Chassis ID               : aa:bb:cc:00:00:01 (MAC address)
  Port ID                  : Gi1/0/14 (interface name)
  Time To Live             : 120 s
  Port Description         : Level 2 east wall 14
  System Name              : sw-access-07.example.net
  System Description       : Aruba JL256A 2930F-48G-PoE+-4SFP+ Switch, revision WC.16.11.0004
                             ROM WC.16.01.0010
  System Capabilities      : Bridge, Router
  Enabled Capabilities     : Bridge
  Management Address       : 10.20.30.40 (ifIndex 14)
  Port VLAN ID             : 20
  VLAN Name                : 20: DATA
  VLAN Name                : 100: VOICE
  Link Aggregation (802.1) : capable, not enabled
  Auto-negotiation         : supported, enabled
  Advertised Modes         : 10BASE-T, 10BASE-T FD, 100BASE-TX, 100BASE-TX FD, 1000BASE-T FD
  Operational MAU Type     : 1000BaseTFD - Four-pair Category 5 UTP, full duplex mode
  Power via MDI            : PSE, power supported, enabled, pair selection controllable, signal pairs, class 4
  PoE Type                 : Type 2 PSE, power source primary, priority low
  PoE PD Requested         : 25.5 W
  PoE PSE Allocated        : 15.4 W
  Maximum Frame Size       : 1522
  MED Capabilities         : LLDP-MED capabilities, network policy, location identification, extended power via MDI (PSE)
  MED Device Class         : Network Connectivity
  MED Network Policy       : Voice: VLAN 100 (tagged), priority 5, DSCP 46
  MED Location             : ELIN 0883001234
```

## CDP

```
[2026-03-04 09:30:41] CDP from 00:11:22:33:44:55 on Ethernet
  CDP Version           : 2
  Hold Time             : 180 s
  Device ID             : sw-core-01.example.net
  Addresses             : 10.1.2.3, 10.1.2.4
  Port ID               : GigabitEthernet1/0/24
  Capabilities          : Router, Switch, IGMP capable
  Software Version      : Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3
                          Copyright (c) 1986-2020 by Cisco Systems, Inc.
  Platform              : cisco WS-C2960X-48FPD-L
  VTP Management Domain : LAB
  Native VLAN           : 10
  Duplex                : Full
  Voice VLAN            : 200
  Power Available       : 30000 mW (30.0 W)
  Management Addresses  : 10.1.2.3
```

## JSON

One object per line. `fields` keeps the order the device sent them in, and a name can appear more than once (for example one `VLAN Name` per VLAN).

```json
{"timestamp":"2026-03-04T09:30:41.0000000+10:30","protocol":"CDP","interface":"Ethernet","sourceMac":"00:11:22:33:44:55","destinationMac":"01:00:0c:cc:cc:cc","fields":[{"name":"CDP Version","value":"2"},{"name":"Device ID","value":"sw-core-01.example.net"},{"name":"Port ID","value":"GigabitEthernet1/0/24"}]}
```

`vlanTag` is present when the frame arrived with an 802.1Q tag, `warnings` when part of the frame could not be parsed, and `thisComputer` (always `true`) when the frame was sent by the computer running the tool.

## Your own announcements

Windows sends LLDP of its own, and the capture sees outgoing frames as well as incoming ones. An announcement whose source address is the adapter you are listening on is labelled `(this computer)`:

```
[2026-03-04 09:31:02] LLDP from aa:bb:cc:00:00:02 (this computer) on Ethernet
  Chassis ID           : LAPTOP-1234 (locally assigned)
  Port ID              : aa:bb:cc:00:00:02 (MAC address)
  Time To Live         : 3601 s
```

This is what the switch learns about you. It does not count as a neighbour for `--once` or for the `--timeout` exit code.

# What is decoded

Anything not listed is still shown, as hex (or as text when it is printable), with its TLV type or OUI and subtype.

## CDP

Device ID, Addresses (IPv4 and IPv6, all of them), Port ID, Capabilities, Software Version, Platform, IP Prefixes / ODR default gateway, Protocol Hello (cluster management), VTP Management Domain, Native VLAN, Duplex, Voice VLAN reply and query, Power Consumption, MTU, Trust Bitmap, Untrusted Port CoS, System Name, System Object ID, Management Addresses, Location, External Port ID, Power Requested, Power Available, Port Unidirectional, EnergyWise (presence only), Spare Pair PoE, and the `0x1000`-range TLVs sent by HP/Aruba access points (BSSID, serial number, SSID, radio channels and modes).

## LLDP

| Group | TLVs |
| --- | --- |
| Base (802.1AB) | Chassis ID and Port ID (every subtype), Time To Live, Port Description, System Name, System Description, System and Enabled Capabilities, Management Address (IPv4, IPv6, interface number, OID) |
| IEEE 802.1 (`00-80-C2`) | Port VLAN ID, Port and Protocol VLAN ID, VLAN Name, Protocol Identity, VID Usage Digest, Management VID, Link Aggregation, Congestion Notification, ETS Configuration and Recommendation, Priority Flow Control, Application Priority. Named only: EVB, CDCP, Port Extension, Application VLAN, LRP, Congestion Isolation, Topology Recognition |
| IEEE 802.3 (`00-12-0F`) | MAC/PHY (auto-negotiation, advertised modes, operational MAU type including 2.5G/5G/10G and faster), Power via MDI (802.3af, 802.3at and 802.3bt fields), Link Aggregation, Maximum Frame Size, Energy-Efficient Ethernet, Frame Preemption. Named only: EEE Fast Wake, Power via MDI Measurements, PLCA |
| LLDP-MED (`00-12-BB`) | Capabilities and device class, Network Policy (voice VLAN, priority, DSCP), Location (coordinates, civic address, ELIN), Extended Power via MDI, Inventory (hardware, firmware and software revision, serial number, manufacturer, model, asset ID) |
| Cisco (`00-01-42`) | UPOE spare-pair PoE, ACI fabric TLVs (node role, node ID, pod, fabric name, node IP, infra VLAN, model, serial, firmware and others) |
| PROFINET (`00-0E-CF`) | Measured Delay, Port Status, Alias, MRP Port Status, Chassis MAC, PTCP Status. Named only: the rest |
| Avaya (`00-40-0D`) | Call Server, IP Phone Addresses, CNA Server, File Server, 802.1Q Framing |
| Others | Juniper serial number, Dell service tag and product IDs, IANA MUD URL, Hytec transceiver data, pre-standard DCBX (sub-TLV names). Named only: Extreme Fabric Attach, ODVA/CIP, ONOS, pre-standard 802.1Qbg |

# Building

Requires the .NET 10 SDK.

```
dotnet build
dotnet test
```

The release exe is a single native file built with Native AOT, which needs the Visual Studio "Desktop development with C++" tools:

```
dotnet publish Layer2Discovery -c Release -r win-x64
```

The solution has three projects:

- `Layer2Discovery.Core` parses frames into a list of named fields. It has no dependencies and does not capture anything, so it can be reused or tested on its own. `DiscoveryParser.Parse` is the entry point.
- `Layer2Discovery` is the command-line program: adapter selection and capture (SharpPcap), and output.
- `Layer2Discovery.Tests` has the tests, including malformed-frame and fuzz tests for the parser.

To support another protocol, add a parser to `Layer2Discovery.Core` with its own `CaptureFilter` fragment, dispatch to it from `DiscoveryParser.Parse`, and add the fragment to `DiscoveryParser.CaptureFilter`.

# Limitations

- LLDP is not forwarded by switches, so an LLDP announcement is normally from the device you are plugged into. CDP is different: a switch that does not speak CDP floods it like any other multicast, so a CDP announcement can be from a Cisco device further upstream, and its Port ID is then that device's port, not yours. Nothing in a frame says how many hops it has travelled.
- An unmanaged switch in between may pass LLDP through as well, in which case you see whatever is upstream of it.
- A neighbour only announces itself every 30 to 60 seconds, so allow a minute or so after plugging in.
- Wi-Fi adapters are hidden by default because access points do not forward LLDP. CDP flooded by a non-Cisco access point can reach Wi-Fi clients; use `--all` to listen on a Wi-Fi adapter.
- Some TLVs are named but shown as hex (listed above).
- The Dell and Juniper TLV numbers come from vendor documentation and have not been checked against real devices. Type 9 is labelled as the 802.1ABdh Manifest TLV on the same basis.
- CDP type `0x1009` is the second radio's channel on HP/Aruba access points, but Cisco IOS-XE switches send a `PID:...,VID:...,SN:...` inventory string in it. It is labelled by what it contains.
- Some devices set unexpected bits in the 802.3 advertised-modes field. The bits are reported as sent.
- Testing against real hardware has been limited to devices I have access to.
