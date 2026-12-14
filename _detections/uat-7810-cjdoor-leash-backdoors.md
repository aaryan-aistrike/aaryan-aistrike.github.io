---
title: "UAT-7810 - CJDoor and the LEASH Backdoor Family Target Edge Routers for ORB Infrastructure (Threat Brief)"
layout: default
---

## Overview

Cisco Talos tracks **UAT-7810** as a China-nexus actor that builds and expands **LapDogs**, an Operational Relay Box (ORB) network of compromised edge routers first disclosed by SecurityScorecard in June 2025. Rather than running espionage campaigns directly against end victims, UAT-7810 compromises internet-exposed consumer/SMB networking gear and makes the resulting proxy mesh available to other China-nexus operators, including UAT-5918. Its primary entry vector is exploitation of known Ruckus wireless router vulnerabilities (CVE-2020-22653, CVE-2020-22658, CVE-2023-25717), with more recent expansion to ASUS AiCloud-enabled routers.

Talos documented the group's custom "LEASH" malware family in a July 2026 report: SHORTLEASH (the original backdoor), **LONGLEASH** (an expanded new version), **DOGLEASH** (a Linux backdoor), and **JARLEASH** (a Java-based administration tool), alongside a LEASHTEST binary indicating ongoing development for MIPS-based embedded platforms. On 2026-12-04, Japan's JPCERT/CC disclosed a previously undocumented backdoor, **CJDoor**, discovered sitting in open directories on two malware-distribution servers linked to UAT-7810. CJDoor is built on the open-source cjdns mesh-networking suite and, unusually, does not beacon out to a C2 server - it listens on a random UDP port and only joins the attacker's mesh once the operator initiates peering from the other end. The analyzed sample was a 64-bit MIPS ELF binary, consistent with router/embedded-device targeting, and a second known Linux backdoor, Rekoobe, was found on the same servers.

## Why this matters for detection

Most backdoor detection logic assumes the implant initiates outbound contact to a C2 address - that's the signal most network and EDR tooling is tuned to catch. CJDoor inverts that model: it sits passively, listening on a UDP port, and the attacker comes to it. A device running CJDoor generates almost no outbound network signal until the operator actively peers with it, which means detection has to shift toward identifying the *presence* of mesh-networking behavior on devices that have no legitimate reason to run it, rather than waiting for a beacon. Separately, because UAT-7810's whole business model is proxy infrastructure built from exploited consumer/SMB routers, any organization running an unpatched Ruckus or ASUS AiCloud device is a potential ORB node regardless of whether it holds anything of intelligence value - exposure is defined by unpatched firmware, not by target selection.

## Detection Guidance

```yaml
title: Edge Router Running Unexpected cjdns Mesh-Networking Traffic or LONGLEASH Beacon Signature
status: experimental
description: >-
  Detects inbound/outbound UDP traffic consistent with cjdns mesh-networking
  peering on a router or embedded Linux/MIPS device that has no legitimate
  business reason to run mesh-networking software (CJDoor backdoor, UAT-7810),
  or outbound HTTP traffic carrying the LONGLEASH backdoor's identifying
  Chrome user-agent string from a device class that should not be making
  browser-like requests.
references:
  - https://blog.talosintelligence.com/uat-7810/
  - https://thehackernews.com/2026/07/china-linked-uat-7810-expands-orb.html
  - https://cyberpress.org/cjdoor-backdoor-targets-linux/
  - https://www.securityweek.com/china-linked-apt-expands-arsenal-with-new-leash-backdoors/
author: Aryan
date: 2026-12-14
tags:
  - attack.initial_access
  - attack.t1190
  - attack.command_and_control
  - attack.t1572
  - attack.persistence
  - attack.t1584.008
logsource:
  category: network
  product: other
  definition: 'Requires firewall/NetFlow visibility into traffic to and from router/IoT-class devices; consumer and SMB router firmware (Ruckus, ASUS AiCloud) does not produce detailed connection logs by default, so upstream gateway or ISP-edge telemetry is normally required'
detection:
  selection_unexpected_udp_peering:
    DeviceClass:
      - 'router'
      - 'iot'
      - 'embedded'
    Protocol: 'UDP'
    DestinationPort|range: [1024, 65535]
    filter_known_mesh_service: false
  selection_longleash_useragent:
    HttpUserAgent|contains: 'longleash_chrome_ua_placeholder'
  filter_known_admin_source:
    src_ip|in: known_network_admin_hosts_placeholder
  condition: (selection_unexpected_udp_peering and not filter_known_admin_source) or selection_longleash_useragent
  timeframe: 15m
  # Escalate to critical on any device also running firmware vulnerable to
  # CVE-2020-22653, CVE-2020-22658, CVE-2023-25717, or an unpatched ASUS
  # AiCloud release
falsepositives:
  - Legitimate mesh-networking or SD-WAN overlay deployments (e.g., corporate use of cjdns, Tailscale, or similar peer-to-peer VPN mesh software) on devices intentionally provisioned for it
  - Network monitoring or vulnerability-scanning tools that generate high-port UDP traffic against router management interfaces
level: high
```

## Prevention

- Patch Ruckus wireless routers against CVE-2020-22653, CVE-2020-22658, and CVE-2023-25717, and keep ASUS AiCloud-enabled routers on current firmware - these are UAT-7810's documented primary entry points.
- Treat any internet-exposed consumer or SMB router as a potential ORB relay node regardless of its own sensitivity; this actor's value proposition to other APTs comes purely from device count, not from the data on any single router.
- Monitor for mesh-networking or peer-to-peer VPN protocol signatures (cjdns and similar) originating from router/IoT device classes that were not provisioned to run that software, since CJDoor's listen-only design means it produces little outbound signal until an operator actively peers with it.
- Where feasible, disable remote/WAN-facing management interfaces on edge routers entirely and restrict administration to a trusted LAN segment - the group's exploitation path depends on the management interface being reachable from the internet.

*See also: [UAT-7810 - China-Nexus ORB Network Operator Behind the LapDogs Infrastructure and LEASH Backdoor Family](/actors/uat-7810/) for the actor's broader behavioral pattern.*
