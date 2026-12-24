---
title: "PLUME CASTLE - FLASHHILL Bootkit and Fileless COLDSTART Residency (Threat Brief)"
layout: default
---

## Overview

On 2026-12-10, Google's Threat Intelligence Group and Mandiant disclosed **PLUME CASTLE** (formerly UNC6851, overlapping with Microsoft's Storm-2562), a suspected PRC-nexus espionage cluster active against telecommunications and aerospace organizations in North America and Europe from July 2025 through July 2026. The group used two edge-appliance entry points - a SharePoint authentication-bypass zero-day (CVE-2026-56164), exploited roughly two months before Microsoft's patch shipped, and compromised Citrix NetScaler gateways pivoted toward internal StoreFront servers.

Its defining technical trait is **persistence that outlasts remediation**: the FLASHHILL bootkit rewrites the NetScaler bootloader to apply in-memory patches on every boot, and a trojanized `tar` binary (SMOKEHILL) silently restores FLASHHILL immediately after a firmware upgrade completes - so patching the appliance does not evict the actor. On the Windows side, the group runs COLDSTART, a memory-only .NET framework injected into the IIS worker process (`w3wp.exe`) and WinRM host process (`wsmprovhost.exe`) that never writes a functional PE file to disk, and that reads LSASS credentials directly via `OpenProcess`/`ReadProcessMemory` rather than producing a dump file.

## Why this matters for detection

Disk-based and firmware-hash scanning is close to useless against this actor: FLASHHILL's persistence lives in RAM and is re-applied after every reboot and firmware update, and COLDSTART has no on-disk artifact to signature. What *is* detectable is process behavior that shouldn't occur for these roles - a web-server worker process or WinRM host reaching into LSASS memory, loading dynamic assemblies under disguised framework type names, or opening outbound SMB/WinRM/RPC connections it has no legitimate reason to make. On NetScaler, detection has to shift from "is the firmware current" to "does `ns.conf` contain hidden Content Switching/auth-bypass rules, and does the bootloader file match a known-good hash" - since HA sync and config backups will faithfully propagate the malicious configuration right alongside the legitimate one.

## Detection Guidance

```yaml
title: IIS or WinRM Host Process Opening a Memory-Read Handle to LSASS (COLDSTART Credential-Access Pattern)
status: experimental
description: >-
  Detects the IIS worker process (w3wp.exe) or the WinRM host process
  (wsmprovhost.exe) opening a process-access handle to lsass.exe with
  memory-read rights, consistent with the PLUME CASTLE COLDSTART
  framework's fileless LSASS credential theft via OpenProcess/
  ReadProcessMemory (no dump file is written, so dump-file-based
  detections will miss this).
references:
  - https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
  - https://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html
  - https://gbhackers.com/flashhill-and-coldstart-malware/
author: Aryan
date: 2026-12-24T00:00:00.000Z
tags:
  - attack.credential_access
  - attack.t1003.001
  - attack.defense_evasion
  - attack.t1055
  - attack.persistence
  - attack.t1505.003
  - attack.initial_access
  - attack.t1190
logsource:
  category: process_access
  product: windows
detection:
  selection_target:
    TargetImage|endswith: '\lsass.exe'
  selection_source:
    SourceImage|endswith:
      - '\w3wp.exe'
      - '\wsmprovhost.exe'
  selection_rights:
    GrantedAccess:
      - '0x1010'
      - '0x1038'
      - '0x1438'
      - '0x143a'
  condition: all of selection_*
falsepositives:
  - EDR or diagnostic agents hosted inside an IIS app pool or WinRM session that legitimately inspect LSASS (uncommon and should be explicitly allow-listed by process path/hash)
  - Authorized credential-guard or LSA-plugin troubleshooting tooling run interactively through WinRM
level: high
```

## Prevention

- Treat a NetScaler firmware upgrade as *not* sufficient remediation for a suspected compromise - FLASHHILL's companion SMOKEHILL utility re-plants the bootkit immediately after the upgrade finishes. Rebuild suspected-compromised appliances from a known-good image instead, per Citrix's incident-response guidance (CTX694799).
- After any suspected NetScaler compromise, rotate `nsroot` credentials, KEKs, TLS certificates, and all LDAP/RADIUS/AD service-account secrets, and pause HA sync while every peer is audited for the hidden Content Switching/auth-bypass entries in `ns.conf`.
- Patch SharePoint for CVE-2026-56164 (SE build 16.0.19725.20434+, 2019 build 16.0.10417.20175+, 2016 build 16.0.5561.1001+), disable anonymous access under `/_layouts/15/`, and rotate the ASP.NET MachineKey twice across all nodes after any suspected eviction.
- Enable IIS Enhanced Logging to capture `request-id`/`SPRequestGuid`, and alert on any response body or header containing `ValidationKey` or `DecryptionKey` material - a strong signal of VIEWSTATE-key theft.
- Block outbound SMB (445), WinRM (5985/5986), and RPC (135) from `w3wp.exe` unless explicitly required, and monitor `w3wp.exe`/`wsmprovhost.exe` for dynamic assembly loads disguised as `System.Xml.Xsl.CompiledQuery` or `EntityFrameworkDynamicProxies`.

*See also: [PLUME CASTLE / UNC6851 - Suspected PRC-Nexus Espionage Actor](/actors/plume-castle/) for the actor's broader behavioral pattern.*
