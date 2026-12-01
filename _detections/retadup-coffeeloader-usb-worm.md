---
title: "Retadup - Dormant USB Worm Revived to Deliver CoffeeLoader (Threat Brief)"
layout: default
---

## Overview

**Retadup** is a USB-propagating worm, written in AutoIt/AutoHotkey, that was first documented in 2017 and believed dead after French law enforcement seized its command infrastructure in 2019. In 2024, unidentified operators - Kaspersky could not determine whether this is the original author or a new party who acquired the old infrastructure - began re-registering Retadup's expired C2 domains. By early 2025 those revived domains were serving **CoffeeLoader**, a loader first documented by Zscaler ThreatLabz in March 2025. Kaspersky's November 2026 report tracked roughly 15,000 blocked infection attempts tied to this revived chain, concentrated in Peru, Angola, Russia, and Bolivia.

The infection chain still follows Retadup's original design: it drops hidden files and a malicious `.lnk` shortcut onto any connected USB or external drive, and spreads further whenever that shortcut is clicked on another machine. On execution, it copies a renamed `7z.dll` into a subfolder of `%PROGRAMDATA%` or `%LOCALAPPDATA%`, where the subfolder, library filename, and a new `Run` registry value are all named with the same eight hexadecimal characters derived from the system's volume information. A second registry change blocks the user from disabling that entry via Task Manager's Startup tab (`StartupApproved\Run`). The downloader then launches and injects itself into a legitimate process - `dllhost.exe`, `WerFault.exe`, `svchost.exe`, `OpenWith.exe`, or `AtBroker.exe` - and pulls the CoffeeLoader payload from a hardcoded C2 server. CoffeeLoader's distinguishing feature is GPU-based payload decryption, which deliberately fails or stalls inside the GPU-less virtual machines commonly used for malware sandboxing, letting it slip past automated analysis.

## Why this matters for detection

This campaign is detectable almost entirely through naming-convention and sequence artifacts rather than static signatures, because the malware regenerates its filenames per host. The volume-serial-derived, eight-hex-character naming pattern used for the dropped folder, DLL, and registry value is consistent across infections even though the exact string differs - which makes it a durable detection target where a hash or fixed filename would not be. The process-injection targets are all legitimate Windows binaries, so the injection *sequence* (a short-lived helper process writing a DLL to ProgramData/LocalAppData immediately before one of those host processes begins unexpected network activity) is the reliable signal, not the target process name alone. Because initial spread is removable-media-based, organizations that disabled autorun years ago - a reasonable assumption after Retadup's 2019 takedown - may not be watching for this pattern on endpoints that still accept USB drives.

## Detection Guidance

```yaml
title: Retadup-Pattern USB Dropper - Volume-Serial-Named DLL Persisted via Run Key
status: experimental
description: >-
  Detects creation of a DLL and matching registry Run value sharing an
  eight-hexadecimal-character name under %PROGRAMDATA% or %LOCALAPPDATA%,
  consistent with the revived Retadup USB worm's CoffeeLoader dropper
  staging and anti-disable persistence pattern.
references:
  - https://securelist.com/retadup-delivers-coffeeloader/121908/
  - https://thehackernews.com/2026/11/retadup-worm-resurfaces-7-years-after.html
  - https://www.kaspersky.com/about/press-releases/kaspersky-dead-retadup-worm-tried-to-infect-at-least-15000-devices-seven-years-after-its-takedown
author: Aryan
date: 2026-12-01T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1091
  - attack.persistence
  - attack.t1547.001
  - attack.defense_evasion
  - attack.t1055
logsource:
  category: process_creation
  product: windows
detection:
  selection_dll_drop:
    TargetFilename|re: '.*\\(ProgramData|AppData\\Local)\\[0-9a-f]{8}\\[0-9a-f]{8}\.dll$'
  selection_runkey_match:
    EventType: SetValue
    TargetObject|contains: '\Software\Microsoft\Windows\CurrentVersion\Run\'
    TargetObject|re: '.*\\[0-9a-f]{8}$'
  selection_injection_targets:
    Image|endswith:
      - '\dllhost.exe'
      - '\WerFault.exe'
      - '\svchost.exe'
      - '\OpenWith.exe'
      - '\AtBroker.exe'
  condition: (selection_dll_drop and selection_runkey_match) or (selection_dll_drop and selection_injection_targets)
  timeframe: 15m
  # Strong corroborating signal: the dropped DLL and Run value share the
  # identical 8-hex-character string, and a StartupApproved\Run value is
  # written for the same name shortly afterward.
falsepositives:
  - Legitimate software installers that generate randomized temporary folder or file names under ProgramData/AppData
  - Enterprise software that legitimately injects into WerFault.exe for crash-reporting integrations
level: high
```

## Prevention

- Disable AutoRun/AutoPlay for removable media via Group Policy, and block execution of `.lnk` files directly from removable drive roots where feasible - Retadup's entire propagation model depends on a user double-clicking a shortcut on a USB drive.
- Alert on new values under `Software\Microsoft\Windows\CurrentVersion\Run` and `...\StartupApproved\Run` that use short hexadecimal-only names, rather than relying on a blocklist of known-bad filenames that this malware regenerates per host.
- Treat process injection into `dllhost.exe`, `WerFault.exe`, or similar LOLBins as suspicious when it is immediately preceded by a short-lived helper process writing a new DLL under `%PROGRAMDATA%` or `%LOCALAPPDATA%` - the sequence is the signal, not either step alone.
- Keep sandboxing/detonation infrastructure aware that GPU-dependent decryption routines (as used by CoffeeLoader) are a known evasion technique against GPU-less virtual analysis environments, and route suspicious samples to GPU-enabled detonation where possible.
