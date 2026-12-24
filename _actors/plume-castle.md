---
title: "PLUME CASTLE / UNC6851 - Suspected PRC-Nexus Espionage Actor Behind the FLASHHILL NetScaler Bootkit"
layout: default
---

## Who they are

PLUME CASTLE, previously tracked as UNC6851 and overlapping with what Microsoft calls Storm-2562, is a suspected China-nexus cyber espionage cluster that Google's Threat Intelligence Group (GTIG) and Mandiant disclosed on 2026-12-10. Investigators traced intrusions spanning July 2025 to July 2026 against telecommunications, aerospace, and other organizations across North America and Europe. GTIG assesses with high confidence that the group's objective is intelligence collection rather than financial gain, and with moderate confidence that it either develops its own exploits or has access to an external exploit-supply pipeline - the group used a SharePoint authentication-bypass zero-day (CVE-2026-56164) roughly two months before Microsoft shipped a patch.

## Behavioral pattern

- **Dual edge-appliance entry points.** The actor gained initial access either by directly exploiting internet-facing Microsoft SharePoint servers, or by compromising Citrix NetScaler gateways and pivoting through them to reach internal Citrix StoreFront servers.
- **Firmware-upgrade-proof persistence.** Its FLASHHILL bootkit replaces the NetScaler bootloader (`/flash/boot/loader`) and hooks the kernel-load routine to apply malicious patches to RAM on every boot, without ever modifying the compressed kernel image on disk. A companion trojanized `tar` utility (SMOKEHILL) detects firmware-upgrade archives and silently restores FLASHHILL immediately after the upgrade completes - meaning a routine firmware update or even `clear ns config full` does not remove the implant.
- **Config-based authentication bypass that survives HA sync.** Hidden Content Switching and authentication policy entries added to `/nsconfig/ns.conf` let requests carrying specific `Sec-Fetch-VpnAuth`/`Sec-Fetch-Vpnmfa` headers skip login and MFA entirely and route straight to internal StoreFront servers - and these entries replicate through high-availability sync and configuration backups.
- **Fileless Windows residency via COLDSTART.** On compromised Windows hosts, the group runs COLDSTART, a memory-only .NET framework with no components written to disk as functional PE files. It injects into the IIS worker process (`w3wp.exe`) and the WinRM host process (`wsmprovhost.exe`), using disguised dynamic assemblies (masquerading as `System.Xml.Xsl.CompiledQuery` and `EntityFrameworkDynamicProxies`) and cookie-delivered payloads for command and control.
- **Credential theft without a dump file.** The actor reads LSASS memory directly from inside `w3wp.exe` and `wsmprovhost.exe` via `OpenProcess`/`ReadProcessMemory`, avoiding the dump-file artifact most credential-theft detections look for.
- **Deliberately low operational tempo.** When the group suspects it has been detected, it goes quiet for weeks before resuming activity, and it routes some traffic through a suspected obfuscation network of compromised VoIP/PBX devices, NAS boxes, and routers rather than attacker-owned infrastructure.

## What this means for defenders

Because FLASHHILL lives in RAM and re-asserts itself after firmware upgrades, treating a NetScaler firmware update as remediation is a mistake - GTIG's guidance is to rebuild compromised appliances rather than patch them in place, rotate all associated secrets (nsroot, KEKs, certificates, LDAP/RADIUS/AD service accounts), and audit `ns.conf` and HA-synced backups for the group's hidden authentication-bypass entries. On the Windows side, COLDSTART's fileless design means disk-based malware scanning will miss it; detection has to focus on IIS/WinRM process behavior - unexpected LSASS memory access from `w3wp.exe` or `wsmprovhost.exe`, dynamic assemblies loaded under the group's disguised type names, and outbound SMB/WinRM/RPC connections initiated by a web server process that should never originate them.

*See also: [PLUME CASTLE - FLASHHILL Bootkit and Fileless COLDSTART Residency](/detections/plume-castle-flashhill-coldstart/) for detection logic.*

**Sources:** [Google Cloud / GTIG-Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework), [The Hacker News](https://thehackernews.com/2026/12/sharepoint-0-day-exploited-2-months-pre.html), [GBHackers](https://gbhackers.com/flashhill-and-coldstart-malware/)
