---
title: "RandReaper - UEFI Wiper Disguised as Windows CHKDSK Targets Israeli Defense-Linked Firm (Threat Brief)"
layout: default
---

## Overview

**RandReaper** is a Rust-based UEFI wiper disclosed by ESET in December 2026, used in a destructive intrusion against an Israeli company with indirect defense-sector ties. ESET attributes the attack - which actually occurred in late March 2026 - to a suspected Iran-aligned actor it tracks as **Rusty Boots**.

The malware has two components: a Windows-side installer (`Outlook_Installer.exe`, detected by ESET as Win64/Diskcoder.RandReaper.A) and the actual destructive payload, a UEFI application (`uefi_eraser.efi`, detected as EFI/Diskcoder.RandReaper.A) that runs before the operating system boots. Once active, the UEFI component overwrites fixed and removable drives with random data pulled from the CPU's `RDRAND` instruction, while displaying a fake Windows CHKDSK ("checking disk for errors") screen to mask the destruction as routine disk maintenance. On UEFI-based machines, the installer is designed to overwrite both the fallback bootloader and the Windows Boot Manager (`bootmgfw.efi`) on the EFI System Partition, so the wiper fires regardless of which boot path fires on reboot.

Notably, a bug in the installer's file-handle logic caused it to fail to locate the EFI System Partition in the observed intrusion, meaning the automated deployment path never completed - ESET's evidence suggests the attackers placed the wiper manually after the automated installer failed. The wiper itself is unsigned, and Secure Boot should block its execution; ESET found no evidence of a Secure Boot bypass and could not determine how the attackers actually got it to run.

## Why this matters for detection

Firmware-layer wipers sit outside the visibility of most OS-level EDR and backup tooling by design - once the UEFI payload executes, the operating system (and anything monitoring from inside it) hasn't booted yet. That makes **pre-execution artifacts** the realistic detection surface: standalone `.efi` files appearing outside their expected boot-partition locations (e.g. on the `C:\` root, in a user's Desktop or Documents folder), unexpected writes to `bootx64.efi` or `bootmgfw.efi` on the EFI System Partition outside a legitimate Windows Update/BCD operation, and the installer-stage process itself (masquerading under an innocuous name like `Outlook_Installer.exe`) are all detectable before the destructive stage has a chance to run. Because RandReaper's installer failed in the wild and the attackers may have deployed the EFI payload by other means, defenders should also treat any unexplained presence of `.efi` files in non-boot locations as a signal independent of how it got there.

## Detection Guidance

```yaml
title: Suspicious EFI Application File Write Outside Expected Boot Paths
status: experimental
description: >-
  Detects .efi files being written to non-standard locations (user profile
  folders, drive root) or unexpected modification of critical boot-manager
  EFI files outside a legitimate Windows Update/BCD operation - consistent
  with UEFI wiper staging as seen in the RandReaper/Rusty Boots intrusion.
references:
  - https://eset.com/blog/de/research/wie-randreaper-daten-loscht-bevor-windows-uberhaupt-startet/
  - https://www.bleepingcomputer.com/news/security/randreaper-uefi-data-wiper-poses-as-windows-chkdsk-while-erasing-drives/
  - https://thehackernews.com/2026/12/new-randreaper-uefi-wiper-targets.html
author: Aryan
date: 2026-12-23T00:00:00.000Z
tags:
  - attack.impact
  - attack.t1561.001
  - attack.persistence
  - attack.t1542.003
logsource:
  category: file_event
  product: windows
detection:
  selection_efi_outside_boot_path:
    TargetFilename|endswith: '.efi'
    TargetFilename|contains:
      - '\Desktop\'
      - '\Documents\'
      - '\Downloads\'
      - '\AppData\'
  selection_efi_drive_root:
    TargetFilename|re: '^[A-Z]:\\[^\\]+\.efi$'
  selection_boot_manager_overwrite:
    TargetFilename|endswith:
      - '\EFI\Boot\bootx64.efi'
      - '\EFI\Microsoft\Boot\bootmgfw.efi'
  filter_known_update_process:
    Image|endswith:
      - '\TrustedInstaller.exe'
      - '\bcdboot.exe'
      - '\TiWorker.exe'
  condition: selection_efi_outside_boot_path or selection_efi_drive_root or (selection_boot_manager_overwrite and not filter_known_update_process)
  # Escalate to critical if preceded by execution of a process with an
  # innocuous/masquerading name (e.g. *_Installer.exe) not matching a
  # known-good installer signature or publisher.
falsepositives:
  - Legitimate firmware update utilities or OEM recovery tools that stage .efi files during normal operation
  - Linux dual-boot or multi-OS installer tooling writing bootloader files to the EFI System Partition
  - Enterprise imaging/deployment software (e.g. MDT, SCCM) performing legitimate BCD/boot-manager updates
level: high
```

## Prevention

- Enforce UEFI Secure Boot on all endpoints and treat any unsigned `.efi` binary found outside the expected boot locations as a critical finding, not a cleanup item - RandReaper's own wiper is unsigned and depends on Secure Boot being absent, disabled, or bypassed.
- Monitor and alert on file-integrity changes to the EFI System Partition (`bootx64.efi`, `bootmgfw.efi`) outside of known-good Windows Update, OEM firmware update, or imaging-tool activity.
- Maintain offline, air-gapped backups that are not reachable from a compromised host's boot chain - OS-level backup agents cannot protect against a wiper that executes before the OS, or the recovery environment, ever loads.
- For organizations with any plausible defense-sector nexus (direct or indirect, including subcontractors and component suppliers), treat firmware/UEFI-layer monitoring as a required control, not an optional hardening step - this victim was targeted despite not being a prime contractor.

*See also: [Rusty Boots - Suspected Iran-Aligned Actor Behind the RandReaper UEFI Wiper](/actors/rusty-boots/) for the actor's broader behavioral pattern.*
