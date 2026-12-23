---
title: "Rusty Boots - Suspected Iran-Aligned Actor Behind the RandReaper UEFI Wiper"
layout: default
---

## Who they are

Rusty Boots is a threat cluster first named by ESET in a December 2026 report, tied to a destructive intrusion against an Israeli company with indirect ties to the country's defense sector. The attack itself dates to late March 2026, but researchers only disclosed the tooling and attribution assessment in mid-December. ESET assesses with moderate confidence that the group is Iran-aligned, based on the victimology and tradecraft, but is not linking it to any previously tracked APT cluster - it is being tracked as a distinct, newly identified actor rather than a rebrand.

The group's signature tool is **RandReaper**, a Rust-based UEFI wiper that destroys data at the firmware level, before the operating system ever loads, making conventional OS-level recovery and forensics far harder than with a standard ransomware or wiper payload.

## Behavioral pattern

- **Pre-OS destruction over encryption.** Rather than deploying ransomware or an OS-level wiper, the group built a UEFI application (`uefi_eraser.efi`) that runs before Windows boots, overwriting fixed and removable drives with random data pulled from the CPU's `RDRAND` instruction - a deliberate choice to maximize destruction and complicate recovery.
- **Disguised user experience.** While wiping, the malware displays a fake Windows CHKDSK ("checking disk for errors") screen, intended to make victims and IT staff believe a routine disk-check is running rather than an active data-destruction event.
- **Targeting indirect defense-sector exposure.** The victim is not a major defense contractor or critical supplier, but a company ESET assesses provides indirect support to Israeli military operations - consistent with Iran-aligned actors broadening target sets beyond prime contractors to softer, adjacent organizations.
- **Operational immaturity.** A bug in the Windows-side installer (`Outlook_Installer.exe`) mishandled file handles and failed to locate the EFI System Partition, meaning the automated deployment of the UEFI wiper never worked as designed. ESET's evidence suggests the attackers manually placed the wiper component themselves after the automated path failed.
- **Unresolved execution method.** RandReaper's UEFI component is unsigned, so Secure Boot should block it from running at all. ESET found no evidence of a Secure Boot bypass and could not determine how the attackers got the wiper to execute - an open question that itself is a notable gap in the public understanding of the intrusion.
- **Dual-target boot tampering.** On UEFI systems, the installer was designed to overwrite both the fallback bootloader and the Windows Boot Manager (`bootmgfw.efi`) on the EFI System Partition, maximizing the chance that a reboot triggers the wiper regardless of which boot path the firmware takes.

## What this means for defenders

Rusty Boots demonstrates that pre-OS wiper tooling is maturing even among newer or less-resourced destructive actors - and that firmware-layer defenses (Secure Boot enforcement, EFI System Partition integrity monitoring) matter as much as endpoint telemetry for organizations with any plausible nexus to geopolitically sensitive sectors. The installer's failure to deploy correctly is also a reminder that intrusion evidence can exist even when the intended payload never fires as designed - EFI-partition write attempts and standalone `.efi` files dropped outside expected boot paths are worth alerting on regardless of whether the destructive stage ultimately succeeds.

*See also: [RandReaper - UEFI Wiper Disguised as Windows CHKDSK](/detections/randreaper-uefi-wiper/) for detection logic.*

**Sources:** [ESET WeLiveSecurity](https://eset.com/blog/de/research/wie-randreaper-daten-loscht-bevor-windows-uberhaupt-startet/), [BleepingComputer](https://www.bleepingcomputer.com/news/security/randreaper-uefi-data-wiper-poses-as-windows-chkdsk-while-erasing-drives/), [The Hacker News](https://thehackernews.com/2026/12/new-randreaper-uefi-wiper-targets.html), [Dark Reading](https://www.darkreading.com/cyberattacks-data-breaches/randreaper-uefi-wiper-targets-israeli-security-ecosystem), [The Record](https://therecord.media/hackers-target-israeli-company-with-military-ties-iran), [Help Net Security](https://helpnetsecurity.com/2026/12/17/randreaper-uefi-wiper-israeli-firm)
