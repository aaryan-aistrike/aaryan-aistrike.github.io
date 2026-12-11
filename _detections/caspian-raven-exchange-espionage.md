---
title: "Caspian Raven - Plink/Cloudflared Tunnel Chain for Exchange Mail Theft (Threat Brief)"
layout: default
---

## Overview

**Caspian Raven** is a suspected Russia-aligned espionage actor, documented by Check Point Research on 2026-12-09, targeting energy, defense, government, and aviation organizations around the Caspian basin - with confirmed victims in Armenia, Kazakhstan, Uzbekistan, Türkiye, Georgia, and Azerbaijan. Check Point has tracked the activity since April 2026 and notes tradecraft overlap with the previously documented TAG-110 cluster.

The group gains access either by password-spraying internet-facing FortiGate appliances, SSL VPN portals, and Outlook Web Access, or by spear-phishing Word documents carrying legacy macro content. Once a macro runs, the document rewrites itself as a Word global template so it reloads automatically every time Word starts - no need for the victim to reopen the original lure. That template spawns a hidden command shell which launches **Plink**, the command-line PuTTY SSH client, with reverse/remote port-forward arguments to establish an outbound SSH tunnel. For longer-term access, the group separately installs `cloudflared` as a Windows service, routing C2 through Cloudflare Tunnel. Check Point assesses the primary objective as collecting email from compromised Microsoft Exchange mailboxes, and confirmed actual mailbox theft in two Kazakhstan intrusions.

## Why this matters for detection

Every tool in this chain after initial access - Plink, `cmd.exe`, and `cloudflared` - is legitimate software, so signature-based detection on the binaries themselves produces nothing but noise. The reliable signal is **process lineage and context**: Microsoft Word is not supposed to spawn a shell that launches an SSH client, and a `cloudflared` service is not supposed to appear on a workstation or mail server that was never provisioned with one. Because the group's whole second stage runs over an outbound SSH tunnel or a Cloudflare-fronted channel, network-layer detection alone (blocking known-bad IPs) is a poor fit - the indicators worth alerting on are the process relationships and the service installation event, not the destination.

## Detection Guidance

```yaml
title: Office Process Spawning Shell That Launches Plink With Port-Forward Arguments
status: experimental
description: >-
  Detects a Microsoft Office process (Word, Excel, PowerPoint) spawning a
  command interpreter that in turn launches Plink (PuTTY's CLI SSH client)
  with reverse/remote port-forward arguments, consistent with the Caspian
  Raven macro-to-tunnel chain used to maintain access to Exchange servers
  and workstations in Caucasus/Central Asia intrusions.
references:
  - https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/
  - https://thehackernews.com/2026/12/russia-linked-caspian-raven-hackers.html
  - https://industrialcyber.co/ransomware/caspian-raven-targets-energy-defense-and-government-organizations-across-caspian-region-check-point-finds/
author: Aryan
date: 2026-12-11T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1566.001
  - attack.command_and_control
  - attack.t1572
  - attack.persistence
  - attack.t1505.005
logsource:
  category: process_creation
  product: windows
detection:
  selection_office_parent:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\powerpnt.exe'
  selection_shell:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
  selection_plink:
    CommandLine|contains:
      - 'plink.exe'
      - ' -R '
      - ' -L '
  condition: selection_office_parent and selection_shell and selection_plink
  timeframe: 5m
  # Separately alert on new Windows service creation (EventID 7045 / 4697)
  # where ImagePath contains 'cloudflared.exe' on any host not already
  # inventoried as a Cloudflare Tunnel connector - this is the group's
  # durable-persistence stage and fires independently of the macro chain.
falsepositives:
  - Legitimate IT automation that uses Office macros to invoke PowerShell for administrative tasks (rare, should be allowlisted by host/script-signature rather than excluded here)
  - Sysadmins intentionally using Plink for scripted SSH access from an Office-launched automation script
level: high
```

## Prevention

- Keep Office macro security at "block macros from the internet" (the 2022-era default) and audit for any endpoints or exceptions still running legacy, unrestricted macro settings.
- Treat any `cloudflared` service install as a change-managed event - inventory expected Cloudflare Tunnel connectors and alert on any that weren't provisioned through that process.
- Enforce MFA and lockout/alerting thresholds on FortiGate, SSL VPN, and Outlook Web Access authentication to blunt the group's password-spraying access path.
- Monitor for Office applications spawning command interpreters at all - this parent/child relationship is rare in legitimate use and a strong detection investment regardless of the specific downstream tool.

*See also: [Caspian Raven - Russia-Aligned Espionage Actor Targeting the Caucasus and Central Asia](/actors/caspian-raven/) for the actor's broader behavioral pattern.*
