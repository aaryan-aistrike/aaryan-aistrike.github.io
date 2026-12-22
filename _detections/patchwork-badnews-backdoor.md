---
title: "Patchwork - BADNEWS Backdoor Delivered via Compromised-Mailbox Phishing and Scheduled-Task Side-Loading (Threat Brief)"
layout: default
---

## Overview

On 2026-12-03, Group-IB published findings drawn from two exposed operator workspaces belonging to **Patchwork** (APT-C-09 / Dropping Elephant), a South Asia-focused espionage actor active since at least 2015. The workspaces, left accessible online by the operators themselves, exposed phishing infrastructure, reconnaissance tooling, and targeting data tied to a campaign against 123 organizations - more than 100 of them in Pakistan (government, telecom, and ISP entities), alongside Chinese government/academic/aerospace/energy targets and Sri Lankan military-themed lures.

The attack chain starts with phishing emails sent from the compromised mailboxes of legitimate organizations, carrying password-protected RAR archives. Inside is a malicious LNK file that, when opened, invokes PowerShell to register a scheduled task that side-loads the group's long-running **BADNEWS** backdoor - a Windows implant Patchwork has used continuously since it was first documented by Forcepoint in 2016 under the campaign name MONSOON. BADNEWS communicates with its C2 over HTTPS and supports command execution, screenshot capture, and keystroke logging.

## Why this matters for detection

BADNEWS's ten-year service life shows that Patchwork doesn't need to innovate its payload to stay effective - the delivery chain does the evasion work. Password-protected archives defeat most automated email-gateway sandboxing, and sending from already-compromised legitimate mailboxes defeats sender-reputation and newly-registered-domain heuristics. That shifts the detection burden onto the **post-delivery** mechanics: a user manually extracting a password-protected archive from an email, executing an LNK file from within it, that LNK spawning PowerShell, and PowerShell registering a new scheduled task in short order is a tight, unusual sequence almost never seen in legitimate workflows - and it is largely sender- and payload-signature-independent, so it holds up even as BADNEWS's own binary changes.

## Detection Guidance

```yaml
title: Patchwork BADNEWS - LNK-to-PowerShell-to-ScheduledTask Side-Load Chain
status: experimental
description: >-
  Detects a PowerShell process spawned from explorer.exe or a shortcut (.lnk)
  execution context that subsequently registers a new scheduled task within
  a short window, consistent with Patchwork's BADNEWS delivery chain
  (password-protected RAR -> malicious LNK -> PowerShell -> scheduled-task
  side-load).
references:
  - https://www.group-ib.com/blog/patchwork-exposed/
  - https://thehackernews.com/2026/12/patchwork-hackers-target-123.html
  - https://industrialcyber.co/ransomware/group-ib-exposes-patchwork-phishing-campaigns-using-compromised-mailboxes-to-deliver-badnews-backdoor/
author: Aryan
date: 2026-12-22T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1566.001
  - attack.execution
  - attack.t1059.001
  - attack.persistence
  - attack.t1053.005
  - attack.defense_evasion
  - attack.t1574.002
logsource:
  category: process_creation
  product: windows
detection:
  selection_lnk_spawned_powershell:
    ParentImage|endswith: '\explorer.exe'
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '.lnk'
      - 'schtasks'
  selection_scheduled_task_creation:
    EventID: 4698
  condition: selection_lnk_spawned_powershell and selection_scheduled_task_creation
  timeframe: 5m
  # Correlate: originating email had a password-protected .rar/.zip attachment
  # delivered from a mailbox not previously seen sending to the recipient org
falsepositives:
  - IT deployment scripts that legitimately use LNK shortcuts to trigger PowerShell-based task registration
  - Software installers that register scheduled tasks via a shortcut-launched script
level: high
```

## Prevention

- Treat password-protected archive attachments carrying LNK files as a high-priority inspection trigger regardless of sender reputation - this delivery method is specifically chosen to defeat automated sandboxing.
- Restrict or log LNK file execution from mail-client download directories, and alert when an LNK spawns a scripting interpreter (PowerShell, cmd, wscript) rather than a document viewer.
- Apply conditional access / anomaly detection on sending behavior for business mailboxes - a legitimate account suddenly sending password-protected archives to new external recipients is a strong compromise indicator, independent of the payload.
- Harden scheduled-task creation logging (Event ID 4698) and alert on tasks created by non-administrative users shortly after an Office/LNK/archive-handling process execution.

*See also: [Patchwork / APT-C-09 / Dropping Elephant - India-Nexus Espionage Actor Behind the BADNEWS Backdoor](/actors/patchwork/) for the actor's broader behavioral pattern.*
