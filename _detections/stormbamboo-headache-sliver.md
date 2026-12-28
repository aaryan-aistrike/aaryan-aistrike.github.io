---
title: "StormBamboo - HEADACHE Loader Delivers Sliver C2 via Nepal/Tibet Flood-Lure Phishing (Threat Brief)"
layout: default
---

## Overview

Volexity reported in December 2026 that the China-nexus espionage group **StormBamboo** (aka Evasive Panda, Daggerfly, Bronze Highland) ran a spear-phishing campaign against more than 200 Tibetan and Nepalese organizations, using the deadly August 2026 Nepal-Tibet glacial lake flood as a lure. The emails, sent roughly a week after the disaster from a genuine, compromised Nepalese government mailbox, asked recipients to help verify casualties and missing persons. Victims who engaged with the lure were infected via **HEADACHE** (also tracked as Roxwrapper), a DLL-based dropper/loader that fetches and executes **Sliver**, an open-source C2 framework marketed for legitimate red-teaming. Volexity identified at least five separate HEADACHE/Sliver phishing waves between March and September 2026, and assesses with high confidence that the group has also added the VSHELL and NIMPLANT implants to its toolset. The flood lure marks the group's first documented use of Sliver.

## Why this matters for detection

This campaign is a textbook case of a long-running, well-resourced APT group adopting a commodity, "dual-use" C2 framework specifically because it blends into both red-team activity and legitimate open-source tooling - signature-based detection tuned only to bespoke or well-known malware families will not catch Sliver traffic. Defenders need to detect Sliver's implant and beacon characteristics as a distinct detection target, independent of whether it is "known malicious" in a given environment. The initial-access vector is equally important: a disaster/crisis lure sent from a genuinely compromised, trusted government mailbox defeats sender-reputation and most user-training defenses, because the credibility signal (real sender, real event) is authentic even though the intent is not. Detection has to combine the DLL-loader execution pattern that follows a lure click with downstream network behavior consistent with Sliver, rather than relying on either signal alone.

## Detection Guidance

```yaml
title: Suspicious DLL Loader Execution Following Email/Browser-Delivered Lure, Consistent With HEADACHE-to-Sliver Chain
status: experimental
description: >-
  Detects rundll32/regsvr32 invoking a DLL shortly after being spawned
  by a mail client or browser process, consistent with the HEADACHE
  loader chain used by StormBamboo (Evasive Panda) to deliver the
  Sliver C2 implant via disaster-themed spear-phishing lures.
references:
  - https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html
  - https://www.darkreading.com/cyberattacks-data-breaches/stormbamboo-nepali-disaster-phish-tibetans
  - https://cryptobriefing.com/stormbamboo-flood-phishing-tibetan-organizations/
author: Aryan
date: 2026-12-28T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1566.001
  - attack.execution
  - attack.t1218.011
  - attack.t1218.010
  - attack.command_and_control
  - attack.t1071.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_lure_parent:
    ParentImage|endswith:
      - '\outlook.exe'
      - '\chrome.exe'
      - '\msedge.exe'
      - '\firefox.exe'
  selection_dll_loader:
    Image|endswith:
      - '\rundll32.exe'
      - '\regsvr32.exe'
  selection_dll_arg:
    CommandLine|contains: '.dll'
  condition: selection_lure_parent and selection_dll_loader and selection_dll_arg
  timeframe: 10m
  # Pair with a network-layer alert for outbound HTTPS/mTLS beaconing
  # from the resulting process to a newly-registered or rare-reputation
  # domain - Sliver's default beacon profile is otherwise easy to miss
  # since the framework is legitimately used by red teams.
falsepositives:
  - Legitimate browser-triggered installers invoking rundll32 for codec or plugin registration
  - Enterprise software that uses regsvr32 as part of a normal installation/update flow
  - Authorized red-team or penetration-testing engagements using Sliver
level: medium
```

## Prevention

- Treat urgent, disaster-themed emails asking recipients to "help verify casualties or missing persons" as high-risk social engineering, even when the sender address appears to be a genuine government or NGO account - this campaign used a real, compromised mailbox specifically to defeat sender-reputation checks.
- Require out-of-band verification (a phone call, a separate known channel) before acting on urgent crisis-response requests received by email, regardless of how credible the sender looks.
- Deploy detection for Sliver's implant and network beacon characteristics as a named detection target, not just as "known-malware," since its legitimate red-team use means it will not trip conventional malicious-tool signatures.
- For organizations distributing software updates regionally, validate update-channel integrity (code signing enforcement, update-server pinning, DNS monitoring) given this group's documented history of ISP-level DNS poisoning to hijack legitimate update mechanisms.

*See also: [StormBamboo / Evasive Panda - China-Nexus Espionage Actor Behind the HEADACHE Loader and Sliver C2](/actors/stormbamboo/) for the actor's broader behavioral pattern.*
