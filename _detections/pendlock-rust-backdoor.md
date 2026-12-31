---
title: "Pendlock - AuditTeam's Operator-Gated Rust Backdoor That Only Unlocks for Approved Victims (Threat Brief)"
layout: default
---

## Overview

**Pendlock** is a Rust-based backdoor that Bitdefender Labs publicly detailed in December 2026, assessing it as a rewrite of **OpsAgent**, the C++ RAT previously tied to the ransomware/extortion group **AuditTeam** (profiled separately on this site). Of 1,243 functions in the newest sample, 1,240 are identical to an earlier Pendlock build - the only meaningful addition is a victim-approval gate, making this an incremental evolution of AuditTeam's toolkit rather than a new actor.

The implant ships in two parts. A small (~200 KB) stager lands on the host, collects basic fingerprint data - the computer name and Windows domain - and reports it to the operator's C2 server, which marks the machine "pending." Only after the operator manually (or semi-automatically) approves the host does the C2 build and serve a per-host, freshly-encrypted copy of the real backdoor: a ~515 KB Rust DLL that the stager loads **reflectively**, so the full implant never touches disk as a file. The served payload also embeds a hash of the target's expected computer name, and the implant checks it against the local hostname before fully activating - a second gate on top of the operator approval. Bitdefender observed gaps of roughly 30 minutes between stager check-in and payload retrieval in testing, consistent with a human reviewing each target before release. Confirmed intrusions hit organizations in the UK and Italy; endpoint protection blocked the loader on every attempt against the UK target, so the full implant was not observed executing there.

## Why this matters for detection

Pendlock is purpose-built to defeat exactly the automated analysis most defenses rely on: sandboxes and AV emulators that expect a sample to behave immediately will see only an inert stager that phones home and waits, because the real payload is withheld from any host the operator hasn't individually cleared, and it never exists as a file on disk once delivered. That means file-hash and static-signature detection on the implant itself is close to useless - the stager is the only artifact consistently present, and it's intentionally minimal. What is detectable is the **behavioral pattern around the gap**: a low-prevalence, recently-dropped binary beaconing out, going quiet for several minutes to tens of minutes, then the *same process* making a second outbound connection and loading a sizeable in-memory module with no corresponding on-disk file and no new child process. That delayed, two-stage retrieval shape - distinct from both "beacon-and-immediately-detonate" commodity loaders and from legitimate installer/updater check-ins, which don't typically reflectively load a several-hundred-KB module into their own address space - is the strongest available signal.

## Detection Guidance

```yaml
title: Delayed Second-Stage Payload Retrieval by Low-Prevalence Process (Pendlock-Style Approval-Gated Loader)
status: experimental
description: >-
  Detects a recently-created, low-prevalence process making an initial
  outbound network connection, then a second outbound connection from the
  same process several minutes later with no intervening child process
  creation and no new on-disk file matching the connection, consistent
  with an operator-approval-gated stager awaiting reflective delivery of
  a second-stage implant (as used by Pendlock/AuditTeam).
references:
  - https://www.bitdefender.com/en-us/blog/businessinsights/pendlock-rust-implant-malware-research
  - https://thehackernews.com/2026/12/new-pendlock-rust-backdoor-runs-only-on.html
  - https://cyberpress.org/pendlock-backdoor-evades-sandboxes/
author: Aryan
date: 2026-12-31T00:00:00.000Z
tags:
  - attack.command_and_control
  - attack.t1071.001
  - attack.defense_evasion
  - attack.t1027.002
  - attack.t1620
  - attack.execution
logsource:
  category: network_connection
  product: windows
detection:
  selection_initial_beacon:
    Image|endswith: '.exe'
    Initiated: 'true'
  selection_second_connection:
    Image|endswith: '.exe'
    Initiated: 'true'
  filter_known_updaters:
    Image|contains:
      - '\WindowsApps\'
      - '\Google\Update\'
      - '\Microsoft\EdgeUpdate\'
  condition: selection_initial_beacon and selection_second_connection and not filter_known_updaters
  timeframe: 45m
  # Highest-confidence variant: same ProcessGuid makes both connections,
  # gap between them is 5-45 minutes, and no ImageLoad/file-write event
  # for that process occurs between the two connections - indicating an
  # in-memory (reflective) module load rather than a downloaded file.
falsepositives:
  - Legitimate installers or update agents that check in, wait on a release gate or staged rollout, then pull a second package
  - License-activation or phone-home software that pauses for manual approval before unlocking features
  - Slow or retried downloads by proxy-aware applications that reconnect after a delay
level: medium
```

## Prevention

- Don't rely on hash or static-signature detection for implants reported to use reflective, operator-gated delivery - a sample pulled once from a C2 is re-encrypted per victim and will rarely match a known hash twice.
- Alert on reflective module loads (no corresponding on-disk PE for a loaded, executable-sized memory region) in user-mode processes, especially for recently-created or low-prevalence binaries - this is the one step Pendlock cannot avoid.
- Flag low-prevalence binaries that beacon out, go idle, then reconnect after a multi-minute gap; tune the window (Bitdefender observed ~30 minutes) rather than only alerting on sub-minute beacon intervals, which many detections are tuned for.
- Treat AuditTeam/OpsAgent indicators as a floor, not a ceiling - Pendlock shows the group iterates on delivery tradecraft (Rust rewrite, approval gating) while reusing the bulk of the underlying codebase, so hunt on behavior rather than retiring detections once a specific binary is blocklisted.

*See also: [AuditTeam - Ransomware Group Disguising Extortion as a Paid Security Audit](/actors/auditteam/) for the actor's broader behavioral pattern, and [AuditTeam - OpsAgent BYOVD Defense-Evasion Chain](/detections/auditteam-opsagent-ransomware/) for the predecessor malware this backdoor evolved from.*
