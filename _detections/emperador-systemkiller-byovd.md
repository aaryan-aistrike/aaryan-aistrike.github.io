---
title: "Emperador Ransomware - SystemKiller BYOVD EDR-Killer Targeting 30+ Security Vendors (Threat Brief)"
layout: default
---

## Overview

**Emperador** is a ransomware operation, active since at least August 2026 and documented in detail by Symantec's Threat Hunter Team around 2026-12-09, which tracks the operators as **Imperialis**. The group had claimed roughly 60-63 victims on its leak site by early December, then drew wider attention after claiming an attack on Nestle with an unverified $80 million ransom demand and a claimed theft of ~51GB of employee, consumer, and partner data - Nestle confirmed investigating unauthorized data access on 2026-12-10 but said operations were unaffected and did not confirm the attackers' figures.

The operation's defining technical trait is **SystemKiller**, a bring-your-own-vulnerable-driver (BYOVD) tool built on top of the public, open-source DefenderKiller project. SystemKiller unpacks a legitimately Microsoft-signed, roughly 2011-era kernel driver (reported as `KSLDriver.sys`) and loads it as a kernel service to obtain privileged code execution, then uses that access to terminate security processes before the Rust-based encryptor runs. Reporting converges on the tool checking against roughly 1,200 hashed process names spanning 30+ security vendors, including Microsoft Defender, CrowdStrike, SentinelOne, Sophos, ESET, and Kaspersky. In the intrusion Symantec investigated, the group first breached a financial services firm in Asia, then pivoted through a trusted business relationship into an affiliated manufacturing firm, staging both for near-simultaneous encryption.

## Why this matters for detection

Because SystemKiller is derived from a public open-source project, the specific driver-loading mechanism it uses is likely to resurface in unrelated campaigns once it circulates further - making the **kernel driver load itself** a far more durable and reusable detection signal than anything built around this particular ransomware family's encryption behavior. A legitimately signed but decade-old, unused-in-production driver loading as a kernel service has essentially no legitimate business justification on a modern endpoint, which makes it a high-confidence, low-noise trigger on its own - it doesn't need to wait for correlated process termination to be worth alerting on. Notably, Symantec's own telemetry shows this isn't a guaranteed win for the attacker: its products blocked SystemKiller on every host where it appeared in the financial-sector case and stopped the ransomware payload on all but two machines, which argues that layered kernel-level tamper protection, not just signature detection on the ransomware binary, is what actually breaks this chain.

## Detection Guidance

```yaml
title: Emperador SystemKiller - Vulnerable Signed Driver Load Preceding Mass Security Process Termination
status: experimental
description: >-
  Detects the kernel-service load of a legitimately signed but decade-old,
  unexpected driver (reported as KSLDriver.sys) shortly before multiple
  distinct security product processes are terminated in quick succession,
  consistent with the Emperador/Imperialis SystemKiller BYOVD EDR-killer
  used to blind AV/EDR prior to ransomware deployment.
references:
  - https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/
  - https://www.darkreading.com/cyberattacks-data-breaches/emperador-ransomware-attack-one-company-another
  - https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/
  - https://www.fortra.com/blog/emperador-ransomware-what-you-need-to-know
author: Aryan
date: 2026-12-27T00:00:00.000Z
tags:
  - attack.defense_evasion
  - attack.t1562.001
  - attack.privilege_escalation
  - attack.t1068
  - attack.impact
  - attack.t1486
logsource:
  category: driver_load
  product: windows
detection:
  selection_vulnerable_driver:
    EventID: 6
    ImageLoaded|endswith:
      - '\KSLDriver.sys'
  selection_mass_security_termination:
    EventID: 5
    Image|contains:
      - 'MsMpEng'
      - 'CSFalconService'
      - 'SentinelAgent'
      - 'ekrn.exe'
      - 'avp.exe'
  condition: selection_vulnerable_driver and selection_mass_security_termination
  timeframe: 15m
  # Also alert independently on selection_vulnerable_driver alone - this
  # driver has no legitimate reason to be present on a modern endpoint and
  # is a high-confidence IOC on its own, before any correlated termination
falsepositives:
  - None expected; verify driver hash against Symantec's published IOCs before deployment, as several secondary outlets reported differing hash values for KSLDriver.sys
level: critical
```

## Prevention

- Add the reported `KSLDriver.sys` hash to Microsoft's recommended vulnerable-driver blocklist and enforce it via WDAC with HVCI once Symantec's IOCs are confirmed - this closes the specific BYOVD path this operation relies on, and the same base driver/loader could be reused by other actors since the tool builds on a public open-source project.
- Enable EDR/AV tamper protection with kernel-level self-defense, not just signature detection on the ransomware binary itself - Symantec's own telemetry shows this is what actually stopped the payload on most endpoints in the case it investigated.
- Treat sudden, correlated termination of multiple distinct security-vendor processes within a short window as a critical alert regardless of which specific tool caused it - the sequence, not the tool identity, is the durable signal.
- Extend detection and incident-response scope to trusted third parties and affiliated/related entities during an active intrusion - this operation specifically pivots across business relationships to stage multiple organizations for encryption at once.
- Maintain offline, immutable backups and test restoration procedures regularly, independent of AV/EDR health - a BYOVD EDR-killer is specifically designed to defeat the detection layer, so recovery cannot depend on it working.

*See also: [Emperador / Imperialis - Ransomware Operation Behind the SystemKiller BYOVD EDR-Killer](/actors/emperador/) for the actor's broader behavioral pattern.*
