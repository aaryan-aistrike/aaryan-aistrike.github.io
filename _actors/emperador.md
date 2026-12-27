---
title: "Emperador / Imperialis - Ransomware Operation Behind the SystemKiller BYOVD EDR-Killer"
layout: default
---

## Who they are

**Emperador** is a ransomware operation that Symantec's Threat Hunter Team first documented in detail around 2026-12-09, tracking the operators under the name **Imperialis**. The group has been active since at least August 2026 and had claimed roughly 60-63 victims on its leak site by early December - a fast ramp for an operation still new to most defenders' radar. It drew mainstream attention mid-month after claiming an attack on Nestle, demanding an unverified $80 million in Bitcoin or Monero and claiming theft of roughly 51GB (reported elsewhere as ~360,000 files) of employee, consumer, and partner data, with a stated deadline of 2026-12-26. Nestle confirmed on 2026-12-10 that it is investigating unauthorized access to some data but said its operations and ability to serve customers were unaffected; it has not confirmed the ransom figure or the scope attackers claim.

## Behavioral pattern

- **Related-company pivoting.** In the intrusion Symantec investigated, Imperialis first breached a financial services firm in Asia, then pivoted through a trusted business relationship into an affiliated high-tech manufacturing firm - staging both organizations for near-simultaneous encryption rather than treating them as separate targets.
- **SystemKiller, a broad-spectrum BYOVD EDR/AV killer.** Before deploying the encryptor, the group runs a custom tool - built on top of the public, open-source DefenderKiller project - that unpacks a legitimately Microsoft-signed, decade-old kernel driver (reported as `KSLDriver.sys`, dated to around 2011) and loads it as a kernel service to gain privileged code execution, then uses that access to terminate security processes. Reporting on its target list differs on exact counts, but researchers converge on SystemKiller checking against roughly 1,200 hashed process names, covering products from 30+ vendors including Microsoft Defender, CrowdStrike, SentinelOne, Sophos, ESET, and Kaspersky.
- **Rust-based, cross-platform encryption.** The ransomware payload itself - separate from the SystemKiller component - is Rust-based, consistent with the broader ransomware-ecosystem shift toward memory-safe, easily cross-compiled encryptor languages.
- **Possible AI-assisted tooling.** Symantec researchers flagged that some scripts observed in Emperador incidents show patterns consistent with iterative, AI-assisted development, though they stopped short of confirming AI use conclusively.
- **Likely Russia/CIS nexus (low confidence).** Symantec assesses with low confidence that Imperialis may operate out of Russia or another CIS country, based on circumstantial signals rather than firm attribution - consistent with the common pattern of excluding CIS-region victims from targeting.
- **Imperfect execution against a prepared defender.** In the financial-sector intrusion Symantec investigated, its own products blocked SystemKiller on every machine where it appeared and stopped the ransomware payload on all but two endpoints - a reminder that even a loud, broad-targeting EDR-killer does not guarantee a successful encryption outcome against a defended environment.

## What this means for defenders

The highest-value detection opportunity here is the **kernel driver load itself**, not the encryption that follows it: a decade-old, Microsoft-signed driver with no legitimate business reason to be present is a far higher-confidence, lower-noise signal than trying to catch encryption behavior after the fact, and - because SystemKiller is built on a public open-source base - the same loader technique is likely to be reused by unrelated actors once it circulates further. The related-company pivot pattern also argues for extending detection and incident-response scope to trusted third parties and affiliated entities during an active intrusion, not just the breached organization itself.

*See also: [Emperador Ransomware - SystemKiller BYOVD EDR-Killer Targeting 30+ Security Vendors](/detections/emperador-systemkiller-byovd/) for detection logic.*

**Sources:** [BleepingComputer](https://www.bleepingcomputer.com/news/security/emperador-ransomware-uses-new-systemkiller-tool-to-disable-security/), [DarkReading](https://www.darkreading.com/cyberattacks-data-breaches/emperador-ransomware-attack-one-company-another), [CyberScoop](https://cyberscoop.com/systemkiller-byovd-tool-emperador-ransomware-symantec/), [Fortra](https://www.fortra.com/blog/emperador-ransomware-what-you-need-to-know), [The Block](https://www.theblock.co/news/business/2026-12-10-nestle-confirms-data-breach-hackers-demand-80-million-bitcoin-monero-454288)
