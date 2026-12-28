---
title: "StormBamboo / Evasive Panda - China-Nexus Espionage Actor Behind the HEADACHE Loader and Sliver C2"
layout: default
---

## Who they are

StormBamboo (also tracked as Evasive Panda, Daggerfly, StormCloud, and Bronze Highland) is a China-nexus cyber espionage group that researchers have followed since around 2012, built around its long-running custom MgBot backdoor. In December 2026, Volexity reported that the group had spent the back half of 2026 running a wave of spear-phishing campaigns against Tibetan and Nepalese organizations, culminating in a lure that exploited the deadly August 2026 Nepal-Tibet glacial lake flood - emails asking recipients to help verify casualties and missing persons, sent roughly a week after the disaster from a real, compromised Nepalese government email account. The campaign reportedly reached more than 200 Tibetan and Nepalese organizations and marked the group's first observed use of the open-source Sliver C2 framework.

## Behavioral pattern

- **Disaster and crisis lures.** The group has repeatedly built phishing pretexts around real, emotionally urgent events - in this case a request to help verify flood casualties - sent from a hijacked legitimate government mailbox to maximize credibility and bypass recipient skepticism.
- **New loader, old playbook: HEADACHE to Sliver.** Volexity tracked at least five separate HEADACHE-based phishing waves between March and September 2026, with HEADACHE (also referred to as Roxwrapper) acting as a DLL-based dropper/loader that fetches and executes Sliver, an open-source, legitimately-marketed red-team C2 framework - a shift from the group's historically bespoke tooling toward off-the-shelf infrastructure that complicates attribution. Volexity also assesses with high confidence the group has added the VSHELL and NIMPLANT implants to its toolset.
- **Supply-chain-level compromise.** The group's signature move, documented since 2023, is compromising an ISP to poison DNS resolution upstream of victims and hijack legitimate software update mechanisms for Chinese consumer applications, delivering the MgBot or MACMA backdoor instead of a genuine update - a technique that operates below the endpoint and is largely invisible to host-based detection alone.
- **Durable, narrow targeting.** Victimology centers on Tibetan and Uyghur diaspora groups, NGOs, religious and human-rights organizations, and government bodies, with additional telecom-sector intrusions documented in Asia and Africa - consistent with a surveillance and influence-tracking mission rather than financial motives.
- **Slow but steady tradecraft evolution.** MgBot itself saw little change for roughly a decade after it was first documented in 2014, but the group has recently layered newer loaders and commodity C2 frameworks on top of it rather than replacing its core backdoor outright.

## What this means for defenders

Sliver's status as a legitimate, widely-used red-team framework means naive "known-malware" detection will miss this group's newest activity entirely - defenders need to treat Sliver's default beacon and implant characteristics as a detection target regardless of its "dual-use" reputation, the same way Cobalt Strike is treated. The disaster-lure vector is also a reminder that urgency plus a seemingly legitimate sender (here, a genuinely compromised government account) defeats most training-based phishing defenses; out-of-band sender verification matters more than content inspection for this kind of lure. Finally, this group's history of ISP-level DNS poisoning means organizations relying on third-party software updates - especially from regional/local vendors - should validate update-channel integrity and monitor for DNS anomalies on update domains, since that compromise point sits outside what endpoint telemetry alone can see.

*See also: [StormBamboo - HEADACHE Loader Delivers Sliver C2 via Nepal/Tibet Flood-Lure Phishing](/detections/stormbamboo-headache-sliver/) for detection logic.*

**Sources:** [The Hacker News](https://thehackernews.com/2026/12/china-linked-hackers-use-nepal-tibet.html), [Dark Reading](https://www.darkreading.com/cyberattacks-data-breaches/stormbamboo-nepali-disaster-phish-tibetans), [Cryptobriefing](https://cryptobriefing.com/stormbamboo-flood-phishing-tibetan-organizations/), [ESET](https://www.eset.com/blog/en/research/evasive-panda-apt-group-malware-updates-popular-chinese-software/), [The Hacker News (2024 ISP compromise)](https://thehackernews.com/2024/08/china-linked-hackers-compromise-isp-to.html)
