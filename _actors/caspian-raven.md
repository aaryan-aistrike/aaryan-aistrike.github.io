---
title: "Caspian Raven - Russia-Aligned Espionage Actor Targeting the Caucasus and Central Asia"
layout: default
---

## Who they are

**Caspian Raven** is a suspected state-aligned, Russian-speaking espionage actor documented by Check Point Research on 2026-12-09. Check Point says it has tracked the group's activity since April 2026 but only identified it as a distinct cluster in October 2026, while investigating tunneling infrastructure. The group has hit at least 36 organizations across energy, defense, government, and aviation sectors, with confirmed victims in Armenia, Kazakhstan, Uzbekistan, Türkiye, Georgia, and Azerbaijan. Check Point notes tradecraft overlap with TAG-110 (previously documented by Recorded Future) and with UAC-0063, a cluster CERT-UA has linked to APT28 with medium confidence - though that overlap doesn't amount to a direct attribution to APT28.

## Behavioral pattern

- **Dual initial access tracks.** The group both password-sprays internet-facing FortiGate appliances, SSL VPN portals, and Outlook Web Access, and runs parallel spear-phishing campaigns using Word documents with legacy macro content - exploiting environments still running Office builds that predate Microsoft's 2022 default block on macros in internet-sourced files.
- **Self-reinstalling macro persistence.** Once a victim enables macro content, the malicious document saves itself as a Word global template (loaded automatically every time Word starts), so the attacker doesn't need the victim to reopen the original lure file to regain execution.
- **Living-off-the-land tunneling.** The template launches a hidden command shell that runs Plink (the command-line PuTTY SSH client) with reverse/remote port-forward arguments, opening an outbound SSH tunnel back to attacker infrastructure - no custom backdoor binary required for this stage.
- **Durable cloud-fronted persistence.** For longer-term access, the group installs `cloudflared` as a Windows service, routing C2 through Cloudflare Tunnel so the channel survives reboots and blends into traffic that looks like ordinary Cloudflare-fronted web activity.
- **Narrow, consistent objective.** Rather than broad data theft, the group's primary goal appears to be collecting email from compromised Microsoft Exchange mailboxes - Check Point confirmed actual mailbox exfiltration in two separate Kazakhstan intrusions.

## What this means for defenders

Because the group's tunneling stage relies on a legitimate SSH client and a legitimate Cloudflare service rather than custom malware, detection needs to focus on **unusual process lineage and service installs** rather than static signatures: Word (or another Office process) spawning a command interpreter that in turn launches Plink is an extremely strong signal in most environments, as is an unexpected `cloudflared` service appearing on a workstation or mail server. Organizations in the Caucasus/Central Asia region running internet-facing FortiGate, SSL VPN, or OWA endpoints should treat password-spray lockouts and legacy-macro-enabled Office deployments as priority hardening items.

*See also: [Caspian Raven - Plink/Cloudflared Tunnel Chain for Exchange Mail Theft](/detections/caspian-raven-exchange-espionage/) for detection logic.*

**Sources:** [Check Point Research](https://research.checkpoint.com/2026/caspian-raven-targets-energy-and-defense-across-the-caucasus/), [The Hacker News](https://thehackernews.com/2026/12/russia-linked-caspian-raven-hackers.html), [Industrial Cyber](https://industrialcyber.co/ransomware/caspian-raven-targets-energy-defense-and-government-organizations-across-caspian-region-check-point-finds/)
