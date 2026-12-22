---
title: "Patchwork / APT-C-09 / Dropping Elephant - India-Nexus Espionage Actor Behind the BADNEWS Backdoor"
layout: default
---

## Who they are

**Patchwork** (also tracked as APT-C-09, Dropping Elephant, Chinastrats, Monsoon, Quilted Tiger, and Zinc Emerson) is a long-running cyberespionage actor assessed to be India-nexus, active since at least 2015. Its signature implant, **BADNEWS**, has been in continuous use for roughly a decade - first documented by Forcepoint in August 2016 as part of a campaign codenamed MONSOON. On 2026-12-03, Group-IB published a report built from two Patchwork operator workspaces its researchers located exposed online, giving an unusually direct look at the group's current infrastructure, tooling, and targeting rather than relying solely on victim-side telemetry.

## Behavioral pattern

- **Operator self-exposure as the primary intelligence source.** Group-IB's findings came from two Patchwork-operated workspaces left accessible online, one of which contained a delivery-failure notification that helped tie the infrastructure to known Patchwork phishing activity - an operational-security lapse on the actor's own side rather than a victim-network discovery.
- **Trusted-mailbox phishing.** Initial access is driven almost entirely by phishing sent from the compromised mailboxes of legitimate organizations rather than spoofed or newly registered domains, which lets lures pass sender-reputation checks that would flag a fresh phishing domain.
- **Password-protected archive delivery.** Lure emails carry password-protected RAR archives containing a malicious LNK file - the password protection is itself an evasion step, since it blocks most email-gateway sandboxes from automatically detonating and flagging the attachment.
- **LOLBin staging before backdoor delivery.** The LNK triggers PowerShell, which registers a scheduled task that side-loads BADNEWS - living-off-the-land execution and persistence mechanics that blend into normal Windows administrative activity ahead of the actual implant landing.
- **Broad, volume-driven targeting.** Group-IB's workspace analysis identified 123 targeted organizations, more than 100 of them in Pakistan (government bodies, telecoms, and ISPs), with additional targeting of Chinese government, academic, aerospace, and energy entities and military-themed phishing lures aimed at Sri Lanka.
- **Operator tooling beyond the implant.** The exposed workspaces also held Python-based reconnaissance and credential-brute-forcing scripts targeting webmail, SSH, control panels, and databases, plus evidence of web-shell upload attempts and abuse of Cisco Smart Install - showing the group's toolset extends well past BADNEWS itself into opportunistic access and lateral tooling.

## What this means for defenders

Patchwork's decade-long reliance on BADNEWS and on the same core delivery chain - password-protected RAR, malicious LNK, PowerShell, scheduled-task side-loading - means defenders don't need to chase a constantly-changing implant; the mechanics of delivery are the more durable detection surface. The group's use of compromised legitimate mailboxes as a sending platform also means sender-reputation and domain-age checks alone will not catch these lures - content and attachment-behavior inspection matters more. Organizations in South Asia (especially Pakistan), and government/energy/telecom entities more broadly, should treat password-protected archive attachments carrying LNK files as a standing high-priority signal regardless of sender reputation.

*See also: [Patchwork - BADNEWS Backdoor Delivered via Compromised-Mailbox Phishing and Scheduled-Task Side-Loading](/detections/patchwork-badnews-backdoor/) for detection logic.*

**Sources:** [Group-IB - Patchwork Exposed](https://www.group-ib.com/blog/patchwork-exposed/), [The Hacker News](https://thehackernews.com/2026/12/patchwork-hackers-target-123.html), [Industrial Cyber](https://industrialcyber.co/ransomware/group-ib-exposes-patchwork-phishing-campaigns-using-compromised-mailboxes-to-deliver-badnews-backdoor/), [Brandefense](https://brandefense.io/security-news/patchwork-badnews-campaign-south-asia/)
