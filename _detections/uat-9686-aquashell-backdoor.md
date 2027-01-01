---
title: "CVE-2025-20393 - UAT-9686 Exploits Cisco AsyncOS Spam Quarantine Zero-Day to Deploy the AquaShell Backdoor (Threat Brief)"
layout: default
---

## Overview

**CVE-2025-20393** is a maximum-severity (CVSS 10.0) command injection vulnerability in Cisco's AsyncOS software, affecting the **Spam Quarantine** feature of Secure Email Gateway and Secure Email and Web Manager appliances. Insufficient validation of HTTP requests to the Spam Quarantine interface lets an unauthenticated, remote attacker execute arbitrary operating-system commands **as root**. Cisco says only appliances with the non-default Spam Quarantine feature both enabled and exposed to the internet are at risk - but Censys identified roughly 220 internet-reachable Secure Email Gateway instances at the time of disclosure.

Cisco Talos attributes active exploitation to a China-nexus actor it tracks as **UAT-9686** (moderate confidence, overlapping with APT41/UNC5174 tradecraft). Exploitation began as early as late November 2025; Cisco became aware of the attacks on 2025-12-10, and CISA added the CVE to its Known Exploited Vulnerabilities catalog on 2025-12-17 with a remediation deadline for federal civilian agencies. No workaround existed at disclosure - Cisco shipped fixed AsyncOS releases in mid-January 2026, roughly seven weeks after exploitation began.

Once in, the actor planted **AquaShell**: a lightweight Python backdoor created by decoding an embedded data blob into a modified copy of the appliance's own `index.py` web-server file, which then executes attacker-supplied, encoded shell commands sent via unauthenticated HTTP POST requests. The actor paired AquaShell with **AquaTunnel** (a ReverseSSH-based tunnel), the open-source **Chisel** tunneling tool, and a purpose-built log-scrubbing utility, **AquaPurge**, to maintain covert, long-term access while erasing evidence of the intrusion.

## Why this matters for detection

This is a zero-click, pre-authentication path to **root** on a device that sits inside the trust boundary by design and is rarely monitored with endpoint-grade telemetry. Because the backdoor is embedded inside a legitimate AsyncOS web-server file rather than dropped as a standalone malicious binary, file-hash and static-signature detection is unlikely to catch it - `index.py` on the appliance is expected to exist and run. Detection has to rely on: (1) the appliance's own HTTP access logs for POST requests to the Spam Quarantine endpoint from unexpected sources, (2) OS-level process/command auditing on the appliance itself (not enabled by default on most AsyncOS deployments), and (3) unexpected outbound tunneling traffic (SSH/Chisel-style) originating from what should be a mail-relay-only device.

## Detection Guidance

```yaml
title: Cisco AsyncOS Spam Quarantine Exploitation - AquaShell Backdoor Indicators
status: experimental
description: >-
  Detects post-exploitation indicators of CVE-2025-20393 on Cisco Secure
  Email Gateway/Secure Email and Web Manager appliances, consistent with
  UAT-9686's AquaShell backdoor: unexpected shell/interpreter children of
  AsyncOS web-server processes, or outbound reverse-tunnel connections
  (AquaTunnel/Chisel) from an appliance that should only relay SMTP.
references:
  - https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-sma-attack-N9bf4.html
  - https://blog.talosintelligence.com/uat-9686/
  - https://thehackernews.com/2025/12/cisco-warns-of-active-attacks.html
  - https://www.bleepingcomputer.com/news/security/cisco-finally-fixes-asyncos-zero-day-exploited-since-november/
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
author: Aryan
date: 2027-01-01
tags:
  - attack.initial_access
  - attack.t1190
  - attack.persistence
  - attack.t1505.003
  - attack.command_and_control
  - attack.t1572
  - attack.defense_evasion
  - attack.t1070.002
logsource:
  category: process_creation
  product: linux
  definition: 'Requires OS-level command auditing (auditd) on the Cisco Secure Email Gateway/Secure Email and Web Manager appliance; not enabled by default and distinct from native AsyncOS mail-flow logs'
detection:
  selection_unexpected_webserver_child:
    ParentImage|contains:
      - 'asyncos'
      - 'index.py'
    Image|endswith:
      - '/sh'
      - '/bash'
      - '/python'
  selection_reverse_tunnel_egress:
    Image|contains:
      - 'chisel'
      - 'reversessh'
    Initiated: 'true'
  condition: selection_unexpected_webserver_child or selection_reverse_tunnel_egress
  timeframe: 15m
  # A shell/interpreter spawned as a child of the AsyncOS web-server process
  # on a stock Secure Email Gateway appliance has no legitimate cause
falsepositives:
  - Cisco TAC-directed diagnostic sessions or scheduled AsyncOS software updates
  - Legitimate outbound SMTP relay traffic (filter to non-SMTP ports/protocols to avoid confusing this with normal mail delivery)
level: critical
```

## Prevention

- Patch Secure Email Gateway and Secure Email and Web Manager appliances to the fixed AsyncOS releases immediately; there was no workaround for CVE-2025-20393 prior to the patch.
- Disable the Spam Quarantine feature, or restrict it so it is never directly reachable from the internet, unless it is explicitly required - this is the exposure UAT-9686 depended on.
- Enable OS-level command/process auditing on the appliance itself, not just native AsyncOS mail-flow logging, so a root-level command-execution chain leaves an independent forensic record.
- Treat any appliance that was internet-exposed with Spam Quarantine enabled before patching as potentially compromised: check for a modified `index.py`, unexpected outbound SSH/Chisel tunnels, and gaps in local logs consistent with AquaPurge activity, and rebuild from a known-good image rather than trusting an in-place cleanup.

*See also: [UAT-9686 - China-Nexus Espionage Actor Behind the AquaShell Cisco Email Security Backdoor](/actors/uat-9686/) for the actor's broader behavioral pattern.*
