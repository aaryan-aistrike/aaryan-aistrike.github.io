---
title: "CVE-2026-123039 - ARMORY CASTLE Chains PHP2Shell with a Check Point Gaia OS Zero-Day to Deploy the TSGA Backdoor (Threat Brief)"
layout: default
---

## Overview

Starting around October 30, 2026, Check Point Research observed intrusions against its own Security Gateway appliances that chained two separate flaws into root compromise. Attackers first used the **PHP2Shell** vulnerabilities (CVE-2026-109618 and CVE-2026-109619 - an out-of-memory corruption and a stale-global-state bug in PHP itself, both CVSS 9.2) to gain unauthenticated code execution through exposed Mobile Access portals on unpatched gateways running R80 through R82.20. From there, they exploited **CVE-2026-123039**, a previously unreported local privilege escalation (CVSS 7.8) in Gaia OS's DynamicCLI service - a background daemon listening on a local socket without authenticating the calling process - to escalate from webshell access to root.

With root, the actor deployed **TSGA** (staged from `/tmp/CPconfigdaemon`) alongside its networking component **TSProxy**, listening on TCP/11072 across all IPv4 interfaces and communicating over a local Unix socket at `/tmp/.p_sock`. Check Point Research assessed that TSGA and TSProxy are modified derivatives of **PhiliKit**, a malware framework previously documented in attacks against Ivanti VPN appliances and linked by ESET to **UNC5221** - the same PRC-nexus cluster this site profiles as **ARMORY CASTLE** (also tracked by CrowdStrike as WARP PANDA), which exploited a BeyondTrust Remote Support zero-day earlier in 2026. Check Point attributes this campaign to that cluster only with low confidence and says an initial-access-broker role or a false-flag operation both remain plausible. Confirmed intrusions hit Israeli organizations first, through internet-facing Mobile Access portals, with roughly two dozen unpatched gateways compromised between October 30 and November 4, 2026; some intrusions escalated into destructive activity against connected VMware ESXi infrastructure. Check Point shipped fixes for the PHP2Shell flaws on October 23 and for the Gaia OS privilege escalation in the November 12 Jumbo Hotfix; CISA added CVE-2026-123039 to its Known Exploited Vulnerabilities catalog on November 13, 2026.

## Why this matters for detection

This is the same actor's second burned zero-day chain of 2026 (after BeyondTrust), and it reinforces ARMORY CASTLE's pattern of treating edge/perimeter appliances - not endpoints - as the primary intrusion surface, then using the appliance's *own* legitimate services (here, the DynamicCLI socket) as the privilege-escalation primitive rather than a generic Linux LPE. Because PHP2Shell gave unauthenticated code execution through a portal that is normally internet-facing by design, perimeter exposure alone was sufficient for initial access - no credential theft or user interaction was required. The pivot from a firewall/gateway appliance into ESXi destruction also means gateway compromise can no longer be treated as contained to the network edge; organizations that virtualize their gateway's management plane or co-locate it on the same hypervisor cluster as other workloads inherit a direct blast-radius path from "firewall webshell" to "VM data loss."

## Detection Guidance

```yaml
title: Check Point Gateway Root Compromise via PHP2Shell-to-Gaia-LPE Chain (TSGA/TSProxy)
status: experimental
description: >-
  Detects indicators of the ARMORY CASTLE / UNC5221-linked PHP2Shell-to-CVE-2026-123039
  exploit chain on Check Point Security Gateways, including the TSGA/TSProxy
  backdoor's staging path, listening socket, and listening port.
references:
  - https://research.checkpoint.com/2026/php2shell-exploitation-on-check-point-gateway/
  - https://thehackernews.com/2026/11/hackers-exploit-php2shell-flaws-in.html
  - https://www.cybersecuritydive.com/news/php2shell-exploited-chained-attacks-check-point/874751/
author: Aryan
date: 2026-12-03T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1190
  - attack.privilege_escalation
  - attack.t1068
  - attack.persistence
  - attack.t1505.003
  - attack.command_and_control
  - attack.t1571
  - attack.impact
  - attack.t1485
logsource:
  product: linux
  category: process_creation
detection:
  selection_backdoor_staging:
    Image|contains: '/tmp/CPconfigdaemon'
  selection_backdoor_socket:
    CommandLine|contains: '/tmp/.p_sock'
  selection_dynamiccli_abuse:
    Image|endswith: '/dynamic_cli'
    ParentImage|contains: '/httpd'
  selection_listening_port:
    DestinationPort: 11072
    Initiated: 'true'
  condition: selection_backdoor_staging or selection_backdoor_socket or selection_dynamiccli_abuse or selection_listening_port
  # Treat selection_backdoor_staging or selection_backdoor_socket as high-confidence alone;
  # correlate selection_dynamiccli_abuse and selection_listening_port with Mobile Access
  # portal exposure and recent PHP worker crashes/restarts for the full chain
falsepositives:
  - Legitimate Check Point support or TAC-directed diagnostic sessions using internal daemon sockets (verify against an open support case)
  - Internal network scanning or monitoring tools that happen to probe TCP/11072 (uncommon, but verify against asset inventory)
level: critical
```

## Prevention

- Patch Check Point Security Gateways and Spark Firewalls to the versions that include both the October 23 PHP2Shell hotfix and the November 12 Jumbo Hotfix Accumulator (which fixes CVE-2026-123039) - patching only one half of the chain leaves the other exploitable.
- Restrict Mobile Access and other administrative portals to known source IP ranges or a VPN-gated management network rather than leaving them broadly internet-facing; PHP2Shell's unauthenticated RCE only has impact where the vulnerable portal is reachable at all.
- Treat any gateway that was internet-exposed and unpatched during the October 30 - November 4, 2026 window as potentially compromised: rebuild from a known-good image and rotate all credentials and certificates the appliance stores, consistent with GTIG's standing guidance for this same actor's prior BeyondTrust intrusions.
- Segment gateway/firewall management interfaces away from the same ESXi cluster or vCenter environment that hosts other production workloads, so that appliance compromise cannot directly cascade into hypervisor-level destruction.

*See also: [ARMORY CASTLE / UNC5221 - PRC-Nexus Espionage Actor Behind the BeyondTrust Remote Support Zero-Day](/actors/armory-castle/) for the actor's broader behavioral pattern.*
