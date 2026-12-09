---
title: "WhiteArmor - Dormant/Legacy-Account VPN Access to Cloud-Storage Exfiltration (Threat Brief)"
layout: default
---

## Overview

**WhiteArmor** is a data-theft extortion group that emerged in October 2026, operating a Tor leak site with a clearnet mirror at whitearmor[.]cc. After an early listing of Whirlpool, the group gained wider attention in November 2026 when it posted Maersk and demanded $5 million in Bitcoin over an alleged 100GB taken from a legacy logistics platform the shipping giant inherited through its acquisition of LF Logistics. Maersk confirmed a breach of that legacy system while disputing the claimed scope and sensitivity of the data, including WhiteArmor's assertion about captured passwords - Maersk says those were stored in protected form.

Unlike most groups profiled here, WhiteArmor has not been linked to any encryptor; it is a data-theft-only operation so far, gaining access through stolen or weak credentials and abuse of valid accounts on VPN/SSO services rather than malware or a disclosed exploit, then exfiltrating through consumer cloud-storage services before applying extortion pressure.

## Why this matters for detection

WhiteArmor's intrusions leave almost nothing for malware- or exploit-signature detection to catch, because there is no malware or exploit doing the initial-access work - just a valid login. The two places this activity is forced to leave a trace are identity logs (a VPN/SSO authentication succeeding on an account that is dormant, legacy, or tied to a system inherited through acquisition - exactly the account category organizations are most likely to under-monitor) and network logs (a subsequent bulk transfer to a consumer cloud-storage endpoint). Neither signal is meaningful alone - legitimate remote access and legitimate cloud-storage use both happen constantly - but the pairing, especially on an account associated with recently-acquired or decommissioned infrastructure, is specific enough to act on.

## Detection Guidance

```yaml
title: Dormant or Legacy-System Account Authenticating via VPN/SSO Followed by Cloud Storage Upload
status: experimental
description: >-
  Detects a VPN or SSO authentication succeeding on an account flagged as
  dormant, legacy, or tied to a decommissioned or recently-acquired system,
  followed by an outbound transfer to a consumer cloud-storage or
  file-sharing endpoint - consistent with WhiteArmor's stolen-credential
  access into legacy/acquired infrastructure and its cloud-storage
  exfiltration pattern.
references:
  - https://www.bleepingcomputer.com/news/security/maersk-confirms-data-breach-as-whitearmor-ransomware-demands-5-million/
  - https://securityaffairs.com/202869/data-breach/whitearmor-demands-5-million-from-maersk-claims-theft-of-100gb-of-data.html
  - https://www.govinfosecurity.com/maersk-probes-ransomware-claim-tied-to-legacy-system-a-33362
author: Aryan
date: 2026-12-09T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1078
  - attack.t1133
  - attack.exfiltration
  - attack.t1567.002
logsource:
  category: authentication
  definition: 'Requires VPN/SSO authentication logs tagged with an account-criticality or system-inventory attribute (dormant/legacy/M&A-inherited) joined against outbound proxy logs via a SIEM pipeline'
detection:
  selection_legacy_account_auth:
    EventType: 'vpn_auth_success'
    AccountTag|contains:
      - 'legacy'
      - 'dormant'
      - 'decommission'
      - 'acquired'
  selection_cloud_upload:
    DestinationHostname|contains:
      - 'mega.nz'
      - 'mega.io'
      - 'dropboxusercontent.com'
      - 'drive.google.com'
      - 'wetransfer.com'
  condition: selection_legacy_account_auth and selection_cloud_upload
  timeframe: 48h
  # Escalate if the authenticating account belongs to a system inherited
  # through a merger/acquisition within the prior 24 months - WhiteArmor's
  # two publicized intrusions both trace back to acquired or legacy
  # infrastructure
falsepositives:
  - Legitimate migration or decommissioning work that intentionally moves data off a legacy system to cloud storage
  - IT staff using personal or approved cloud storage for authorized backup of acquired-system data during integration
level: high
```

## Prevention

- Inventory and tag accounts and systems inherited through mergers and acquisitions, and apply the same credential hygiene, MFA enforcement, and monitoring baseline to them as to core infrastructure - this group has specifically and repeatedly found exactly this gap.
- Proactively screen organizational and newly-acquired-entity credentials against infostealer logs and credential-marketplace feeds, and force resets before stolen passwords get used for initial access.
- Enforce MFA on every VPN/SSO/remote-access gateway with no standing exceptions for legacy, dormant, or service accounts.
- Monitor outbound traffic to consumer cloud-storage and file-sharing domains from accounts or hosts with no legitimate business reason to use them, and treat a bulk transfer from a legacy-tagged account as worth investigating regardless of the destination's reputation.

*See also: [WhiteArmor - Emerging Data-Theft Extortion Group Behind the Maersk/Whirlpool Breaches](/actors/whitearmor/) for the actor's broader behavioral pattern.*
