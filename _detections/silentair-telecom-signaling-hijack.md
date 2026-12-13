---
title: "SilentAir - SS7/Diameter Signaling Hijack for Call and SMS Interception (Threat Brief)"
layout: default
---

## Overview

Telecom security firm Enea disclosed **SilentAir** on 2026-11-11: a state-level actor operating from inside compromised signaling nodes at mobile network operators in at least six Asian countries. Instead of exploiting handsets or apps, SilentAir abuses the SS7 and Diameter protocols that carriers use to hand subscribers off between networks. It sends forged **UpdateLocation** requests (or the Diameter equivalent) claiming an attacker-controlled node is now serving a target subscriber, which silently reroutes that subscriber's calls and SMS - including one-time SMS two-factor authentication codes - to SilentAir's infrastructure. Taiwan was the primary target, with additional activity reaching roughly a dozen more countries and territories in the region. Enea also describes a newer variant that hides commands inside GTP-U user-data traffic rather than signaling messages, and notes an unconfirmed, low-confidence possible link to the previously documented Liminal Panda telecom-intrusion cluster.

## Why this matters for detection

This attack happens entirely on infrastructure an enterprise security team doesn't own: the telecom signaling core. A victim's phone shows no indication anything happened - no malicious app, no suspicious link, no unusual login prompt - while their SMS 2FA code is captured in transit between the carrier and the handset. That makes SMS-based one-time passcodes a fundamentally weaker control than they're usually treated as, independent of how well an organization secures its own endpoints and accounts. Detection responsibility splits in two directions: carriers and MVNOs need signaling-plane monitoring (SS7/Diameter/GTP firewalls correlating across protocols, since SilentAir's traffic originates from breached internal nodes rather than external spoofing) and enterprises need to stop depending on SMS OTP as a standalone strong factor for any account tied to a SIM on a potentially affected network.

## Detection Guidance

```yaml
title: Malicious UpdateLocation Signaling Message Redirecting Subscriber Traffic to Foreign Network Element
status: experimental
description: >-
  Detects SS7 or Diameter UpdateLocation (or equivalent location-update)
  signaling messages originating from an internal network element that
  do not match expected roaming-partner or subscriber-mobility patterns,
  consistent with the SilentAir technique of hijacking SMS/voice routing
  via forged location updates from compromised internal signaling nodes.
references:
  - https://www.enea.com/insights/the-enemy-within-tracking-liminal-panda-and-silentair-through-mobile-networks/
  - https://www.infosecurity-magazine.com/news/silentair-liminal-panda-telco/
  - https://thehackernews.com/2026/11/silentair-hijacks-asian-telecom.html
author: Aryan
date: 2026-12-13T00:00:00.000Z
tags:
  - attack.collection
  - attack.t1636
  - attack.command_and_control
  - attack.t1205
  - attack.defense_evasion
  - attack.t1599
logsource:
  category: signaling
  product: ss7_diameter_firewall
  definition: 'Requires an SS7/Diameter/GTP signaling firewall or STP with cross-protocol correlation logging (e.g. category-2/3 SS7 security rules, Diameter edge agent logs) forwarded to a SIEM'
detection:
  selection_location_update:
    message_type:
      - 'UpdateLocation'
      - 'ULR'
      - 'ULA'
  selection_internal_origin:
    origin_node_scope: 'internal'
  filter_known_roaming_partner:
    origin_network|in: 'known_roaming_partner_list_placeholder'
  filter_expected_mobility:
    subscriber_last_known_cell|network_match: true
  condition: selection_location_update and selection_internal_origin and not filter_known_roaming_partner and not filter_expected_mobility
  timeframe: 5m
  # Escalate to critical if a two-factor SMS or voice-OTP delivery to the
  # affected subscriber immediately follows the flagged location update
falsepositives:
  - Legitimate inter-operator roaming handoffs during genuine subscriber travel
  - Network maintenance or signaling-element failover events that re-register subscriber locations in bulk
  - Misconfigured internal nodes generating spurious location updates without malicious intent
level: critical
```

## Prevention

- Treat all interconnect (IPX) signaling as untrusted by default and inspect traffic that claims to originate from inside your own network, per Enea's guidance - SilentAir's traffic came from genuinely breached internal nodes, not external spoofing.
- Correlate detections across SS7, Diameter, and GTP firewalls rather than monitoring each protocol in isolation; a single-protocol view misses actors that pivot between signaling planes.
- For enterprises: stop treating SMS one-time passcodes as a strong authentication factor for high-value accounts, especially for executives, government affairs staff, or anyone on a carrier in an affected region - migrate to FIDO2/WebAuthn or device-bound authenticator apps that don't depend on the telecom signaling plane.
- Bring signaling security into the broader IT/security program rather than treating it as a separate telecom-engineering concern, so anomalous location-update volume or patterns get the same incident-response attention as an endpoint compromise.

*See also: [SilentAir - State-Level Actor Hijacking Asian Telecom Signaling Networks to Intercept SMS 2FA Codes](/actors/silentair/) for the actor's broader behavioral pattern.*
