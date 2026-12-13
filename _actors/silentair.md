---
title: "SilentAir - State-Level Actor Hijacking Asian Telecom Signaling Networks to Intercept SMS 2FA Codes"
layout: default
---

## Who they are

**SilentAir** is a state-level threat actor, publicly named by Nokia-owned telecom security firm Enea on 2026-11-11, that operates from inside compromised signaling infrastructure at mobile network operators across at least six Asian countries. Rather than attacking victims directly, SilentAir abuses the SS7 and Diameter protocols that operators use to route calls and texts between each other - sending forged **UpdateLocation** messages (or their Diameter equivalent) that tell a target's home network the attacker's compromised node is now serving that subscriber's phone. Once the redirect takes effect, the target's calls and SMS - including one-time SMS two-factor authentication codes - route through SilentAir's infrastructure instead of the legitimate network. Enea says it has tracked the activity since early 2025, primarily against Taiwanese subscribers, with additional targeting reaching roughly a dozen more countries and territories in the region, including political and government figures.

## Behavioral pattern

- **Breached, not spoofed, infrastructure.** Enea confirmed the signaling traffic originated from genuinely compromised network elements inside operators, not from externally spoofed SS7/Diameter messages - meaning SilentAir has durable, privileged access inside carrier cores rather than relying on open interconnect weaknesses alone.
- **UpdateLocation-based call/SMS redirection.** The core technique is a forged location-update message that causes a victim's home network to believe a different (attacker-controlled) node is now serving the subscriber, silently rerouting voice and SMS traffic to SilentAir.
- **Targeted SMS 2FA interception.** Enea observed two-factor authentication codes arriving at the hijacked node immediately after a successful diversion for some targets - consistent with attempts to piggyback the redirect into account takeover on other services.
- **Silent SMS for reconnaissance.** Much of the observed traffic was "silent" SMS messages that generate no visible notification on the victim's phone, sent disproportionately at night, apparently used to verify whether a redirection had succeeded.
- **Tentative, low-confidence China link.** Enea assesses with high confidence that SilentAir is a state-level operation, but links it to China-nexus activity only with low confidence, and describes a possible - but unconfirmed - connection to the previously documented **Liminal Panda** telecom-intrusion cluster.
- **Newer GTP-U command channel.** Enea's research also describes a more recent SilentAir variant that hides operator commands inside GTP-U user-data traffic rather than signaling-plane messages, suggesting continued evolution to blend into normal subscriber data flows.
- **Currently disrupted.** Enea states the observed SilentAir activity has been disrupted for now, but cautions the actor's access and techniques could resurface.

## What this means for defenders

SilentAir's intrusion point sits entirely inside telecom-operator signaling infrastructure that most enterprise security teams have no visibility into or control over - an SMS-based 2FA code can be silently intercepted in transit without any compromise of the end user's device, inbox, or password. Organizations that rely on SMS one-time codes for high-value accounts (executives, government affairs, anyone whose SIM is on an affected regional carrier) should treat SMS OTP as a weak factor, not a strong one, and migrate toward phishing-resistant authentication (FIDO2/WebAuthn, authenticator apps bound to the device, or number-matching push) that doesn't depend on the telecom signaling plane at all. For carriers and MVNOs, Enea's guidance is to treat interconnect (IPX) traffic as untrusted by default, inspect signaling that claims to originate from inside their own network, and correlate across SS7, Diameter, and GTP firewalls rather than monitoring each protocol in isolation.

*See also: [SilentAir - SS7/Diameter Signaling Hijack for Call and SMS Interception](/detections/silentair-telecom-signaling-hijack/) for detection logic.*

**Sources:** [Enea - The Enemy Within: Tracking Liminal Panda and SilentAir Through Mobile Networks](https://www.enea.com/insights/the-enemy-within-tracking-liminal-panda-and-silentair-through-mobile-networks/), [Infosecurity Magazine - Hacked Asian Telcos Used to Intercept Taiwanese Calls and Texts](https://www.infosecurity-magazine.com/news/silentair-liminal-panda-telco/), [The Hacker News - SilentAir Hijacks Asian Telecom Networks to Intercept SMS 2FA Codes](https://thehackernews.com/2026/11/silentair-hijacks-asian-telecom.html)
