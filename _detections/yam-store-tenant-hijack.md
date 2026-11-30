---
title: "YAM Store - Cloud Tenant Takeover via Stolen Secrets and PnP Management Shell Abuse (Threat Brief)"
layout: default
---

## Overview

On 2026-10-14, Microsoft's Digital Crimes Unit and Health-ISAC disclosed and legally disrupted **YAM Store**, an underground marketplace Microsoft tracks as **Storm-3119** that sells compromised and fraudulently-obtained Microsoft 365, Azure for Education, and Google Workspace tenants to other criminals. YAM Store does not phish victims itself - it operates a reconnaissance-to-takeover pipeline: Flask-based tooling run over Tor identifies and profiles candidate cloud tenants, stolen client secrets are then used to silently reset passwords and reassign licenses through application-only admin panels, and a compromised Global Administrator account is used to register the **PnP Management Shell** service principal and grant it broad Microsoft Graph permissions - converting a trusted, legitimate first-party Microsoft application into a persistent, high-privilege foothold. SharePoint and OneDrive in the hijacked tenant are then used for bulk hosting of phishing content sold on to downstream kit operators (Storm-2990's CoGUI, Haozi, and Iron Man System), which Microsoft links to over one billion phishing messages sent to 75,000+ organizations since January 2026. A federal court order (Southern District of Florida) let Microsoft seize and redirect the marketplace's domains, disabling over 20,000 YAM Store-associated accounts.

## Why this matters for detection

Most defenses here focus on the phishing page a victim ultimately sees, but that layer rotates constantly across dozens of resold kits and templates. The chokepoint that doesn't rotate is the **tenant-takeover step**: registering or re-consenting the PnP Management Shell service principal with broad Graph permissions is a rare, specific administrative action that almost never happens as part of routine cloud administration, and it occurs *before* any phishing infrastructure is even provisioned in the hijacked tenant. A Global Administrator account granting this service principal new permissions - particularly shortly after a password reset or new sign-in from an unfamiliar location - is a far higher-confidence signal than anything downstream kit-level IOCs can offer, and it catches the compromise at the supply-chain layer rather than at the point an end victim is already being phished.

## Detection Guidance

```yaml
title: Global Admin Registers or Re-Consents PnP Management Shell with Elevated Graph Permissions
status: experimental
description: >-
  Detects a Microsoft Entra ID Global Administrator account adding or
  re-authorizing the PnP Management Shell service principal with broad
  Microsoft Graph application permissions, consistent with the YAM Store
  (Storm-3119) cloud-tenant-takeover pipeline used to resell hijacked
  Microsoft 365/Azure tenants to downstream phishing-kit operators.
references:
  - https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime
  - https://www.securityweek.com/microsoft-disrupts-chinese-language-phishing-market-behind-1b-messages/
  - https://www.helpnetsecurity.com/2026/10/15/microsoft-disrupting-phishing-kits-marketplace-yam-store/
author: Aryan
date: 2026-11-30T00:00:00.000Z
tags:
  - attack.persistence
  - attack.t1098.003
  - attack.initial_access
  - attack.t1078.004
logsource:
  product: azure
  service: azureactivity
  definition: >-
    Correlate Entra ID / Microsoft 365 Unified Audit Log entries for
    service principal creation and Graph permission grants against
    sign-in and credential-reset activity for the same Global
    Administrator account
detection:
  selection_service_principal_action:
    Operation:
      - 'Add service principal.'
      - 'Add app role assignment to service principal.'
      - 'Add OAuth2PermissionGrant.'
    ServicePrincipalName|contains: 'PnP Management Shell'
  selection_actor_is_global_admin:
    ActorRole: 'Global Administrator'
  filter_known_admin_automation:
    InitiatingUserOrApp|endswith: '@knownautomation.onmicrosoft.com'
  condition: selection_service_principal_action and selection_actor_is_global_admin and not filter_known_admin_automation
  timeframe: 24h
  # Escalate to critical if the same admin account also triggered a
  # password reset or license reassignment operation within the prior 1h
falsepositives:
  - Legitimate SharePoint/Microsoft 365 administrators intentionally provisioning PnP Management Shell for scripted site administration
  - Scheduled tenant-hardening automation that re-consents first-party management applications after a policy change
level: high
```

## Prevention

- Restrict consent to the PnP Management Shell (and other high-privilege first-party multi-tenant apps) via admin consent workflows and Conditional Access, rather than leaving tenant-wide user consent enabled.
- Alert on any Global Administrator account action that grants or re-grants broad Graph API permissions to a service principal, correlated against recent password resets, license changes, or sign-ins from unfamiliar locations for that same admin.
- Require phishing-resistant MFA and strict Conditional Access on all Global Administrator accounts - YAM Store's pipeline depends on first obtaining usable admin-level credentials via stolen client secrets.
- Periodically audit service principal permission grants tenant-wide, since this technique's value to the attacker is a *durable, low-visibility* foothold that outlives any single password reset.

*See also: [Storm-3119 / YAM Store - Chinese-Speaking Initial Access Broker Behind a Billion-Message Phishing Supply Chain](/actors/storm-3119-yam-store/) for the actor's broader behavioral pattern.*
