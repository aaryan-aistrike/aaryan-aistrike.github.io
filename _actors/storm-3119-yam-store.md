---
title: "Storm-3119 / YAM Store - Chinese-Speaking Initial Access Broker Behind a Billion-Message Phishing Supply Chain"
layout: default
---

## Who they are

Storm-3119 is the Microsoft-tracked cluster behind **YAM Store**, an underground marketplace that sells compromised and fraudulently-obtained Microsoft 365, Azure for Education, and Google Workspace tenants to other criminals. Rather than phishing victims directly, Storm-3119 operates one layer up the supply chain: it harvests and resells cloud infrastructure, which downstream phishing-kit operators - tracked by Microsoft as **Storm-2990** and behind the **CoGUI** (aka NX/FA), **Haozi** (aka Phoenix), and **Iron Man System** kits - then use to send phishing at scale. Microsoft assesses with high confidence that the kit developers are Chinese-speaking, and says the combined ecosystem has been linked to over one billion phishing emails and SMS messages sent to more than 75,000 organizations since January 2026, concentrated against the US and Japan with additional targeting of Australia and India. On 2026-10-14, Microsoft's Digital Crimes Unit and Health-ISAC obtained a federal court order in the Southern District of Florida and used it to seize and redirect domains tied to YAM Store, CoGUI, and Iron Man, disabling more than 20,000 YAM Store-associated accounts and blocking over 100,000 impersonation and fraud domains.

## Behavioral pattern

- **Infrastructure broker, not phisher.** Storm-3119's product is the cloud tenant itself - access is sold with listings varying by account age, subscription tier, and organization type (e.g. `.edu`, `.org`), letting buyers pick infrastructure that best fits their intended lure.
- **Automated reconnaissance-to-takeover pipeline.** Flask-based tooling run over Tor profiles and identifies candidate cloud tenants; stolen client secrets are then used to silently reset passwords, reassign licenses, and escalate privileges through application-only admin panels - no interactive sign-in required.
- **Abuse of a legitimate first-party application for persistence.** Once a Global Administrator account is in hand, operators register the **PnP Management Shell** service principal and grant it broad Microsoft Graph permissions, turning a trusted, pre-existing Microsoft app into a durable access and automation foothold.
- **Fabricated organizational cover.** YAM Store has registered entirely fake nonprofits and supporting websites - apparently with AI-generated content and forged documents - to legitimize new tenant sign-ups rather than relying solely on stolen accounts.
- **Vertically integrated monetization.** A custom DNS platform manages phishing domains, certificates, and Cloudflare routing; a storefront with a sub-reseller tier takes payment in Alipay, WeChat Pay, and USDT (TRC20); and Telegram handles order processing - a full criminal SaaS operation, not an ad hoc group.
- **Downstream kits built for scale and evasion.** Iron Man System alone ships over 2,335 impersonation templates across 139+ countries, with geofencing, fake CAPTCHA gates, and Telegram-bot credential alerting built in; victim data moves over WebSockets to resist static analysis.

## What this means for defenders

The most distinctive - and most detectable - part of this actor's tradecraft isn't the phishing templates downstream customers use (those vary kit to kit and rotate constantly); it's the **tenant-takeover mechanics** upstream: a compromised Global Administrator account registering or re-authorizing the PnP Management Shell service principal and handing it broad Graph permissions is not something that happens in normal administrative activity, and is a much higher-confidence signal than any individual phishing lure. Because YAM Store sells access rather than running campaigns itself, blocking any single downstream kit's domains or lure text will not stop the next buyer - the durable control point is catching the tenant-hijack step before the compromised infrastructure ever gets resold.

*See also: [YAM Store - Cloud Tenant Takeover via Stolen Secrets and PnP Management Shell Abuse](/detections/yam-store-tenant-hijack/) for detection logic.*

**Sources:** [Microsoft Security Blog](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime), [SecurityWeek](https://www.securityweek.com/microsoft-disrupts-chinese-language-phishing-market-behind-1b-messages/), [Help Net Security](https://www.helpnetsecurity.com/2026/10/15/microsoft-disrupting-phishing-kits-marketplace-yam-store/)
