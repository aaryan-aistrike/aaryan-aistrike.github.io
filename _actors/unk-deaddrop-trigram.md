---
title: "UNK_DeadDrop / Trigram - North Korea-Linked Developer-Targeting Cluster Behind the OverLord RAT"
layout: default
---

## Who they are

UNK_DeadDrop is a North Korea-aligned threat cluster that Proofpoint has tracked since April 2026, when it sent more than 250 phishing emails to individuals across nearly 100 organizations, mostly in the US, posing as job offers and code-review requests. Proofpoint deliberately tracks it separately from the well-known Contagious Interview cluster: UNK_DeadDrop favors email over LinkedIn for initial contact, and it deploys a different payload family - a modified version of the open-source **OverLord** Go-based RAT framework - rather than Contagious Interview's usual malware set.

In November 2026, Stormshield assessed with high confidence that a newly observed campaign it named **Trigram** is a direct continuation of UNK_DeadDrop. Trigram impersonates roughly 50 real AI and Web3/blockchain brands (including Ritual, Mina, Metis, Mantle, Linea, Fuel, and Webflow) to lure developers in the AI, blockchain, and logistics sectors across Europe and the US into running malicious code on their own machines.

## Behavioral pattern

- **Brand-impersonation social engineering at scale.** Rather than a handful of spear-phishing emails, the cluster spoofs dozens of legitimate, recognizable AI/Web3 project names at once - fake recruitment portals, conference invitations, and package-tracking lures - to maximize the chance a given developer recognizes a brand they already trust or use.
- **ClickFix delivery.** Victims are walked through a fake CAPTCHA or "verification" step that asks them to manually copy and paste a command into their terminal or Run dialog, rather than relying on a malicious attachment or drive-by exploit - a technique that sidesteps most file-based detection because the victim executes the payload themselves.
- **Supply-chain poisoning of a real, trusted package.** On 2026-10-31, the group force-pushed a forged commit to `antd-img-crop`, a legitimate Ant Design image-cropping library with roughly 98,000 weekly npm downloads. The commit added a prebuild hook that silently deployed OverLord whenever a developer ran `npm run build` - the published npm package itself was left untouched, so registry-level scanning of the package would not have caught it.
- **In-memory second stage with a public dead drop for C2.** The initial hook pulls an encrypted second-stage payload that runs entirely in memory and resolves its command-and-control address by reading a file hosted in an ordinary-looking public GitLab repository - a "dead drop" that blends C2 discovery into routine-looking developer-tool traffic.
- **Cross-platform targeting.** The infection chain branches by OS: macOS and Linux developers receive the Go-based OverLord RAT directly, while Windows chains in the broader campaign deliver infostealer functionality aimed at browser credentials and cryptocurrency wallets.

## What this means for defenders

UNK_DeadDrop/Trigram's tradecraft defeats two of the most common controls developers rely on without thinking about it: trust in a familiar brand name, and trust in a dependency that was legitimate yesterday. Because the compromise lives in a prebuild hook rather than the package itself, standard "diff the published package" supply-chain scanning will not catch it - detection has to watch *build-time behavior* (what a `npm run build`/`node` process does right after install) rather than package content alone. Developers and the AI/Web3 sectors specifically should treat any terminal-command-paste prompt from a recruiter, conference site, or CAPTCHA as a live attack vector, not an edge case.

*See also: [Trigram / OverLord RAT - Forged GitHub Commit Triggers In-Memory RAT via npm Build Hook](/detections/trigram-overlord-build-hook/) for detection logic.*

**Sources:** [The Hacker News - Trigram Campaign](https://thehackernews.com/2026/11/trigram-campaign-impersonates-about-50.html), [Stormshield - CTI: Trigram Campaign](https://www.stormshield.com/news/cti-trigram-campaign/), [SafeDep - antd-img-crop Forged Commit Delivers OverLord Stealer](https://safedep.io/blog/antd-img-crop-forged-commit-overlord-stealer), [The Hacker News - North Korean Hackers Turning Developer Tools Into Malware Delivery Channels](https://thehackernews.com/2026/06/north-korean-hackers-are-turning.html), [Cyber Security News - North Korea-Aligned Hackers Abuse GitHub Repositories](https://cybersecuritynews.com/north-korea-aligned-hackers-abuse-github-repositories/)
