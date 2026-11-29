---
title: "Trigram / OverLord RAT - Forged GitHub Commit Triggers In-Memory RAT via npm Build Hook (Threat Brief)"
layout: default
---

## Overview

On 2026-10-31, a North Korea-aligned cluster that Stormshield tracks as **Trigram** (assessed as a continuation of Proofpoint's UNK_DeadDrop activity) force-pushed a forged commit to `antd-img-crop`, a legitimate Ant Design image-cropping library with roughly 98,000 weekly npm downloads. The commit added a prebuild hook that silently executes whenever a developer runs `npm run build` against the repository - the published npm package itself was never modified, so this compromise lives entirely in the source repository's build tooling rather than anything a registry scan of the package would flag.

The hook deploys the **OverLord** Go-based RAT (macOS/Linux chains) or infostealer functionality (Windows chains). Critically, the second-stage payload runs entirely **in memory** and resolves its command-and-control address by reading a file from an ordinary-looking public GitLab repository acting as a "dead drop" - `gitlab.com/drop-indexings/tasks` per SafeDep's analysis - rather than beaconing to attacker-registered infrastructure that would stand out on a blocklist. The broader Trigram campaign distributes links to this and similar poisoned repositories through ClickFix-style lures that impersonate roughly 50 real AI/Web3 brands (fake recruiter outreach, conference invitations, package-tracking pages).

## Why this matters for detection

This isn't a malicious package - it's a **malicious build step inside a package developers already trust**, which breaks the usual assumption that "diffing the published npm artifact" or "scanning `package.json` for typosquats" is sufficient supply-chain hygiene. The in-memory second stage and the use of a public, legitimate-looking GitLab file as a C2 locator also defeat simple domain/IP blocklisting - the dead-drop URL looks like any other developer pulling a file from GitLab. What's detectable is the *sequence*: a build-tool process (`npm`/`node`/`yarn`) spawning an outbound network connection to a code-hosting raw-file endpoint immediately after a build/install step, especially one that then triggers further child-process or script-interpreter activity rather than simply returning build artifacts.

## Detection Guidance

```yaml
title: Build-Tool Process Fetching Remote Script Content from Code-Hosting Dead Drop
status: experimental
description: >-
  Detects a node/npm/yarn build-tool process making an outbound request to
  a raw-file endpoint on a code-hosting platform (GitHub/GitLab) immediately
  during or after a build lifecycle step, consistent with a prebuild-hook
  supply-chain compromise using a public repository file as a C2 dead drop
  (as seen in the Trigram/OverLord antd-img-crop compromise).
references:
  - https://thehackernews.com/2026/11/trigram-campaign-impersonates-about-50.html
  - https://www.stormshield.com/news/cti-trigram-campaign/
  - https://safedep.io/blog/antd-img-crop-forged-commit-overlord-stealer
author: Aryan
date: 2026-11-29T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1195.002
  - attack.command_and_control
  - attack.t1102.001
  - attack.execution
  - attack.t1059
logsource:
  category: process_creation
  product: linux
detection:
  selection_build_context:
    ParentImage|endswith:
      - '/npm'
      - '/npm-cli.js'
      - '/yarn'
      - '/node'
    ParentCommandLine|contains:
      - 'run build'
      - 'prebuild'
      - 'postinstall'
  selection_dead_drop_fetch:
    CommandLine|contains:
      - 'gitlab.com'
      - 'raw.githubusercontent.com'
      - 'api.github.com'
  selection_followon_execution:
    Image|endswith:
      - '/node'
      - '/sh'
      - '/bash'
    ParentImage|endswith:
      - '/curl'
      - '/wget'
      - '/node'
  condition: selection_build_context and selection_dead_drop_fetch and selection_followon_execution
  timeframe: 5m
falsepositives:
  - Legitimate CI/CD pipelines that fetch build configuration, release assets, or changelogs from GitHub/GitLab raw-file endpoints during a build step
  - Monorepo tooling that intentionally pulls shared scripts or templates from an internal GitLab instance
level: high
```

## Prevention

- Treat build-lifecycle scripts (`prebuild`, `postinstall`, `build`) as untrusted code execution, not metadata - run them in network-isolated CI sandboxes and only allow egress to an explicit allowlist of known package registries/CDNs.
- Pin dependencies to specific commits or signed releases where possible, and alert on force-pushes or history rewrites to any dependency repository your build pulls directly from source rather than from the registry.
- Monitor outbound connections from `npm`/`node`/`yarn` process trees to code-hosting raw-file endpoints during build steps - this traffic pattern is unusual outside of deliberate CI/CD design and is exactly how this dead-drop C2 mechanism hides.
- Train developers to never paste a "verification" or CAPTCHA-prompted terminal command from a recruiter message, conference site, or package-tracking page - this is the ClickFix lure this cluster and many others now rely on for initial execution.

*See also: [UNK_DeadDrop / Trigram - North Korea-Linked Developer-Targeting Cluster Behind the OverLord RAT](/actors/unk-deaddrop-trigram/) for the actor's broader behavioral pattern.*
