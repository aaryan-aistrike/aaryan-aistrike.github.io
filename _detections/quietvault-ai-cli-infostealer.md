---
title: "QUIETVAULT - Infostealer That Weaponizes a Victim's Own Installed AI CLI Tools to Hunt Secrets (Threat Brief)"
layout: default
---

## Overview

**QUIETVAULT** is a JavaScript-based credential stealer first disclosed by Google's Threat Intelligence Group (GTIG) on 2025-11-05 in its report on advances in threat-actor use of AI tooling, and referenced again in Mandiant's M-Trends 2026 annual report as an example of AI-enabled credential theft observed in real-world intrusions. It is distributed through compromised or malicious npm packages, and its baseline collection routine is conventional: it scans the infected host for GitHub and npm authentication tokens.

What makes QUIETVAULT notable is the step layered on top of that hardcoded collection. Rather than relying solely on its own static search logic to find every secret worth stealing, QUIETVAULT checks the host for AI command-line tools the victim has already installed - the same agentic coding-assistant CLIs many developers run daily - and issues them a crafted natural-language prompt instructing the tool to search the local filesystem for additional sensitive material: environment files, SSH keys, cloud credentials, and cryptocurrency wallet data. In effect, the malware outsources its own reconnaissance to software the victim trusts and already has permission to run. Once collection finishes, QUIETVAULT exfiltrates everything it found - its own harvested tokens plus whatever the AI tool turned up - by pushing the data to a publicly accessible, attacker-controlled GitHub repository. GTIG has not attributed QUIETVAULT to a specific named threat actor; it is tracked as financially-motivated crimeware distributed via the npm supply chain.

## Why this matters for detection

QUIETVAULT's AI-assisted search step is deliberately hard to distinguish from legitimate developer activity, because it *is* legitimate software: the AI CLI tool being invoked is the same binary the developer installed for their own work, running under its own legitimate process identity. Static detection on "AI CLI tool executed" is a dead end - that's normal, frequent, benign activity on a developer workstation. The signal is in **context and sequence**: a non-interactive, scripted invocation of an AI CLI tool - spawned by Node.js or an npm install/postinstall script rather than a human typing in a terminal - is anomalous on its own, and becomes high-confidence malicious when it's immediately followed by that same process tree pushing a batch of small files to a newly created or unfamiliar GitHub repository. Network destination alone (github.com, api.github.com) is also a dead end, since it's one of the most common legitimate destinations on any developer's machine; the exfiltration only stands out when correlated with the preceding scripted AI-tool invocation.

## Detection Guidance

```yaml
title: Non-Interactive AI CLI Tool Invocation by npm Install Script Preceding GitHub Push
status: experimental
description: >-
  Detects an AI command-line assistant tool being spawned non-interactively
  by Node.js or an npm install/postinstall process, consistent with
  QUIETVAULT-style credential stealers that outsource secret-hunting to
  AI CLI tools already installed on the victim host before exfiltrating
  results to GitHub.
references:
  - https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools
  - https://research.splunk.com/stories/quietvault/
  - https://www.securityweek.com/malware-now-uses-ai-during-execution-to-mutate-and-collect-data-google-warns/
  - https://www.bleepingcomputer.com/news/security/google-warns-of-new-ai-powered-malware-families-deployed-in-the-wild/
author: Aryan
date: 2026-12-05T00:00:00.000Z
tags:
  - attack.credential_access
  - attack.t1552.001
  - attack.collection
  - attack.t1119
  - attack.exfiltration
  - attack.t1567.001
  - attack.t1195.002
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent_npm:
    ParentImage|endswith:
      - '\node.exe'
      - '\npm.cmd'
      - '\npm-cli.js'
  selection_ai_cli_child:
    Image|endswith:
      - '\gemini.exe'
      - '\gemini'
      - '\claude.exe'
      - '\claude'
      - '\copilot.exe'
      - '\cursor-agent.exe'
      - '\q.exe'
      - '\aider.exe'
  selection_noninteractive_flags:
    CommandLine|contains:
      - '--prompt'
      - '-p '
      - '--non-interactive'
      - '--yolo'
      - '--dangerously'
  condition: selection_parent_npm and selection_ai_cli_child and selection_noninteractive_flags
  # Escalate to critical if the same process tree makes an outbound HTTPS
  # call to api.github.com or github.com creating a repo or pushing new
  # content within a 5m window - exfiltration is the confirming signal,
  # not the AI CLI invocation alone.
falsepositives:
  - Legitimate CI/CD pipelines or developer tooling that scripts an AI CLI assistant non-interactively as part of an approved automation workflow
  - Package postinstall scripts that legitimately shell out to a locally configured AI coding assistant for code generation or linting tasks
level: high
```

## Prevention

- Audit npm dependencies before install, especially packages with postinstall scripts - QUIETVAULT's initial foothold is a compromised or malicious package, not exploitation of the AI tool itself.
- Treat any non-interactive, scripted invocation of an installed AI CLI assistant as worth reviewing when it originates from a package install process rather than a developer's own terminal session or an approved CI job.
- Scope AI CLI tool credentials and filesystem permissions as narrowly as practical - a tool built to search the filesystem on request is exactly the capability this malware abuses, so least-privilege limits the blast radius if it's invoked by something other than the user.
- Monitor for outbound pushes of newly created content to unfamiliar or unofficial GitHub repositories from developer endpoints, particularly in the minutes following an npm install.
