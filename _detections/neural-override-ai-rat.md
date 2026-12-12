---
title: "Neural Override - Windows RAT That Lets an LLM Plan Its Own Attacks (Threat Brief)"
layout: default
---

## Overview

On 2026-12-02, Unit 42 (Palo Alto Networks) published analysis of **Neural Override**, a Python-based Windows remote access trojan controlled through a Telegram bot that - unlike prior "AI-assisted" malware, which uses an LLM to help an operator write code or craft lures - can run an **autonomous attack loop**: every ~300 seconds, a background thread collects host recon data (hostname, OS, running processes, disk usage) and sends it to a large language model hosted on OpenRouter, which returns a next action for the malware's dispatcher to execute, without a human in the loop.

Unit 42 tracked five builds spanning roughly a month (first seen 2026-07-08), evolving from an eight-command Telegram bot into a framework claiming 61 capabilities - including a jump from 19 to 61 in under 24 hours, which researchers flag as a possible sign the operator used AI to help write the malware itself. Confirmed-functional capabilities include a home-directory file-encryption/ransom routine, multiple techniques to disable or tamper with Microsoft Defender, Chromium credential/cookie theft, a DDoS flooder, and an XMRig cryptominer module. All five builds reuse the same Telegram bot token, operator chat ID, and (from the second build onward) the same unrotated OpenRouter API key - sloppy operational security that Unit 42 used to link the samples together. Notably, the system prompt also lists `scada_attack` and `apocalypse` commands referencing a `scada_commander.py` module, but Unit 42 found only the trigger/dispatch code - the actual ICS/SCADA protocol logic was never located, and no confirmed real-world victim or SCADA intrusion has been tied to the malware. Roughly two-thirds of the claimed capabilities are empty stubs or simply forward the task back to the LLM at runtime rather than executing real functionality, and even the embedded Monero payment address is truncated and non-functional - a reminder to separate an attacker's stated ambition from demonstrated capability. The operator is unattributed and no nation-state link has been established.

## Why this matters for detection

Neural Override's novelty isn't in any single capability - credential theft, a DDoS module, and a miner are all commodity functions - it's that the **decision of which capability to use, and when, is being made by an LLM rather than a hardcoded script or a human operator**, which means the malware's behavior on a given host can vary run to run even from an identical binary. That makes static, capability-based signatures less reliable than they'd otherwise be. What stays constant across builds is the **infrastructure fingerprint**: a Python process on an endpoint making outbound connections to both `api.telegram.org` (C2 retrieval) and `openrouter.ai` (the autopilot's planning calls) is an unusual combination that most environments have no legitimate reason to produce, and it holds regardless of which capability the LLM decides to invoke next.

## Detection Guidance

```yaml
title: Python Process Beaconing to Both Telegram and OpenRouter APIs (Neural Override Autopilot Pattern)
status: experimental
description: >-
  Detects a python.exe/pythonw.exe process making outbound HTTPS
  connections to both api.telegram.org and openrouter.ai, consistent
  with the Neural Override RAT's dual-channel design: Telegram for
  command-and-control retrieval and OpenRouter for its autonomous
  LLM-driven attack-planning loop (Unit 42, December 2026).
references:
  - https://unit42.paloaltonetworks.com/neural-override/
  - https://gbhackers.com/neural-override-ai-malware/
  - https://securityonline.info/neural-override-rat-ai-telegram/
  - https://letsdatascience.com/news/unit-42-details-neural-override-a-windows-rat-using-llms-to-4e7221f2
author: Aryan
date: 2026-12-12
tags:
  - attack.command_and_control
  - attack.t1102
  - attack.t1071.001
  - attack.execution
  - attack.t1059.006
  - attack.defense_evasion
  - attack.t1562.001
logsource:
  category: network_connection
  product: windows
detection:
  selection_process:
    Image|endswith:
      - '\python.exe'
      - '\pythonw.exe'
  selection_telegram:
    DestinationHostname|contains: 'api.telegram.org'
    Initiated: 'true'
  selection_openrouter:
    DestinationHostname|contains: 'openrouter.ai'
    Initiated: 'true'
  condition: selection_process and (selection_telegram and selection_openrouter)
  timeframe: 15m
  # Correlate: same ProcessGuid hitting both destinations, or a
  # periodic ~300s cadence to openrouter.ai from the same process
falsepositives:
  - Legitimate Python-based automation or chatbot development/testing that happens to use both Telegram's Bot API and OpenRouter in the same script - verify script provenance and developer context
  - Data science or AI-tooling environments where Python scripts routinely call OpenRouter-hosted models for unrelated work
level: high
```

## Prevention

- Treat direct outbound connections to LLM-routing APIs (OpenRouter, and similar aggregators) from unexpected or unapproved processes as worth investigating - this is an emerging C2/decision channel, not just productivity-tool traffic, and egress policy for most environments doesn't yet account for it.
- Don't assume AI-themed malware coverage means novel capability - Neural Override's actual damage potential comes from conventional commodity functions (credential theft, Defender tampering, cryptomining); patch and harden against those as you normally would rather than treating "AI-powered" as a new threat category requiring new controls.
- Restrict or monitor Python interpreter execution on endpoints where it isn't an expected part of the software inventory - a bare `python.exe`/`pythonw.exe` making external network calls on a standard user workstation is itself a useful, LOLBin-adjacent signal.
- Maintain current Microsoft Defender tamper protection and alert on attempts to disable or modify Defender configuration, since defense-evasion against the built-in AV is one of this family's confirmed-functional capabilities.
