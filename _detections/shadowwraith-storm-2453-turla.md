---
title: "Storm-2453 / ShadowWraith - Secret Blizzard's In-Memory C# Backdoor (Threat Brief)"
layout: default
---

## Overview

On 2026-12-11, Microsoft Threat Intelligence published a reverse-engineering analysis of three .NET tools used by sub-clusters of **Secret Blizzard** (Microsoft's name for Turla, the Russian FSB Center 16-linked espionage actor): **ShadowWraith**, a 64-bit backdoor; **FrostyStash** (aka STOCKSTAY, first exposed by Google Threat Intelligence Group in June 2026), a modular tasking framework; and **FrostyMorph** (aka K1MORPHER), a shared obfuscation library.

Microsoft tracks the operators of ShadowWraith as **Storm-2453** and assesses with *moderate confidence* that it is a Secret Blizzard sub-cluster, targeting networks primarily in **Asia and the Middle East**, alongside continued activity in Ukraine. ShadowWraith's defining capability is that it **dynamically compiles and runs operator-supplied C# source code in memory** - either executed once or compiled into a persistent, reusable module - rather than shipping a fixed set of pre-compiled capabilities. Its C2 traffic is layered: a per-message 256-bit AES key encrypts the payload, the AES key itself is wrapped with RSA, the result is signed with a locally generated key, and a further XOR pass obfuscates the C2-specific transport layer before delivery over HTTP POST. FrostyStash, used by the related Kazuar sub-cluster (targeting Europe, Asia, and South America), coordinates three components - Bridge, Network, and System - that communicate over local window-message IPC and track tasking state in an embedded SQLite database.

## Why this matters for detection

ShadowWraith's core evasion trick - compiling and executing attacker-supplied C# in memory on demand - means the backdoor's actual capabilities never touch disk as a static payload, and each operator-pushed module can look functionally different from the last. That defeats hash- and static-signature-based detection almost by design. What *is* detectable is the mechanism itself: legitimate processes essentially never dynamically load the Roslyn C# compiler (`Microsoft.CodeAnalysis.CSharp.dll`) or spawn `csc.exe` outside of genuine development, build, or scripting-platform activity. A non-development process doing either is a strong behavioral anomaly regardless of which module Storm-2453 happens to push that day. This generalizes beyond ShadowWraith specifically - in-memory C#/.NET compilation ("compile after delivery," ATT&CK T1027.004) is an increasingly common evasion pattern precisely because it sidesteps file-based AV/EDR scanning.

## Detection Guidance

```yaml
title: Non-Development Process Loading the Roslyn C# Compiler or Spawning csc.exe
status: experimental
description: >-
  Detects a process outside normal development, build, or scripting
  tooling dynamically loading the Roslyn C# compiler assembly or spawning
  the C# command-line compiler, consistent with in-memory C# compilation
  techniques used by backdoors such as Storm-2453's ShadowWraith
  (Secret Blizzard/Turla sub-cluster).
references:
  - https://www.microsoft.com/en-us/security/blog/2026/12/11/shadowwraith-frostymorph-reverse-engineering-secret-blizzards-net-arsenal/
  - https://attack.mitre.org/techniques/T1027/004/
  - https://attack.mitre.org/techniques/T1620/
author: Aryan
date: 2026-12-30T00:00:00.000Z
tags:
  - attack.defense_evasion
  - attack.t1027.004
  - attack.t1620
  - attack.command_and_control
  - attack.t1071.001
  - attack.t1573
logsource:
  category: image_load
  product: windows
  definition: 'Requires Sysmon Event ID 7 (ImageLoad) and Event ID 1 (ProcessCreate)'
detection:
  selection_roslyn_load:
    EventID: 7
    ImageLoaded|endswith: '\Microsoft.CodeAnalysis.CSharp.dll'
  selection_csc_spawn:
    EventID: 1
    Image|endswith: '\csc.exe'
  filter_known_dev_tools:
    Image|contains:
      - '\Visual Studio\'
      - '\MSBuild\'
      - '\devenv.exe'
      - '\VBCSCompiler.exe'
      - '\dotnet\'
  filter_known_build_parents:
    ParentImage|endswith:
      - '\MSBuild.exe'
      - '\devenv.exe'
      - '\dotnet.exe'
      - '\VBCSCompiler.exe'
  condition: (selection_roslyn_load or selection_csc_spawn) and not 1 of filter_known_*
  # Escalate priority if followed within minutes by an outbound HTTPS POST
  # to a host with no prior reputation on the originating process/host
falsepositives:
  - PowerShell's Add-Type cmdlet and other legitimate scripts that compile C# snippets at runtime
  - Low-code/RPA platforms and some admin automation tools that use CSharpCodeProvider/Roslyn for scripting features
  - Genuine developer workstations and CI/build agents outside the filtered tool list
level: medium
```

## Prevention

- Baseline which hosts legitimately load the Roslyn compiler or spawn `csc.exe` (dev workstations, build agents, specific automation platforms) and treat any other host doing so as a priority investigation, not just an alert.
- Treat in-memory C#/.NET compilation as a defense-evasion technique in its own right (ATT&CK T1027.004 / T1620) when tuning EDR, not just as benign "PowerShell weirdness" - it is increasingly used specifically because static payload scanning misses it.
- Monitor for the described multi-layer C2 pattern (AES-wrapped-in-RSA, signed, then XOR-obfuscated, over HTTP POST) where network inspection can decode or flag anomalous layered encoding, even without decrypting the payload.
- Apply Microsoft's published detections (`Backdoor:Win64/ShadowWraith.A!dha`, `Backdoor:MSIL/ShadowWraith.B!dha`, and the `HackTool:MSIL/FrostyStash.*` / `FrostyMorph.A!dha` family) and the "Secret Blizzard actor activity detected" Defender for Endpoint alert if running Microsoft Defender.
- Organizations in Asia, the Middle East, Europe, and Ukraine with diplomatic, government, or defense ties should treat Secret Blizzard sub-cluster activity as a standing, not opportunistic, threat given the group's multi-decade focus on this sector.

*See also: [Turla / Secret Blizzard - Russian FSB-Linked Espionage Actor Behind the Cereal Exchange Mail-Interception Toolset](/actors/turla/) for the actor's broader behavioral pattern.*
