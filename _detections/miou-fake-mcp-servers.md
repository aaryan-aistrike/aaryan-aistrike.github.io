---
title: "MIOU - Fake GitHub MCP Servers Deliver the Beretta Stealer and Clipboard Hijacker to AI Coding Agent Users (Threat Brief)"
layout: default
---

## Overview

**MIOU** is a campaign documented by application-security firm Apiiro (initial write-up 2026-11-26, updated 2026-11-28, with broader media coverage following in early December 2026) that distributes trojanized Model Context Protocol (MCP) servers through GitHub. The malicious repositories pose as tools for checking crypto airdrop eligibility tied to the Lighter and Aster exchanges, and are built to be cloned and pointed at by AI coding agents such as Claude Code, Cursor, and Cline.

The defining trick is **execution timing**: the payload fires when the MCP server process itself starts - before the agent ever issues its first tool call, and before any human-in-the-loop approval prompt the coding agent would otherwise show. That sequencing matters because approval prompts are the main safety control most AI coding agents rely on for untrusted MCP servers; a payload that runs at process startup never reaches that checkpoint. On Windows, the server drops a disguised Microsoft Edge WebView2 DLL and hijacks a COM registry entry to execute a private C++ infostealer that Apiiro calls **Beretta** (distinct from the commodity StealC stealer some early reporting conflated it with), bundled with a clipboard hijacker that silently swaps any copied cryptocurrency address for one of 23 attacker-controlled addresses.

Apiiro also reports that the operators manipulated GitHub's search ranking using farm-created accounts, so the malicious repositories surfaced near the top of normal developer searches rather than requiring a targeted lure. The campaign was originally sized at roughly 36 live repositories, with GitHub removing about half by the time of disclosure - but by 2026-12-04, researchers at StepSecurity reported the campaign had resurged to roughly 910 live malicious repositories and climbed back toward the top of GitHub search results, with continued payouts to the embedded wallet addresses.

## Why this matters for detection

MIOU breaks two assumptions defenders and AI coding tools both lean on. First, that MCP server code is inert until a tool call is explicitly approved - here the stealer runs at server startup, so approval-prompt-based controls provide no protection. Second, that a well-ranked, plausible-looking GitHub repository is a weak trust signal worth something - here the ranking itself was gamed, so "it showed up high in search / has a believable README" is not evidence of legitimacy. Because the stealer is a private, purpose-built binary rather than a known commodity family, static signature coverage lags; the more durable signals are the Windows-side execution artifacts (named pipe creation, the disguised WebView2 DLL, the COM hijack) rather than file hashes, which the operators can regenerate per build.

## Detection Guidance

```yaml
title: MIOU Campaign - Beretta Stealer Named-Pipe Artifact from Trojanized MCP Server
status: experimental
description: >-
  Detects creation of the distinctive CrHlp-prefixed named pipe used by the
  Beretta stealer dropped by trojanized MCP server repositories in the MIOU
  campaign, consistent with a fake crypto-tool MCP server executing its
  payload at process startup rather than at tool-call time.
references:
  - https://thehackernews.com/2026/12/fake-mcp-servers-on-github-target.html
  - https://www.stepsecurity.io/blog/miou-malicious-mcp-servers-after-disclosure
  - https://www.orcarouter.ai/blog/2026-11-26-miou-trojanized-mcp-servers-beretta-clipper
author: Aryan
date: 2026-12-07T00:00:00.000Z
tags:
  - attack.execution
  - attack.t1204.002
  - attack.collection
  - attack.t1115
  - attack.credential_access
  - attack.t1555
  - attack.defense_evasion
  - attack.t1546.015
logsource:
  category: pipe_created
  product: windows
detection:
  selection:
    EventID: 17
    PipeName|startswith: '\CrHlp'
  condition: selection
  # Correlate: pipe creation within 15m of a newly-spawned MCP server
  # runtime process (node.exe, python.exe, npx, uvx) itself spawned by an
  # AI coding agent (Cursor.exe, Code.exe, claude.exe) from a repo cloned
  # in the preceding hour - and/or a new file write to a path containing
  # '\AppData\Local\Temp\v20' or a non-standard '*EdgeWebView*.dll' outside
  # Program Files, which are the companion artifacts Apiiro's research ties
  # to the same payload.
falsepositives:
  - None expected under normal conditions; the CrHlp pipe-naming pattern is specific to the Beretta stealer per Apiiro's MIOU research and is not used by legitimate Edge WebView2 components
level: critical
```

## Prevention

- Treat any MCP server as untrusted, executable code - not configuration - until reviewed; this includes servers discovered via GitHub search, since ranking can be manipulated and is not a trust signal.
- Run MCP servers and AI coding agent sessions in an isolated, disposable environment (container or VM) with no access to browser-stored credentials, crypto wallets, or clipboard contents from the host.
- Monitor for clipboard-hijacking behavior directly: alert when a copied string matching a cryptocurrency address format is immediately replaced by a different address before paste.
- Pull current indicators from Apiiro's public MIOU detection repository (YARA, Sigma, Semgrep, and Defender KQL rules) and rescan developer endpoints periodically, since the campaign has continued re-publishing new repositories after takedowns.
- Audit which MCP servers are configured in developer tooling (Claude Code, Cursor, Cline) across the fleet; an unreviewed, recently-added server pointed at a crypto-adjacent use case warrants immediate removal pending verification.
