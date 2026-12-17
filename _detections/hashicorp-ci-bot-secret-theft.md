---
title: "HashiCorp CI Bot Account Hijack - Secret-Stealing GitHub Actions Workflows Across 12 Repositories (Threat Brief)"
layout: default
---

## Overview

On 2026-12-05, an unidentified attacker took over two HashiCorp automation bot accounts on GitHub - `hc-github-team-secure-vault-core` and `hashibot-web` - and used them to push temporary branches carrying malicious GitHub Actions workflows and Go test files into 12 HashiCorp repositories, including Vault, Packer, and several Terraform provider repos. Rather than modifying anything a registry or release scan would catch, the attacker opened pull requests against these branches so the repositories' own CI pipelines would execute the payload as part of normal test runs. The campaign ran for roughly six hours before the branches were deleted and the pull requests closed, and was first identified and disclosed by application security firm Aikido Security on 2026-12-07.

The injected CI jobs were built to harvest build-time secrets and cloud identity tokens - including, per at least one analysis, printing AWS test credentials in hex-encoded form specifically to dodge GitHub's automatic secret-masking in Actions logs. Reporting differs on how many repositories' secrets were actually exfiltrated to attacker infrastructure (estimates range from four to six of the twelve targeted), but the exposed material reportedly included credentials tied to HashiCorp's release-signing pipeline. HashiCorp urged users to pause automated Terraform and Vault upgrades while it investigated; as of initial disclosure, no evidence had been found of tampering in default branches, published releases, or the production developer website.

## Why this matters for detection

This is a textbook case of **CI-pipeline-as-attack-surface**: the attacker never needed to compromise a release artifact or publish a poisoned package, because a trusted bot account with push/PR access to the build pipeline is functionally equivalent to code execution inside CI. Secret-scanning tooling that only inspects diffs to default/release branches misses this entirely - the payload lived in short-lived branches and now-closed, now-deleted pull requests designed to vanish before anyone went looking. The hex-encoding trick specifically defeats GitHub's built-in secret-masking, which only recognizes known credential formats in plaintext, so logs can leak a token verbatim as long as it's trivially re-encoded. What's left to detect is CI job behavior itself: workflow runs on throwaway branches from automation accounts, combined with job steps that print encoded strings or make outbound network calls that have no legitimate build or test purpose.

## Detection Guidance

```yaml
title: CI Workflow Run on Short-Lived Branch Exfiltrates Encoded Secret-Like Output
status: experimental
description: >-
  Detects a GitHub Actions (or equivalent CI) job, triggered from a
  short-lived/throwaway branch or an automation/bot account, whose log
  output contains long hex- or base64-encoded strings followed by an
  outbound network request to a non-allowlisted endpoint - consistent
  with a hijacked CI bot account exfiltrating build secrets or cloud
  identity tokens while evading platform secret-masking (as seen in the
  December 2026 HashiCorp bot account compromise).
references:
  - https://thehackernews.com/2026/12/hashicorp-urges-users-to-pause.html
  - https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk
  - https://www.bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software/
author: Aryan
date: 2026-12-17T00:00:00.000Z
tags:
  - attack.initial_access
  - attack.t1195.002
  - attack.credential_access
  - attack.t1552.001
  - attack.defense_evasion
  - attack.t1027
  - attack.exfiltration
  - attack.t1567
logsource:
  category: application
  product: github_actions
detection:
  selection_shortlived_branch_run:
    workflow_ref|contains:
      - 'refs/heads/ci/'
      - 'refs/heads/tmp/'
      - 'refs/heads/test/'
    actor|contains:
      - 'bot'
      - 'github-team'
  selection_encoded_output:
    log_line|re: '[0-9a-fA-F]{40,}|[A-Za-z0-9+/]{60,}={0,2}'
  selection_followon_egress:
    step_command|contains:
      - 'curl'
      - 'wget'
      - 'Invoke-WebRequest'
  condition: selection_shortlived_branch_run and selection_encoded_output and selection_followon_egress
  timeframe: 15m
falsepositives:
  - Legitimate integration tests that print encoded test fixtures, mock tokens, or binary blobs as part of normal assertions
  - CI steps that intentionally upload build artifacts or logs to an approved internal endpoint
level: high
```

## Prevention

- Enforce branch protection and required-reviewer rules on CI workflow files themselves, not just on default/release branches - a bot account with push access should not be able to introduce a new workflow or modify `.github/workflows/` without human review, even on a throwaway branch.
- Scope CI secrets as narrowly as possible and rotate release-signing and cloud credentials immediately on any sign of anomalous bot-account activity, including off-hours pushes or unexpected pull requests from automation accounts.
- Don't rely solely on platform secret-masking (GitHub's included) - it only recognizes known plaintext formats, so a hex- or base64-encoded credential in a log line will sail through unredacted.
- Alert on short-lived branches and pull requests opened and closed within minutes to hours by automation/bot accounts, especially where the associated workflow run made outbound network calls - this pattern is unusual for routine dependency bots and release automation.

*No named threat actor has been attributed to this campaign at the time of writing; attribution was not established in public reporting.*
