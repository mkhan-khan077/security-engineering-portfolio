# Sigma Detection Rules — Detection-as-Code Practice

Written and validated using sigconverter.io (free, open-source Sigma-to-SPL
converter built on the pySigma library) — each rule is checked by converting
it to Splunk SPL to confirm the logic matches what a real correlation search
would look like. Rules translate detection logic I already know from
hands-on Splunk work into the vendor-agnostic Sigma format.

## 1. Failed Login Attempt (Windows Event ID 4625)

**Splunk equivalent:** the base filter behind a brute-force correlation
search — flags every failed login event as a candidate for further
aggregation. Written and validated using sigconverter.io (free, open-source
Sigma-to-SPL converter built on the pySigma library) — confirmed to convert
cleanly to real Splunk SPL.

```yaml
title: Failed Login Attempt
id: 8f3b2a1c-4d5e-4f6a-9b7c-1a2b3c4d5e6f
status: experimental
description: Detects a failed login attempt (Windows Event ID 4625). Intended to be paired with a Sigma correlation rule to alert on 5+ occurrences per user within 1 hour.
author: Marriam Khan
date: 2026-08-01
logsource:
  category: authentication
  product: windows
detection:
  selection:
    EventID: 4625
  condition: selection
falsepositives:
  - Users who have forgotten their password and are retrying manually
level: medium
tags:
  - attack.credential_access
  - attack.t1110
```

**Converted Splunk SPL (confirmed working output):**
```
EventID=4625
```

**Section-by-section breakdown:**
- `logsource` — declares what kind of data this rule applies to (Windows
  authentication logs); this is what makes Sigma vendor-agnostic — the same
  rule can later be converted to Splunk, Sentinel, or Elastic syntax
- `detection.selection` — the actual filter condition: Event ID 4625 is the
  standard Windows "failed logon" event
- `falsepositives` — documents known legitimate causes of the alert, a
  standard field reviewers expect in real detection content
- `tags` — maps the rule to MITRE ATT&CK (T1110 = Brute Force)

**A note on aggregation/thresholds:** an earlier draft of this rule
included inline count/threshold logic (`condition: selection | count() by
user > 5`) directly in the `condition` field. The Sigma spec has since
deprecated that pipe-based aggregation syntax in favor of a separate
**Sigma correlation rule** — a distinct rule type that references one or
more base detection rules (like this one) and defines the aggregation,
grouping, and threshold logic independently. This keeps the base detection
rule reusable across multiple correlation patterns.

## 2. Leaked Credential Alert (Dark Web Monitoring)

**Splunk equivalent:** at Deloitte, I onboarded Matchlight (dark web
monitoring) as a data source into Splunk and configured alerting on it —
this rule models that real detection: flagging any alert Matchlight
generates indicating a client credential or asset was found exposed on the
dark web, so it reaches the SOC as a high-priority event.

```yaml
title: Dark Web Leaked Credential Alert
id: 3d9f7c21-6b4a-4e8d-a1f2-9c8b7a6d5e4f
status: experimental
description: Detects an alert from dark web monitoring tooling (e.g., Matchlight) indicating a potential credential or asset exposure, requiring immediate SOC triage.
author: Marriam Khan
date: 2026-08-01
logsource:
  category: threat_intel
  product: matchlight
detection:
  selection:
    AlertType: "credential_exposure"
  condition: selection
falsepositives:
  - Test or sample alerts generated during tool configuration/tuning
level: high
tags:
  - attack.credential_access
  - attack.t1589.001
```

**Converted Splunk SPL:**
```
AlertType="credential_exposure"
```

**Why this one matters more than a generic example:** most Sigma rule
examples online are Windows-log-focused. This one is grounded in a real
data source I've personally onboarded and alerted on in production — it's
a stronger, more specific talking point than a textbook example, and shows
I can apply Sigma's structure to a non-standard log source, not just
copy a well-known template.

## 3. Suspicious PowerShell Command-Line Execution

**Splunk equivalent:** a search using wildcard/`contains`-style matching
against a command-line field — the same pattern shown in Query 5 of the KQL
practice file (`EventNarrative contains "flooding"`), applied here to a
security-relevant text field instead of storm data. This is one of the
most common real-world Sigma rule categories, since attackers frequently
use PowerShell with obfuscation or download flags to evade detection.

```yaml
title: Suspicious PowerShell Encoded Command Execution
id: 5a2e8f14-7c3d-4b9a-8e1f-6d4c3b2a1f9e
status: experimental
description: Detects PowerShell execution using the -EncodedCommand or -enc flag, commonly used to obfuscate malicious commands and evade detection.
author: Marriam Khan
date: 2026-08-01
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '-EncodedCommand'
      - '-enc '
      - '-e '
  condition: selection
falsepositives:
  - Legitimate administrative scripts that intentionally use encoded commands
level: high
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense_evasion
  - attack.t1027
```

**Converted Splunk SPL (confirmed working output):**
```
Image="*\\powershell.exe" CommandLine IN ("*-EncodedCommand*", "*-enc *", "*-e *")
```

**Section-by-section breakdown:**
- `Image|endswith` — a field modifier; matches any process path ending in
  `powershell.exe`, regardless of the full install path
- `CommandLine|contains` — a list under a single field modifier means "match
  if the field contains ANY of these values" (an implicit OR) — the
  converter rendered this as Splunk's `IN (...)` operator with wildcards,
  which is functionally equivalent to a chain of OR'd wildcard matches
- Two ATT&CK technique tags — this rule maps to both Execution (T1059.001,
  PowerShell) and Defense Evasion (T1027, obfuscated files/information),
  since encoded PowerShell commands serve both purposes simultaneously

---

## Summary

These three rules progress from a single exact-match filter, through a
non-standard threat-intel log source grounded in real Deloitte production
work, to multi-value pattern matching with field modifiers — covering the
core Sigma detection patterns most commonly asked about in detection
engineering interviews. All three were written by hand and validated by
converting to real, working Splunk SPL using sigconverter.io (free,
open-source, built on the pySigma library). Practiced ahead of interviews
for SIEM content development and threat detection engineering roles.




