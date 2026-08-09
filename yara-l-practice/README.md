# YARA-L Practice Rules — Translated from Splunk Detection Logic

Written by hand (not platform-tested, since Google SecOps requires a
qualified sales trial with no public sandbox available) to build genuine
YARA-L fluency ahead of a Google SecOps Consultant interview. Each rule
translates detection logic I already know from hands-on Splunk correlation
alert work into YARA-L structure.

## 1. Excessive Failed Logins (Brute Force Detection)

**Splunk equivalent logic:** a correlation search counting failed login
events per user over a rolling window, alerting when the count crosses a
threshold — a pattern I've built and tuned directly in Splunk.

```yara
rule excessive_failed_logins {
  meta:
    author = "Marriam Khan"
    description = "Flags user accounts with excessive failed login attempts within 1 hour"
    severity = "Medium"
    yara_version = "YL2.0"
    rule_version = "1.0"

  events:
    $e1.metadata.event_type = "USER_LOGIN"
    $e1.security_result.action = "BLOCK"
    $e1.principal.user.userid = $user

  match:
    $user over 1h

  condition:
    #e1 > 5
}
```

**Section-by-section breakdown:**
- `meta` — standard metadata: who wrote it, what it does, how severe a match is
- `events` — filters to login events where the security result is a block
  (i.e., a failed login), and captures the acting user into a variable `$user`
- `match` — groups results by `$user`, over a 1-hour rolling window — this is
  what makes it an aggregation rule instead of a single-event rule
- `condition` — `#e1 > 5` counts how many matching events occurred per user
  in that window, and triggers only if more than 5 failed logins happened

---

**Status:** in progress. Google SecOps does not offer a free public sandbox
(unlike the tools used for the KQL and Sigma practice in this portfolio),
so these rules are written and structurally validated by hand rather than
platform-tested. Additional rules to be added as preparation continues.

