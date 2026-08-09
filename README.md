# Security Engineering Portfolio

Marriam Khan — Senior SIEM/Cribl Engineer | 9+ years enterprise security
platform engineering | https://www.linkedin.com/in/marriam-khan-02b71852/ | mkhan.khan077@gmail.com

This repo collects hands-on practice work in detection engineering and SIEM
platform skills, built to close specific gaps identified against real job
descriptions during an active job search. Each folder is self-contained,
with working examples validated against free/open tooling rather than just
documentation summaries.

## What's here

### [`/kql-fundamentals`](./kql-fundamentals)
Six KQL (Kusto Query Language) queries progressing from basic filtering
through time-bucketed aggregation to full threshold-based detection logic —
the same pattern used in real Microsoft Sentinel analytics rules. Practiced
against Microsoft's public sample data cluster and mapped throughout to
equivalent Splunk SPL concepts.

### [`/sigma-rules`](./sigma-rules)
Three Sigma detection rules (the open, vendor-agnostic detection-as-code
standard) covering exact-match filtering, a non-standard threat-intel log
source modeled on real production work, and multi-value pattern matching
with field modifiers. Each rule is validated by converting it to real,
working Splunk SPL using an open-source Sigma converter.

### [`/yara-l-practice`](./yara-l-practice)
YARA-L detection rule structure (Google SecOps / Chronicle's detection
language), translating familiar Splunk correlation logic into YARA-L
syntax. In progress — Google SecOps has no free public sandbox, so these
are written and structurally validated by hand.

## Background

My production SIEM/detection depth is in Splunk and Cribl — I've built and
tuned correlation alerts, onboarded security data sources (including
CrowdStrike, Zscaler, Exabeam, Chronicle, and Matchlight dark web
monitoring), and delivered FedRAMP-aligned Splunk platforms end-to-end.
This repo documents deliberate, recent practice extending that foundation
into adjacent detection-as-code formats and query languages, ahead of
interviews where those specific skills come up.

See also: [`fedramp-siem-pipeline`](https://github.com/mkhan-khan077) for
production-pattern Cribl/Splunk pipeline architecture work.
