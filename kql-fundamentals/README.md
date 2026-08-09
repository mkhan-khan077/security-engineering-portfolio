# KQL Practice Queries — Kusto Query Language Fundamentals

Practicing core KQL operators using Microsoft's public sample cluster
(help.kusto.windows.net / StormEvents dataset) to build fluency ahead of
Microsoft Sentinel detection engineering work.

## 1. Filtering

Equivalent to a Splunk `search` filter — narrows results down to rows matching
a specific condition. This is the most fundamental building block of any
detection query: start broad, then narrow to what matters.

```kql
StormEvents
| where State == "TEXAS"
| take 10
```

## 2. Aggregation

Equivalent to Splunk's `stats count by` — groups rows by a field and counts
them. This is how you go from "a list of individual events" to "a summary
that reveals patterns" — the second core building block after filtering.

```kql
StormEvents
| summarize EventCount = count() by State
| order by EventCount desc
```

## 3. Time-bucketed aggregation

This is core to detection logic — instead of grouping by a category like
State, you group by time windows (`bin`) to see how activity changes over
time. This is exactly how a SIEM spots spikes or anomalies: "how many events
happened per day/hour, and does any period stand out?"

```kql
StormEvents
| summarize EventCount = count() by bin(StartTime, 1d)
| order by StartTime asc
```

## 4. Combined filter + aggregation + threshold

This is the actual shape of a real detection rule: filter down to a specific
condition, aggregate to summarize, then apply a threshold to flag only the
results that actually matter. Everything before this was a single building
block — this is those blocks working together.

```kql
StormEvents
| where EventType == "Tornado"
| summarize TotalDamage = sum(DamageProperty) by State
| where TotalDamage > 1000000
| order by TotalDamage desc
```

## 5. String pattern matching

Detection rules frequently need to search inside free-text fields — log
messages, command lines, alert descriptions — rather than matching an exact
value. `contains` is the simplest form of this; KQL also supports full
regex matching (`matches regex`) for more complex pattern detection.

```kql
StormEvents
| where EventNarrative contains "flooding"
| take 10
```

## 6. Threshold-based detection pattern

This is the cleanest example of the actual pattern behind most detection
rules: aggregate activity by an entity, then flag any entity that crosses a
defined threshold. Swap "State" for "user account" or "source IP" and
"EventCount" for "failed logins" or "requests," and this becomes a genuine
brute-force or volumetric-anomaly detection rule.

```kql
StormEvents
| summarize EventCount = count() by State
| where EventCount > 500
| order by EventCount desc
```

---

## Summary

These six queries build from individual operators (filter, aggregate,
time-bucket, pattern-match) up to the combined patterns — filter + aggregate
+ threshold — that make up real Sentinel/Splunk detection rules. Practiced
using Microsoft's public Kusto sample cluster (`help.kusto.windows.net`,
`Samples` database, `StormEvents` table) ahead of hands-on Microsoft Sentinel
analytics rule development.
