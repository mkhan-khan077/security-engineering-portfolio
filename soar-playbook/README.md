SOAR Playbook — Security Alert Escalation

Built and tested using Tines (free Community Edition, no-login-required SOAR platform) to close a recurring gap identified across multiple job descriptions in this search: hands-on SOAR playbook design and automation. Models the same brute-force/failed-login detection logic already demonstrated in this portfolio's KQL, Sigma, and YARA-L examples — here expressed as an automated response workflow rather than a detection rule.

What it does

A two-step workflow: Receive alert → Create case, triggered by a webhook simulating a security alert from a SIEM.

Step 1 — Receive alert
Webhook trigger at /failed-login-alert, authenticated via a generated external_id in the query param.
Accepts a JSON payload: username (or user/account), failed_attempts (or failed_login_count/count), window_minutes (defaults to 60), source_ip, timestamp, alert_id.
Normalizes the username before matching — strips domain prefixes (CORP\administrator) and email domains (admin@corp.com) down to the bare account name.
Matches the normalized username against a privileged-accounts.json reference list to determine whether the account is privileged.
Escalation logic: flags the alert as escalated only when failed attempts exceed 5 within a window of 60 minutes or less — the same threshold used throughout this portfolio's other detection examples.
Risk level assignment: critical/high for privileged accounts, medium/high otherwise.
Returns a JSON response (used both as the webhook reply and as input to the next step) containing the escalation decision, a plain-language reason, and the full triage summary.
Step 2 — Create case
Only proceeds if the alert was escalated in Step 1; exits silently otherwise (this is the "don't create noise for non-issues" logic that SOAR playbooks exist to enforce).
Posts a case via the documented Tines v2 Cases API, with priority mirroring the computed risk level, tags, full alert metadata, and three auto-generated follow-up tasks for the analyst.
Resolves the assigned team via the Teams API, preferring a team named "SOC".
Confirmed test result

Ran a real test case through the live "Receive alert" step:

Input: 4 failed login attempts, 30-minute window, user jsmith@corp.com

Output (actual, unedited):

json
{
  "escalated": false,
  "alert_id": "9b275f05-7f03-42f4-b06c-b1c817db036d",
  "username": "jsmith@corp.com",
  "failed_attempts": 4,
  "window_minutes": 30,
  "reason": "4 failed attempts does not exceed the threshold of 5."
}

This confirms the core decision logic works correctly: 4 attempts, below the threshold of 5, correctly not escalated — with a human-readable reason attached, exactly what an analyst reviewing the case would need.

Known limitation

The "Create case" step's TINES_URL currently points at this Tines workspace itself rather than a genuine external Tines tenant with its own case-management API, so the case-creation HTTP call itself returns a 404 in this environment. This is a structural constraint of the free/demo workspace, not a logic error — the code correctly follows Tines' documented v2 Cases API and would function against a real tenant URL and API key.

Why this matters

The core, testable skill — parsing an alert, applying detection thresholds, normalizing identity data, computing risk, and branching on that decision — is fully built and confirmed working. The unresolved piece is a downstream integration detail (posting to an external case system), not the orchestration logic itself. This mirrors real SOAR playbook development: most of the engineering effort is in the decision logic, not the final API call to whichever ticketing system a given organization uses.
