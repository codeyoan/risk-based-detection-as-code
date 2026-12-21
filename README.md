# Risk-Based Detection-as-Code

A Python prototype that connects synthetic Microsoft Entra ID and Microsoft 365 audit events to the account they affect. It applies YAML detection rules, adds up risk points within a rolling time window, and produces an incident that shows which records contributed to the score.

**Demo result:** Three synthetic audit events become one 45-point incident. The analyst summary shows which account was affected, who performed each action, and which records contributed to the score.

A help desk password reset can be routine, and a mailbox forwarding change can be legitimate. When both happen to the same account within a short period, it helps to review them together. I built this demo to see how separate audit records could become one incident an analyst can trace back to the original events. The demo uses fictional Stark Industries data and requires no Microsoft tenant or credentials.

To try it locally, see [Run the demo](#run-the-demo).

## How it works

```mermaid
flowchart LR
    A["Synthetic Entra sign-in and audit logs"] --> B["Normalize events"]
    C["Synthetic Exchange inbox rule log"] --> B
    D["Synthetic directory lookup"] --> B
    B --> E["Deduplicate and group by affected identity"]
    E --> F["Score matching events in a rolling window"]
    G["YAML rules and threshold"] --> F
    F --> H["Build an incident at the first threshold crossing"]
    H --> I["JSON output or analyst summary"]
```

1. **Read the saved events.** The demo loads three JSON files from `fixtures/`: an Entra sign-in, an Entra admin password reset, and an Exchange inbox rule. These files stand in for the records a telemetry connector would deliver.
2. **Normalize the records and resolve the account.** Entra calls its event ID `id`, while Exchange uses `Id`. Both become `event_id`. The Exchange record identifies its mailbox owner by sign-in name, so the demo looks up that name in a synthetic directory and uses the same account ID as Entra. On a password reset, the administrator is the `actor_id` and the account whose password changed is the `target_id`.
3. **Group by affected account.** The engine keeps one copy of each identical record using `source` and `event_id` together. Conflicting records with that same key raise an error. It orders events by when they happened and groups them under the target account when there is one. A sign-in uses the actor's account.
4. **Score the timeline and build the incident.** The engine compares each event to the rules in `rules.yaml`. At each event, it removes points from contributions older than the configured window and adds points from any new matches. Exactly 60 minutes still counts with the default settings. When the score first reaches 45, the engine saves the score, rule matches, and timeline from that window. That evidence remains available if the score drops later.

## Demo timeline

| Time (UTC) | Event affecting Alex | Points | Evidence |
| --- | --- | ---: | --- |
| 14:25 | Successful admin password reset | 10 | `ENTRA-001` retains the administrator as actor and Alex as target. |
| 14:30 | Successful sign-in | 0 | The sign-in supplies timeline context. |
| 14:35 | Successful mailbox rule with external forwarding | 35 | `EXCHANGE-001` records `archive@example.net` as the forwarding destination. |

At 14:35, the reset is 10 minutes old, so its 10 points still count. The forwarding rule adds 35 and Alex reaches the threshold of **45 points**. The incident output is available as JSON for scripts and as a text summary for an analyst. Selected fields from the JSON output:

```json
{
  "affected_identity": "b0000000-0000-4000-8000-000000000001",
  "triggered_at": "2025-01-15T14:35:00Z",
  "risk_score": 45,
  "risk_threshold": 45,
  "window_minutes": 60
}
```

The full output includes the incident ID, the triggering event, both rule IDs and contribution amounts, and the three-event timeline.

## How an analyst can use the incident

The summary shows which account to investigate and why it reached the threshold. Here is the output from `main.py --incidents --format text`:

```text
alex.chen@starkindustries.com | 45/45 points
Affected account ID: b0000000-0000-4000-8000-000000000001
Incident ID: 1a700753-3e22-5f27-bdff-1d3ba367da32
Triggered: 2025-01-15T14:35:00Z | Window: 60 minutes

Time (UTC)        Points  Activity and evidence
14:25:00              10  Password reset by helpdesk.admin@starkindustries.com
                          entra_id/a0000000-0000-4000-8000-000000000002 [ENTRA-001]
14:30:00               0  Sign in
                          entra_id/a0000000-0000-4000-8000-000000000001
14:35:00              35  Mailbox forwarding rule created to archive@example.net
                          m365_exchange/a0000000-0000-4000-8000-000000000003 [EXCHANGE-001]
```

- **Start with the affected account and the timeline.** Alex is the account to investigate. The reset row identifies the help desk admin who took the action. In a live environment, I’d use the time and actor to look for a matching help desk ticket.
- **Check what drove the score.** The forwarding rule contributed 35 of the 45 points. I’d use the destination and Exchange event ID to confirm the rule details and check whether an approval covered that mailbox, destination, and time. The sign-in is useful context and has zero points. Its Entra event ID gives me a place to check the device and authentication details in the source log.
- **Use the score to prioritize review.** The score explains which rule matches brought the case to an analyst. Whether the forwarding was authorized, whether any mail was sent, and whether the account was compromised would come from the investigation. Both output formats use the same incident record, so a script consuming the JSON can access the same evidence.

## Rule and window decisions

[`rules.yaml`](rules.yaml) defines rule matching, points, internal domains, the score threshold, and the window. The demo weights make the two contributing activities fall below the threshold individually and reach it together. They are starting hypotheses for the synthetic scenario.

The 60-minute window is a configurable starting point for this identity-to-mailbox scenario. A shorter window reduces the chance of combining unrelated activity but can miss related events farther apart. A longer window can capture slower activity while allowing more routine events to accumulate. With a 45-minute gap between the reset and forwarding event, a 30-minute window scores 35 and a 60-minute window scores 45. With a 90-minute gap, the score reaches 45 only with the 120-minute window among those three settings. For a production rollout, compare windows on representative labeled incidents and routine activity, and measure ingestion delays separately.

## Regression tests and CI

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

The regression suite has **16 passing cases**. The tests specify which events to send to the engine and what result to expect. Some start with the same fixtures as the demo and change one part, such as the destination or timestamp. Others mix in events for more accounts. Pytest runs each case and reports whether the actual result matches the expected result.

| Example test input | Expected result |
| --- | --- |
| Alex's original reset, sign-in, and external forwarding rule | One incident at 45 points with two rule contributions and all three timeline events. |
| Alex's timeline with the forwarding destination changed to `archive@STARKINDUSTRIES.COM` | 10 points from the reset and zero incidents. |
| Two copies of the same 35-point forwarding event, with no reset | One contribution, 35 points, and zero incidents. |
| Reset at 14:25 and forwarding at 15:25, then the same test with forwarding one microsecond later | Exactly 60 minutes gives 45 points and one incident. Just outside the window gives 35 points and zero incidents. |
| Interleaved activity for Alex, Morgan, and Casey, including a duplicate, an ID reused across sources, and a forwarding rule Alex creates on Morgan's mailbox | Alex and Morgan each get their own 45-point incident with the expected timeline and exact contributing `(source, event_id)` pairs. Casey's internal forwarding leaves Casey at 10 points with no incident. |
| A mailbox event whose owner is missing from the synthetic directory | The normalizer raises `ValueError` for the unknown identity. |

The suite also checks that the CLI can produce both JSON and text when run from another folder. To run just the mixed-account case:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -k interleaved_accounts
```

See the inputs and assertions in [the regression tests](tests/test_detection_regression.py). [GitHub Actions](.github/workflows/detection-tests.yml) runs the same suite with Python 3.14 on pushes and pull requests. `Pytest` is a required check on `main`.

## Repository layout

| Path | Responsibility |
| --- | --- |
| [`main.py`](main.py) | Loads the demo fixtures and selects timeline, score, or incident output. |
| [`normalization.py`](normalization.py) | Maps Entra and Exchange records and resolves mailbox identities. |
| [`risk_scoring.py`](risk_scoring.py) | Validates YAML rules, groups unique events, and scores the rolling window. |
| [`incidents.py`](incidents.py) | Builds incident records from threshold crossings and formats the analyst summary. |
| [`rules.yaml`](rules.yaml) | Defines the two detection rules and their scoring policy. |
| [`fixtures/`](fixtures/) | Contains synthetic telemetry and the directory lookup. |
| [`tests/`](tests/) | Contains the Pytest regression suite. |

The stack is Python 3.14, PyYAML, Pytest, and GitHub Actions. Runtime and test dependencies are recorded separately in `requirements.txt` and `requirements-dev.txt`.

## Scope and next steps

- The CLI processes a fixed batch of synthetic events. Live ingestion would need source connectors, explicit handling of late arrivals, and monitoring for missing telemetry.
- Identity resolution uses a single-tenant lookup. A production directory integration would need lifecycle handling for renamed accounts, delegated access, and multiple tenants.
- Deduplication is in-memory for one run. The prototype emits the first qualifying incident per identity in each batch. Continuous operation would need durable state and an explicit policy for reopening or grouping repeated incidents.
- The supported event shapes and two rules cover a small part of Entra and Exchange activity. Production tuning would require representative telemetry, labeled outcomes, and analyst feedback on alert volume.

## Run the demo

In PowerShell with Git and Python 3.14 installed:

```powershell
git clone https://github.com/codeyoan/risk-based-detection-as-code.git
Set-Location risk-based-detection-as-code
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe .\main.py --incidents --format text
```

Use `--incidents` on its own to get JSON, `--score` to inspect the current score and first threshold crossing for each account, or run `main.py` without a flag to see the normalized timeline before scoring. The demo command runs Alex's saved scenario. The mixed-account example runs through Pytest. The script resolves fixture paths relative to the project, so it can also run from a different working directory.
