# Risk-Based Detection-as-Code

A Python prototype that correlates synthetic Microsoft Entra ID and Microsoft 365 audit events by affected identity. It applies version-controlled YAML rules, adds risk points within an event-time window, and produces a JSON incident with the evidence behind the score.

A help desk password reset can be routine. A mailbox forwarding change can also be legitimate. When both affect the same account within a short interval, a security analyst can review them together and see why the combination crossed the threshold. The demo uses fictional Stark Industries data and requires no Microsoft tenant or credentials.

## Run the demo

In PowerShell with Git and Python 3.14 installed:

```powershell
git clone https://github.com/codeyoan/risk-based-detection-as-code.git
Set-Location risk-based-detection-as-code
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe .\main.py --incidents
```

Use `--score` to see each identity's latest score and its first threshold crossing. Run `main.py` without a flag to inspect the normalized timeline before scoring. The script resolves fixture paths relative to the project, so it can also run from a different working directory.

## How it works

```mermaid
flowchart LR
    A["Synthetic Entra sign-in and audit logs"] --> B["Normalize events"]
    C["Synthetic Exchange inbox rule log"] --> B
    D["Synthetic directory lookup"] --> B
    B --> E["Deduplicate and group by affected identity"]
    E --> F["Score matching events in a rolling window"]
    G["YAML rules and threshold"] --> F
    F --> H["Emit an incident with evidence at the first crossing"]
```

1. **Normalize and resolve identity.** The source adapters map different field names into a common event format. The Exchange adapter resolves UPNs through a synthetic directory lookup. The reset is grouped under the affected user while the help desk administrator remains the recorded actor.
2. **Deduplicate and order.** The engine drops identical normalized records that share a source and event ID. Conflicting records with that same key raise an error. Events are ordered by their source timestamps before scoring.
3. **Score and explain.** Every matching rule adds its configured points. The scorer excludes contributions older than the configured window. An event exactly on the boundary still counts. Incidents preserve the threshold-crossing score, rule contributions, and timeline even if newer events later lower the current score.

## Demo timeline

| Time (UTC) | Event affecting Alex | Points | Evidence |
| --- | --- | ---: | --- |
| 14:25 | Successful admin password reset | 10 | `ENTRA-001` retains the administrator as actor and Alex as target. |
| 14:30 | Successful sign-in | 0 | The sign-in supplies timeline context. |
| 14:35 | Successful mailbox rule with external forwarding | 35 | `EXCHANGE-001` records `archive@example.net` as the forwarding destination. |

The result is one incident at **45 points**. Selected fields from the JSON output:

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

## Rule and window decisions

[`rules.yaml`](rules.yaml) defines rule matching, points, internal domains, the score threshold, and the window. The demo weights make the two contributing activities fall below the threshold individually and reach it together. They are starting hypotheses for the synthetic scenario.

The 60-minute window is a configurable starting point for this identity-to-mailbox scenario. A shorter window reduces the chance of combining unrelated activity but can miss related events farther apart. A longer window can capture slower activity while allowing more routine events to accumulate. With a 45-minute gap between the reset and forwarding event, a 30-minute window scores 35 and a 60-minute window scores 45. With a 90-minute gap, the score reaches 45 only with the 120-minute window among those three settings. For a production rollout, compare windows on representative labeled incidents and routine activity, and measure ingestion delays separately.

## Regression tests and CI

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
```

The regression suite has **14 passing cases**. It checks the incident evidence, a benign internal forwarding scenario, separation between identities, exact window boundaries, out-of-order input, duplicate delivery, malformed records, and the incident CLI. [GitHub Actions](.github/workflows/detection-tests.yml) runs the same suite with Python 3.14 on pushes and pull requests. The `Pytest` job is configured as a required check on `main`.

## Repository layout

| Path | Responsibility |
| --- | --- |
| [`main.py`](main.py) | Loads the demo fixtures and selects timeline, score, or incident output. |
| [`normalization.py`](normalization.py) | Maps Entra and Exchange records and resolves mailbox identities. |
| [`risk_scoring.py`](risk_scoring.py) | Validates YAML rules, groups unique events, and scores the rolling window. |
| [`incidents.py`](incidents.py) | Builds incident records from threshold crossings. |
| [`rules.yaml`](rules.yaml) | Defines the two detection rules and their scoring policy. |
| [`fixtures/`](fixtures/) | Contains synthetic telemetry and the directory lookup. |
| [`tests/`](tests/) | Contains the Pytest regression suite. |

The stack is Python 3.14, PyYAML, Pytest, and GitHub Actions. Runtime and test dependencies are recorded separately in `requirements.txt` and `requirements-dev.txt`.

## Scope and next steps

- The CLI processes a fixed batch of synthetic events. Live ingestion would need source connectors, explicit handling of late arrivals, and monitoring for missing telemetry.
- Identity resolution uses a single-tenant lookup. A production directory integration would need lifecycle handling for renamed accounts, delegated access, and multiple tenants.
- Deduplication is in-memory for one run. The prototype emits the first qualifying incident per identity in each batch. Continuous operation would need durable state and an explicit policy for reopening or grouping repeated incidents.
- The supported event shapes and two rules cover a small part of Entra and Exchange activity. Production tuning would require representative telemetry, labeled outcomes, and analyst feedback on alert volume.
