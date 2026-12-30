# Temporary Privilege Audit

Audit sensitive access against temporary approvals and session revocations. The CLI reads local JSONL evidence and produces a Markdown report and an optional structured JSON report. It runs offline with Python 3.11+ and the standard library.

## Try it in one command

```sh
python -m identity_audit analyze --input examples/synthetic
```

The [synthetic example](examples/synthetic) produces four rule violations, one evidence gap, one authorized access and one denial. See the [example report](examples/synthetic-report.md). Each finding includes the access event ID and, where available, the approval or revocation ID.

```sh
python -m identity_audit analyze --input examples/synthetic --report audit.md --json-out audit.json
```

The CLI exits `0` after a successful analysis. With `--fail-on-violations`, it exits `1` if a rule violation is found. Input, validation and output errors exit `2`. Output paths must be new files.

## Bring your own evidence

Place the following feeds in one directory. Use one UTF-8 JSON object per line. Full examples are in the synthetic fixture directory.

| File | `type` | Required fields in addition to the common fields |
| --- | --- | --- |
| `approvals.jsonl` | `approval` | `grant_id`, `scope`, `expires_at` |
| `access.jsonl` | `access` | `session_id`, `scope`, `outcome` (`allow` or `deny`); `grant_id` is optional |
| `revocations.jsonl` | `revocation` | `session_id` |

Common fields are `version` (integer `1`), `type`, `id`, `actor`, `time`, and `origin` (`observed` or `synthetic`). `actor` means the identity that received the grant, made the access, or had its session revoked. Use consistent, opaque actor and session identifiers across feeds. `scope` is a stable resource identifier. Use timestamps with offsets, such as `2026-01-01T09:02:00Z`. Never put bearer tokens, passwords or production secrets in the feeds.

```json
{"version":1,"type":"access","id":"evt-42","time":"2026-01-01T09:02:00Z","origin":"observed","actor":"employee-01","session_id":"session-01","grant_id":"grant-01","scope":"finance-summary","outcome":"allow"}
```

## What the audit checks

- An allowed access at or after a session revocation, for the same actor and session.
- An allowed access before approval starts or at or after the documented expiration.
- An allowed access whose cited approval covers a different actor or scope.
- An allowed access with no matching approval in the supplied evidence. This is an evidence gap.

Synthetic and observed events are correlated separately. The CLI sorts by timestamp, deduplicates identical events and rejects conflicting event IDs. An absent feed is reported explicitly. With no revocation feed, an otherwise valid approval is counted separately as revocation unverified. A present feed can still be incomplete. The CLI trusts the timestamps, origin labels and attribution supplied by the exporter; its conclusions apply to those records.

## Run the original lab

```sh
python -B run_exercise.py --output .runs/exercise
python -B -m identity_audit analyze --input .runs/exercise/feeds
```

Use a new output directory for each run. The exercise starts two loopback HTTP services, then runs 29 checks covering ordinary access, scoped approval, revocation, and evidence correlation. It shuts the services down on exit. The original `results.json`, `findings.json` and `timeline.jsonl` still export; `feeds/` contains the new audit input format. The live exercise models controls working as designed. The separate, clearly labeled synthetic sample shows what problematic evidence looks like.

To copy and run the exercise under your Ubuntu WSL home directory, run `bash deploy_wsl.sh` from WSL. Windows PowerShell can enter the default Ubuntu distribution with `wsl -d Ubuntu`. The standard `run_exercise.py` command works on Windows and Linux.

## Tests

```sh
python -B -m unittest discover -s tests -v
```

Tests cover schema validation, time boundaries, source gaps, duplicate and conflicting data, fixture isolation, output, and the complete live lab feeding the audit. GitHub Actions runs the tests and CLI example on Linux and Windows with Python 3.11 and 3.14.
