# Operations

Daily operation separates scheduled collection, independent health supervision, and database retention. Because the Power BI service only reflects data that was successfully exported and refreshed, operators should always look to the local health site when verifying whether collectors actually ran.

```mermaid
flowchart TB
  schedule["schedule/collectors.json"]
  tasks["Task Scheduler"]
  collector["Collector run"]
  supervisor["Supervisor every 15 minutes"]
  heartbeat["health.Heartbeat"]
  site["Health site"]
  exportJob["Model export"]
  retention["Retention job"]
  schedule --> tasks --> collector --> heartbeat
  tasks --> supervisor --> heartbeat
  heartbeat --> site
  collector --> exportJob
  retention --> collector
```

## Scheduling collectors

Running `src/Register-IdentityTasks.ps1` creates one Windows Scheduled Task per enabled entry in `schedule/collectors.json`, translating each `cronHint` into a native trigger:

| Hint | Trigger |
| --- | --- |
| `daily HH:mm` | Every day at that time |
| `hourly` | Every hour |
| `weekly Sunday HH:mm` | Weekly on that day and time |

`HostProtocol` ships disabled by default. Only enable it for an explicitly authorized list of hosts and pass `-ComputerName` on the task action. Likewise, `Register-IdentityTasks.ps1` does not automatically populate `-DomainController`, `-CaComputer`, or `-ComputerName`, so edit the generated tasks to supply target hosts for `DcProtocol`, `CaPosture`, `HostProtocol`, and `LocalGroup`.

Alongside the collectors, the registration script installs `IdentityEvidence-Supervisor` to run every 15 minutes. That supervisor compares each collector's `LastSuccess` timestamp against `intervalHours` plus `graceMinutes` and sets `Overdue = 1` if a run never started or failed to finish on time.

## Detecting failures and silent misses

| Condition | Where it is recorded |
| --- | --- |
| Collector throws an error | `inventory.Run.Status = 'failed'` and `health.Heartbeat.LastExitCode` |
| Overlapping execution triggered | The second start is blocked by `sp_getapplock`, leaving the active run untouched |
| Last success exceeds schedule plus grace | `health.Heartbeat.Overdue = 1` |
| Event source missing for Windows Event Log alerts | Heartbeat is still updated; register the `IdentityEvidence` Application log source if event forwarding is required |

## Health site

`src/Start-IdentityHealthSite.ps1` serves a self-contained HTML status table displaying every scheduled collector's cadence, last success, last failure, exported object count, exit code, overdue state, and status detail. It binds to `http://localhost:8088/` unless you specify a different `-Prefix`.

## OpenTelemetry export

`src/Send-IdentityTelemetry.ps1` reads `health.Heartbeat` and posts OTLP log records to `http://127.0.0.1:4318/v1/logs`, where `config/otel-collector.yaml` batches and writes them to `output/identity-evidence.jsonl`. If the local OpenTelemetry collector is unreachable, the script preserves the payload in `output/telemetry-fallback.jsonl` before raising an error. Cloud sinks such as Azure Monitor or CloudWatch stay disabled unless you add their exporter configuration and update the proxy allow list in [Deployment](DEPLOYMENT.md).

## Retention

Periodically prune historical evidence under an administrator SQL login (the collector login has no delete permissions):

```powershell
pwsh -NoProfile -File .\src\Invoke-IdentityRetention.ps1 -ConnectionString $env:IDENTITY_SQL_ADMIN -RetentionDays 400
```

This removes `inventory.Document` and finished `inventory.Run` rows older than the retention window while preserving any run still referenced by `inventory.CurrentSnapshot`.

## Standard operating sequence

After a collection window closes, confirm the `inventory.Run` records succeeded, execute `Export-IdentitySemanticModel.ps1` for each scope, trigger or await the scheduled Power BI gateway refresh, and glance at the health site to ensure nothing is marked overdue.
