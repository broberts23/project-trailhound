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

`CaPosture`, `DcProtocol`, `HostProtocol` and `LocalGroup` ship disabled with empty target lists. Enable one only after listing its authorized hosts in the entry's `arguments` object (`CaComputer`, `DomainController`, or `ComputerName`); registration passes them to the task and refuses an enabled entry whose list is empty. [Deployment](DEPLOYMENT.md) shows an example entry.

Every task runs as a gMSA with a password logon, so it runs whether or not anyone is logged on. `Register-IdentityHealthTasks.ps1` adds the health site and telemetry tasks under the health account, and `Register-IdentityExportTask.ps1` adds a daily export per scope under the export account; [Deployment](DEPLOYMENT.md) has the commands.

Alongside the collectors, the registration script installs `TrailHound-Supervisor` to run every 15 minutes. That supervisor compares each collector's `LastSuccess` timestamp against `intervalHours` plus `graceMinutes` and sets `Overdue = 1` if a run never started or failed to finish on time.

## Detecting failures and silent misses

| Condition | Where it is recorded |
| --- | --- |
| Collector throws an error | `inventory.Run.Status = 'failed'` and `health.Heartbeat.LastExitCode` |
| Overlapping execution triggered | The second start is blocked by `sp_getapplock`, leaving the active run untouched |
| Last success exceeds schedule plus grace | `health.Heartbeat.Overdue = 1` |
| Event source missing for Windows Event Log alerts | Heartbeat is still updated; register the `TrailHound` Application log source if event forwarding is required |

## Health site

`src/Start-IdentityHealthSite.ps1`, run by the `TrailHound-HealthSite` startup task, serves a self-contained HTML status table displaying every scheduled collector's cadence, last success, last failure, exported object count, exit code, and overdue state. Collector exception text stays in `health.Heartbeat.Detail` for administrators querying SQL and is not shown on the page. It binds to `http://localhost:8088/` unless you specify a different `-Prefix`, and refuses any host other than `localhost`, `127.0.0.1`, or `[::1]`. Remote viewers go through an authenticating TLS reverse proxy, as described in [Deployment](DEPLOYMENT.md).

## OpenTelemetry export

`src/Send-IdentityTelemetry.ps1` reads `health.Heartbeat` and posts OTLP log records to `http://127.0.0.1:4318/v1/logs`, where `config/otel-collector.yaml` batches and writes them to `output/trailhound.jsonl`. If the local OpenTelemetry collector is unreachable, the script preserves the payload in `output/telemetry-fallback.jsonl` before raising an error. A different `-OtlpEndpoint` must use `https`; plain `http` is accepted only for a loopback collector, because the records carry collector failure text. The `TrailHound-Telemetry` task runs it every 15 minutes as the read-only health account described in [Deployment](DEPLOYMENT.md). Cloud exporters are not in the default config. If you add one, put its endpoint on the proxy allow list in [Deployment](DEPLOYMENT.md) first.

## Retention

Periodically prune historical evidence as an account that is `db_owner` on the database; `TrailHoundCollector` is denied `DELETE`:

```powershell
pwsh -NoProfile -File .\src\Invoke-IdentityRetention.ps1 -SqlServer sql01 -Database TrailHound -RetentionDays 400
```

This removes `inventory.Document` and finished `inventory.Run` rows older than the retention window while preserving any run still referenced by `inventory.CurrentSnapshot`.

## Standard operating sequence

After a collection window closes, confirm the `inventory.Run` records succeeded, check that the `TrailHound-Export-<scope>` task ran for each scope, trigger or await the scheduled Power BI gateway refresh, and glance at the health site to ensure nothing is marked overdue.
