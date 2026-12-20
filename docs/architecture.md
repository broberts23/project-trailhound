# Architecture

TrailHound runs across four cooperating stages. PowerShell collectors gather configuration and relationship snapshots as JSON documents. SQL Server keeps both the historical record and a pointer to the latest successful snapshot for each scope. A separate export job projects that snapshot into a relational star schema, which Power BI reads over an on-premises data gateway. Alongside the identity pipeline, a supervisor job and local health site monitor whether every scheduled collector ran on time.

```mermaid
flowchart LR
  subgraph sources["Sources"]
    dc["Domain controllers"]
    graphApi["Microsoft Graph"]
    arm["Azure Resource Manager"]
  end
  subgraph collect["Collection host"]
    tasks["Task Scheduler"]
    audit["Invoke-IdentityAudit.ps1"]
    supervisor["Invoke-IdentitySupervisor.ps1"]
  end
  subgraph sql["SQL Server TrailHound"]
    inventory["inventory"]
    model["model"]
    health["health"]
  end
  subgraph present["Presentation"]
    exportJob["Export-IdentitySemanticModel.ps1"]
    gateway["On-premises data gateway"]
    pbi["Power BI service"]
    healthSite["Health site"]
  end
  dc --> audit
  graphApi --> audit
  arm --> audit
  tasks --> audit
  tasks --> supervisor
  audit --> inventory
  audit --> health
  supervisor --> health
  inventory --> exportJob
  exportJob --> model
  model --> gateway
  gateway --> pbi
  health --> healthSite
```

## Runtime components

Each component has a narrow responsibility and writes only to its designated schema, so database permissions stay straightforward to audit.

| Component | Runs on | Reads | Writes |
| --- | --- | --- | --- |
| `src/Invoke-IdentityAudit.ps1` | Collection host | AD, SYSVOL, Graph, ARM | `inventory.Run`, `inventory.Document`, `inventory.CurrentSnapshot`, `health.Heartbeat` |
| `src/Export-IdentitySemanticModel.ps1` | Collection host or an admin host | Current snapshot in `inventory` | `model` tables |
| `src/Invoke-IdentitySupervisor.ps1` | Collection host | `schedule/collectors.json`, `health.Heartbeat` | `health.Schedule`, overdue flag |
| `src/Start-IdentityHealthSite.ps1` | Health host | `health.Schedule`, `health.Heartbeat` | Nothing |
| On-premises data gateway | Gateway host | `model` report views and `health` | Nothing in SQL Server |
| `reports/TrailHound.pbip` | Power BI Desktop, then the service | Gateway dataset | Nothing in SQL Server |

## Lifecycle of a collector run

When Task Scheduler triggers `src/Invoke-IdentityAudit.ps1` for a named collector, the script coordinates locking, run tracking, and snapshot publishing directly in SQL Server.

```mermaid
sequenceDiagram
  participant Scheduler as Task Scheduler
  participant Audit as Invoke-IdentityAudit
  participant Sql as SQL Server
  participant Source as Directory or Graph
  Scheduler->>Audit: Start one collector name
  Audit->>Sql: Take the collector lock
  Audit->>Sql: Insert a running inventory run
  Audit->>Source: Read objects
  Source-->>Audit: Rows
  Audit->>Sql: Insert inventory documents
  Audit->>Sql: Update the current snapshot for each kind
  Audit->>Sql: Finish the run and update the heartbeat
```

Using `sp_getapplock` guarantees that two overlapping executions of the same collector cannot interleave writes. If a collector fails partway through, the error message and exit code are recorded on its `inventory.Run` row while earlier snapshots remain intact. The `inventory.CurrentSnapshot` pointer only advances for document kinds produced by a clean run.

## Data access boundaries

The Power BI on-premises data gateway connects with a dedicated login assigned to the `TrailHoundGateway` database role. That role can read only the `model` report views and `health` (`inventory` and `model.GatewayScope` are explicitly denied). Row-level security filters every underlying `model` table against `model.GatewayScope`, so the gateway sees only the `ScopeId` values authorized for its login. By design, the gateway host has no network route to domain controllers or SYSVOL.

## What this system intentionally leaves out

TrailHound captures configuration state, group membership, role assignments, and raw permission entries. It does not simulate attack paths or render a graph canvas, nor does it automatically score an ASD Essentials action as effective. Sensitive material (secret values, LAPS passwords, Group Policy Preferences `cpassword` strings, and raw `msDS-KeyCredentialLink` key bytes) is stripped before any document is written to SQL Server.
