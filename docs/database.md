# Database

All state lives in a single SQL Server database named `TrailHound`. Running `src/Install-IdentityDatabase.ps1` creates the database if needed and applies the schema, view, and security scripts from `sql/`.

```mermaid
flowchart TB
  collectors["Collectors"]
  exportJob["Model export"]
  supervisor["Supervisor"]
  subgraph inventory["inventory"]
    run["Run"]
    document["Document"]
    snapshot["CurrentSnapshot"]
  end
  subgraph model["model"]
    facts["Dimensions and facts"]
    views["Report views"]
    scope["GatewayScope"]
  end
  subgraph health["health"]
    schedule["Schedule"]
    heartbeat["Heartbeat"]
  end
  collectors --> run
  collectors --> document
  collectors --> snapshot
  collectors --> heartbeat
  exportJob --> facts
  facts --> views
  supervisor --> schedule
  supervisor --> heartbeat
  scope --> views
```

## The inventory schema

The `inventory` schema acts as the append-only evidence store. Collectors insert raw object documents keyed by `RunId`, `ScopeId`, and `Kind`, and update `CurrentSnapshot` only after a collector finishes cleanly.

| Table | Grain | Notes |
| --- | --- | --- |
| `inventory.Run` | One collector execution | Status is `running`, `succeeded`, or `failed`; records exit code, object count, script hash, and schema commit |
| `inventory.Document` | One object in one run | `Properties` stores JSON attributes; `Kind` matches the collector output kind |
| `inventory.CurrentSnapshot` | One kind in one scope | Points to the `RunId` that last published that kind |

Historical runs stay in place until `src/Invoke-IdentityRetention.ps1` trims records older than the configured retention period. Any run referenced by `CurrentSnapshot` is protected from deletion regardless of age.

## The model schema

`src/Export-IdentitySemanticModel.ps1` clears the `model` rows for a given `ScopeId` and rebuilds the relational star schema from `inventory.CurrentSnapshot`.

| Table | Contents |
| --- | --- |
| `model.DimPrincipal` | Users, computers, groups, Entra users, service principals, and devices, with `IsPrivileged` derived from nested membership in built-in privileged RIDs |
| `model.FactMembership` | Direct group memberships; distinguished names are resolved to SIDs when the member was collected |
| `model.FactMembershipClosure` | Flattened nested group membership up to depth 15, with cycle detection |
| `model.FactPermission` | Active Directory ACEs and Microsoft Graph app-role assignments |
| `model.FactRoleAssignment` | Active and PIM-eligible Entra roles alongside Azure RBAC assignments |
| `model.FactPimPolicy` | PIM role management policy rules |
| `model.FactProtocol` | One row per host and protocol setting |
| `model.FactHybridLink` | Links between Entra object IDs and on-premises SIDs |
| `model.FactDrift` | Objects added or modified relative to an earlier collected run |
| `model.FactEvidence` | Technical observations (`true`, `false`, or `unknown`) for in-scope ASD Essentials actions, with no effectiveness rating |
| `model.CollectionQuality` | Object counts per kind for the active snapshot |
| `model.GatewayScope` | Mapping of gateway database logins to authorized `ScopeId` values |

Power BI connects to the views defined in `sql/002_report_views.sql`. Most views read the flattened `model` tables directly, while structural and policy views that have not yet been decomposed expose columns over `inventory.Document`.

## The health schema

Operational monitoring stays decoupled from identity data in the `health` schema.

| Table | Contents |
| --- | --- |
| `health.Schedule` | Collector name, schedule hint, grace period in minutes, and enabled flag synced from `schedule/collectors.json` |
| `health.Heartbeat` | Last attempt, last success, last failure, object count, exit code, overdue flag, and status detail |

## Logins and least privilege

Splitting SQL permissions across four logins ensures neither the collection host nor the Power BI gateway holds excess rights.

| Login | Database role | Permitted actions |
| --- | --- | --- |
| Collector | `TrailHoundCollector` | Insert runs and documents, advance `CurrentSnapshot`, and update `Heartbeat` and `Schedule`; `DELETE` on `inventory` and `health` is denied |
| Export | `TrailHoundExport` | Read `inventory` and replace `model` rows for any scope; row-level security lets this role through |
| Gateway | `TrailHoundGateway` | Read `model` and `health`, filtered to scopes present in `model.GatewayScope` |
| Administrator | `db_owner` | Schema deployment, retention deletes, and login/role management |

`sql/003_model.sql` creates the three roles, their schema grants, and the row-level security policies. Creating the Windows or SQL logins, adding them to the roles, and populating `model.GatewayScope` are operator steps covered in [Deployment](DEPLOYMENT.md).
