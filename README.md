# TrailHound

TrailHound is a PowerShell 7.6 and SQL Server inventory pipeline for Active Directory, AD CS, protocol posture, Entra ID, PIM, and Azure resource access. It collects configuration and relationship snapshots as JSON and projects them into a relational star schema that Power BI reads through an on-premises data gateway.

Derived from [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound), TrailHound reimplements BloodHound's Active Directory and Azure object model, the SharpHound and AzureHound collection methods, and the non-pathfinding report questions without running a graph database or simulating attack paths. It pairs those snapshots with an evidence catalogue covering a targeted slice of ASD Essentials for enterprise IT (Identity services and Privileged environments), leaving compliance effectiveness ratings to human reviewers.

TrailHound is an independent reimplementation, not affiliated with or endorsed by SpecterOps, Inc.; pinned upstream commits and vendored files are recorded in [NOTICE](NOTICE) and [Sources](docs/SOURCES.md).

## Documentation

Start with the [wiki index](docs/README.md) or jump straight to the guide you need:

- [Architecture](docs/architecture.md) — runtime flow, schema ownership, and security boundaries
- [Deployment](docs/DEPLOYMENT.md) — host setup, database provisioning, service accounts, and firewall/proxy rules
- [Collectors](docs/collectors.md) — collector names, sources, and excluded secret fields
- [Collection Map](docs/collection-map.md) — why each collector runs, bridging collected kinds to report views, BloodHound questions, and ASD Essentials actions
- [Database](docs/database.md) — `inventory`, `model`, and `health` schemas and least-privilege logins
- [Reports](docs/reports.md) — Power BI project, SQL views, and mock report pages
- [Operations](docs/operations.md) — Task Scheduler, supervisor alerts, health site, telemetry, and retention
- [Evidence catalogue](docs/evidence-catalogue.md) — in-scope ASD Essentials actions and coverage limits
- [Sources](docs/SOURCES.md) and [Upgrading](docs/UPGRADING.md) — pinned upstream commits and upgrade workflow
- [LICENSE](LICENSE) and [NOTICE](NOTICE) — Apache-2.0 licensing and upstream attribution

## Quick start

Deploy the SQL Server database with `src/Install-IdentityDatabase.ps1`, then run an initial single-domain collection and model export under a read-only directory account:

```powershell
pwsh -NoProfile -File ./src/Invoke-IdentityAudit.ps1 -SqlServer sql01 -Database TrailHound -Scope contoso.local -Collectors User,Group,Membership
pwsh -NoProfile -File ./src/Export-IdentitySemanticModel.ps1 -SqlServer sql01 -Database TrailHound -Scope contoso.local
```

Scheduled collectors run as a group managed service account from an offline-imported, signed package. A 15-minute supervisor task checks heartbeats and raises local alerts whenever a collector fails or misses its schedule, backed by a standalone health site that has no dependency on Power BI.
