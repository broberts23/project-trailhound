# TrailHound Wiki

This wiki covers TrailHound end to end, from the PowerShell collectors and SQL Server database through to the Power BI semantic model and daily operations. It is written for teams deploying and operating the pipeline inside a network-connected PROTECTED environment.

TrailHound is a derivative of [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound). It adapts BloodHound's object model and SharpHound/AzureHound collection methods to a relational SQL store rather than an attack-path graph; see [Sources](SOURCES.md) and [NOTICE](../NOTICE) for upstream commits and attribution.

| Page | Summary |
| --- | --- |
| [Architecture](architecture.md) | Runtime components, how a collection run moves through SQL Server, and trust boundaries |
| [Deployment](DEPLOYMENT.md) | Step-by-step installation, service accounts, first collection, and the firewall and proxy allow list |
| [Collectors](collectors.md) | Supported collector names, data sources, parameters, and sensitive fields excluded from storage |
| [Collection map](collection-map.md) | Why each collector runs, bridging collected kinds to report views, BloodHound questions, and ASD Essentials actions |
| [Database](database.md) | Design of the `inventory`, `model`, and `health` schemas, database logins, and retention |
| [Reports](reports.md) | Power BI project structure, SQL report views, and mock layouts for key pages |
| [Operations](operations.md) | Task scheduling, missed-run supervision, health monitoring, OpenTelemetry, and retention |
| [Evidence catalogue](evidence-catalogue.md) | How collected facts map to in-scope ASD Essentials actions and what remains unassessed |
| [Sources](SOURCES.md) | Pinned upstream commits, vendored contract files, and cited documentation |
| [Upgrading](UPGRADING.md) | How to review upstream schema changes and safely advance the pinned commit |

