# Power BI Report Project

Open `IdentityEvidence.pbip` in Power BI Desktop to inspect or publish the report. By default, the semantic model points to SQL Server on `localhost` and database `IdentityEvidence`, reading from the views created by `sql/002_report_views.sql`; update the server name before publishing through the on-premises data gateway.

Three starter pages are already wired into the `.pbip` project (`Collection quality`, `AD hygiene`, and `Evidence`), while the remaining pages listed in `pages.json` already have SQL views ready in `model` (`Directory structure`, `Certificate policy`, `Protocol posture`, `Protocol facts`, `Entra privileged access`, `App role assignments`, `Role assignments`, `Hybrid overlap`, `Additional identity lists`, `Replication rights`, and `Drift`) and can be added to the semantic model in Power BI Desktop as needed.

When publishing, assign the gateway's SQL login to the `IdentityEvidenceGateway` database role and insert each permitted `ScopeId` into `model.GatewayScope` so row-level security restricts refreshes to authorized domains and tenants.
