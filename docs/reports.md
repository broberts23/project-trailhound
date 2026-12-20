# Reports

Power BI connects to SQL Server through the on-premises data gateway using the project in `reports/TrailHound.pbip`. Out of the box, the semantic model points at `localhost` and imports three core views (`vw_CollectionQuality`, `vw_AdHygiene`, and `vw_Evidence`) for its starter pages, so update the SQL Server host name before publishing to the Power BI service. All remaining report views are created by `sql/002_report_views.sql` and indexed in `reports/pages.json`. See [Collection map](collection-map.md) for how each collector populates these views and which BloodHound questions map to each page.

The report mockups shown below use fictional numbers to illustrate page layout and do not represent a real domain.

## Views and pages

| Page | SQL view | Bound in `TrailHound.pbip` |
| --- | --- | --- |
| Collection quality | `model.vw_CollectionQuality` | Yes |
| AD hygiene | `model.vw_AdHygiene` | Yes |
| Evidence | `model.vw_Evidence` | Yes |
| Directory structure | `model.vw_DirectoryStructure` | View ready |
| Certificate policy | `model.vw_CertificatePolicy` | View ready |
| Protocol posture | `model.vw_ProtocolPosture` | View ready |
| Protocol facts | `model.vw_ProtocolFacts` | View ready |
| Entra privileged access | `model.vw_EntraPrivileged` | View ready |
| App role assignments | `model.vw_AppRoleAssignments` | View ready |
| Role assignments | `model.vw_RoleAssignment` | View ready |
| Hybrid overlap | `model.vw_HybridOverlap` | View ready |
| Additional identity lists | `model.vw_AdditionalIdentityLists` | View ready |
| Replication rights | `model.vw_ReplicationRights` | View ready |
| Drift | `model.vw_Drift` | View ready |

```mermaid
flowchart LR
  views["model views"]
  gateway["On-premises data gateway"]
  dataset["Power BI dataset"]
  report["TrailHound report"]
  views --> gateway --> dataset --> report
```

## Collection quality

Start here whenever numbers look unexpectedly low. This page shows object counts per collected kind in the active snapshot so missing kinds or sudden drops to zero are caught as collection gaps before anyone mistakes them for clean security posture.

![Mock collection quality page with fictional counts](images/mock-collection-quality.jpg)

| Kind | Object count | Run |
| --- | --- | --- |
| User | 1842 | 2026-12-19 02:00 |
| Group | 216 | 2026-12-19 02:20 |
| Computer | 640 | 2026-12-19 02:40 |

## AD hygiene

AD hygiene reports directory account settings commonly reviewed during audits (non-expiring passwords, password-not-required flags, reversible encryption, DES-only encryption, missing Kerberos pre-authentication, and SPN accounts) alongside `IsPrivileged` from the group membership closure.

![Mock AD hygiene page with fictional accounts](images/mock-ad-hygiene.jpg)

| Name | Privileged | Password never expires | Pre-auth not required |
| --- | --- | --- | --- |
| alex.nguyen | Yes | Yes | No |
| svc-backup | No | Yes | No |
| jamie.cole | No | No | Yes |

To find Kerberoastable accounts, filter for enabled users with an SPN (excluding managed service accounts); that yields the list and total count without needing a graph canvas or attack-path ranking.

## Evidence

The Evidence page projects `model.FactEvidence`, showing the technical condition (`true`, `false`, or `unknown`), what the observation proves, and the coverage boundaries for each in-scope ASD Essentials action. An `unknown` condition simply means the collector lacked visibility to decide, and the report intentionally omits effectiveness ratings (`not effective`, `partially effective`, or `fully effective`), which remain human assessor judgements.

![Mock evidence page with fictional action rows](images/mock-evidence.jpg)

| Action id | Domain | Condition | Proves | Coverage note |
| --- | --- | --- | --- | --- |
| IT.IDE-01.2 | Identity services | true | configuration | Directory and cloud objects collected by this run only. |
| IT.PRO-13.1 | Identity services | false | configuration | Last logon is directory state. A review record is not inferred. |
| IT.PRO-13.4 | Identity services | unknown | configuration | Authentication methods were not collected. |
| IT.PRO-05.2 | Privileged environments | true | configuration | PIM policy and activation records. |

## Keeping reports current

Schedule the Power BI dataset refresh after `Export-IdentitySemanticModel.ps1` finishes so analysts always see the newest snapshot. If a report looks stale, check Collection quality first; if a collector never ran at all, check the independent health site rather than Power BI.
