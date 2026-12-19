# Deployment

This guide walks through deploying Identity Evidence into an existing, network-connected PROTECTED environment. Follow the installation steps in order so each host only receives the credentials and network paths it actually needs, and use the firewall and proxy tables at the end when raising network change requests.

## Host roles

The design separates data collection, storage, health monitoring, and cloud reporting across dedicated roles. While the health site can share the collection server if needed, the gateway and SQL Server should stay isolated.

| Host | Software | Role |
| --- | --- | --- |
| Collection host | Windows Server, PowerShell 7.6 (`pwsh`), RSAT is not required | Runs collectors, the supervisor, and the model export |
| SQL Server | SQL Server, database `IdentityEvidence` | Stores `inventory`, `model`, and `health` |
| Health host | PowerShell 7.6 | Runs `Start-IdentityHealthSite.ps1`; may share the collection host |
| Gateway host | On-premises data gateway, HTTPS mode | Refreshes the Power BI dataset from SQL Server |
| Build host | Outside the PROTECTED network | Builds and signs the package; the collection host never pulls from GitHub |

```mermaid
flowchart TB
  build["Build host signs the package"]
  importPkg["Operator imports the package"]
  collect["Collection host"]
  sql["SQL Server"]
  health["Health host"]
  gateway["Gateway host"]
  build --> importPkg --> collect
  collect --> sql
  health --> sql
  gateway --> sql
```

## 1. Import the release package

Because the collection server does not pull directly from GitHub, build and sign the package externally and transfer it across your approved import path. Verify the file hashes against the build manifest, then extract the files into a versioned directory such as `C:\IdentityEvidence\0.1.0`. Scheduled tasks should always reference that pinned version folder; when upgrading later, stage the new version in a separate directory rather than overwriting files while tasks may be running.

## 2. Provision the database and logins

From a host that can reach SQL Server, run the database installer with an administrator connection string:

```powershell
pwsh -NoProfile -File .\src\Install-IdentityDatabase.ps1 -ConnectionString $env:IDENTITY_SQL_ADMIN
```

This creates the `IdentityEvidence` database if it does not yet exist and applies `sql/001_schemas.sql`, `sql/002_report_views.sql`, and `sql/003_model.sql`.

Next, create four distinct SQL or Windows logins so duties stay separated, and keep all credentials outside the repository:

| Login | Rights | Used by |
| --- | --- | --- |
| Collector login | Insert and update on `inventory` and `health`; no delete rights | Collection tasks |
| Export login | Read `inventory`; insert, update, and delete on `model` | `Export-IdentitySemanticModel.ps1` |
| Gateway login | Member of `IdentityEvidenceGateway`; read `model` and `health` only | On-premises data gateway |
| Administrator | Schema install, retention cleanup, and login grants | Manual maintenance and retention |

Once the gateway login exists, add it to the gateway role and register every `ScopeId` it is permitted to read in `model.GatewayScope`:

```sql
ALTER ROLE IdentityEvidenceGateway ADD MEMBER [CONTOSO\pbi-gateway];
INSERT INTO model.GatewayScope (LoginName, ScopeId)
VALUES (N'CONTOSO\pbi-gateway', N'contoso.local');
```

Row-level security hides any scope missing from `model.GatewayScope`, while members of `db_owner` continue to see all scopes.

## 3. Configure collection identities and permissions

For on-premises Active Directory, provision a group managed service account (for example, `CONTOSO\gmsa-identity$`) and grant it read access across the directory and SYSVOL so it can inspect Group Policy Preferences and GPO local-group templates. Map that account to the SQL collector login, or run the scheduled tasks under the gMSA using integrated authentication.

Collectors targeting Entra ID and Azure Resource Manager authenticate via an app registration whose credentials are supplied to the task environment (never stored in the package):

| Variable | Purpose |
| --- | --- |
| `ENTRA_TENANT_ID` | Tenant ID for the app registration |
| `ENTRA_CLIENT_ID` | App registration client ID |
| `ENTRA_CLIENT_SECRET` | Client secret, stored in the task environment rather than the package |

Grant and admin-consent these Microsoft Graph application permissions on the app registration: `User.Read.All`, `GroupMember.Read.All`, `Application.Read.All`, `Device.Read.All`, `Organization.Read.All`, `RoleManagement.Read.Directory`, `AdministrativeUnit.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`, and optionally `AuditLog.Read.All`. For Azure Resource Manager inventory, assign a custom reader role at the tenant root management group covering the resource types in [Collectors](collectors.md) plus role assignment reads. Key Vault access remains strictly on the management plane.

## 4. Validate with a manual first run

Before enabling automated schedules, run a small scope by hand to verify LDAP connectivity, SQL writes, and model projection:

```powershell
$env:IDENTITY_SQL = 'Server=sql01;Database=IdentityEvidence;Integrated Security=true;Encrypt=true'
pwsh -NoProfile -File .\src\Invoke-IdentityAudit.ps1 -ConnectionString $env:IDENTITY_SQL -Scope contoso.local -Collectors User,Group,Membership
pwsh -NoProfile -File .\src\Export-IdentitySemanticModel.ps1 -ConnectionString $env:IDENTITY_SQL -Scope contoso.local
```

Inspect `inventory.Run` to confirm `Status = 'succeeded'` and a non-zero `ObjectCount`. Once the baseline works, expand to the remaining collector names documented in [Collectors](collectors.md), remembering that `CaPosture`, `DcProtocol`, `HostProtocol`, and `LocalGroup` require explicit target parameters (`-CaComputer`, `-DomainController`, or `-ComputerName`).

## 5. Register scheduled tasks

Use the registration script to create Task Scheduler entries for every enabled collector in `schedule/collectors.json`, along with the 15-minute supervisor job:

```powershell
pwsh -NoProfile -File .\src\Register-IdentityTasks.ps1 -ConnectionString $env:IDENTITY_SQL -Scope contoso.local -Account 'CONTOSO\gmsa-identity$'
```

Disabled collectors in the manifest are skipped. Remember to also schedule `Export-IdentitySemanticModel.ps1` after the daily collection window closes, and schedule `Invoke-IdentityRetention.ps1` under an administrator login as described in [Operations](operations.md).

## 6. Start the health site

Launch the lightweight HTTP status dashboard so operators can check collector health independently of Power BI:

```powershell
pwsh -NoProfile -File .\src\Start-IdentityHealthSite.ps1 -ConnectionString $env:IDENTITY_SQL -Prefix 'http://localhost:8088/'
```

By default it listens locally on HTTP port `8088`. If administrators should view it from their workstations without logging on to the host, place it behind an internal TLS reverse proxy on TCP `443`.

## 7. Connect Power BI through the gateway

1. Install the on-premises data gateway on the dedicated gateway host and enable HTTPS mode so Azure Relay stays on TCP `443`.
2. Register the gateway in a Power BI tenant accredited to hold PROTECTED evidence.
3. Open `reports/IdentityEvidence.pbip` in Power BI Desktop and update the SQL Server host from `localhost` to your actual SQL Server instance before publishing.
4. Publish the report, bind the dataset to the gateway, and configure a scheduled refresh after the daily export completes (avoid DirectQuery as the default).
5. Double-check that the gateway's SQL login appears in `model.GatewayScope` for every `ScopeId` included in the refresh.

## Network and proxy allow list

Disable TLS inspection for the Power BI gateway destinations and ensure the corporate proxy supports `HTTPS CONNECT`. SQL Server traffic on TCP `1433` stays strictly on the internal LAN and must never route through the proxy.

### LAN firewall rules

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Collection host | Domain controllers | TCP 636 | LDAPS directory queries |
| Collection host | Domain controllers | TCP 445 | SYSVOL, Group Policy Preferences, and GPO security templates |
| Collection host | Domain controllers and administered CAs | TCP 5985 or 5986, and TCP 445 | Remote PowerShell and remote registry for CA and protocol posture |
| Collection host | SQL Server | TCP 1433 | Inventory and health writes |
| Health host | SQL Server | TCP 1433 | Health status reads |
| Administrator workstations | Health site or reverse proxy | TCP 8088 or TCP 443 | Viewing the collector health page |
| Gateway host | SQL Server | TCP 1433 | Scheduled Power BI dataset refresh |

The gateway host must have no network path to domain controllers.

### Corporate proxy, Entra and Azure collection host

| URL | Port |
| --- | --- |
| `https://login.microsoftonline.com` | TCP 443 |
| `https://graph.microsoft.com` | TCP 443 |
| `https://management.azure.com` | TCP 443 |

### Corporate proxy, gateway host

Keeping the gateway in HTTPS mode restricts Azure Relay traffic to TCP `443`. Ports `5671-5672` and `9350-9354` are only required if HTTPS mode is turned off, while TCP `80` handles connectivity checks and certificate revocation rather than dataset rows. These endpoints come from the public-cloud table in [Adjust communication settings for the on-premises data gateway](https://learn.microsoft.com/en-us/data-integration/gateway/service-gateway-communication); if operating in a sovereign cloud, substitute the GCC, GCC High, or DoD endpoints from that article.

| Destination | Port |
| --- | --- |
| `*.download.microsoft.com` | TCP 443 |
| `*.powerbi.com` | TCP 443 |
| `*.analysis.windows.net` | TCP 443 |
| `*.login.windows.net`, `login.live.com`, `aadcdn.msauth.net`, `login.microsoftonline.com`, `*.microsoftonline-p.com` | TCP 443 |
| `*.servicebus.windows.net` | TCP 443 (plus 5671-5672 and 9350-9354 when HTTPS mode is off) |
| `*.msftncsi.com` | TCP 80 |
| `*.dc.services.visualstudio.com` | TCP 443 |
| `ecs.office.com` | TCP 443 |
| `gatewayadminportal.azure.com` | TCP 443 |

GitHub is not required on any production host because packages are imported offline. If you later enable a cloud exporter in OpenTelemetry, add that sink's endpoint to the allow list before turning it on.

## Retention and gateway access maintenance

Schedule `src/Invoke-IdentityRetention.ps1` under an administrator SQL login to prune historical runs older than the retention window; the collector login cannot delete rows. To grant the gateway access to a new domain or tenant, add its `ScopeId` to `model.GatewayScope` for the gateway login.
