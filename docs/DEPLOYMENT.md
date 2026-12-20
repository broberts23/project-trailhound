# Deployment

This guide walks through deploying TrailHound into an existing, network-connected PROTECTED environment. Follow the installation steps in order so each host only receives the credentials and network paths it actually needs, and use the firewall and proxy tables at the end when raising network change requests.

## Host roles

The design separates data collection, storage, health monitoring, and cloud reporting across dedicated roles. While the health site can share the collection server if needed, the gateway and SQL Server should stay isolated.

| Host | Software | Role |
| --- | --- | --- |
| Collection host | Windows Server, PowerShell 7.6 (`pwsh`); the collectors need no RSAT, but installing the gMSAs needs the `RSAT-AD-PowerShell` feature | Runs collectors, the supervisor, the model export, and usually the health site |
| SQL Server | SQL Server, database `TrailHound` | Stores `inventory`, `model`, and `health` |
| Health host | PowerShell 7.6 | Runs the `TrailHound-HealthSite` and `TrailHound-Telemetry` tasks; may share the collection host |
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

Because the collection server does not pull directly from GitHub, build and sign the package externally and transfer it across your approved import path. Verify the file hashes against the build manifest, then extract the files into a versioned directory such as `C:\TrailHound\0.1.0`. Scheduled tasks should always reference that pinned version folder; when upgrading later, stage the new version in a separate directory rather than overwriting files while tasks may be running.

## 2. Provision the database and logins

From a host that can reach SQL Server, run the database installer with an administrator connection string:

```powershell
pwsh -NoProfile -File .\src\Install-IdentityDatabase.ps1 -ConnectionString $env:IDENTITY_SQL_ADMIN
```

This creates the `TrailHound` database if it does not yet exist and applies `sql/001_schemas.sql`, `sql/002_report_views.sql`, and `sql/003_model.sql`.

Next, create five distinct SQL or Windows logins so duties stay separated, and keep all credentials outside the repository:

| Login | Role and rights | Used by |
| --- | --- | --- |
| Collector login | `TrailHoundCollector`: insert `inventory.Run` and `inventory.Document`; update only the completion columns of `inventory.Run`; select, insert and update `inventory.CurrentSnapshot`, `health.Schedule` and `health.Heartbeat`; read current documents for hybrid links. Updating documents and all deletes are denied | Collection tasks and supervisor |
| Health login | `TrailHoundHealth`: read `health` only | Health site and telemetry export |
| Export login | `TrailHoundExport`: read `inventory`; select, insert, update and delete on `model` | `Export-IdentitySemanticModel.ps1` |
| Gateway login | `TrailHoundGateway`: read the `model` report views and `health` only; `inventory` and `model.GatewayScope` are denied | On-premises data gateway |
| Administrator | `db_owner`: schema install, retention cleanup, and login grants | Manual maintenance and retention |

`sql/003_model.sql` creates the four custom roles and their grants (`db_owner` is built in). Creating the logins and adding them to the roles is up to you. The collector, health, and export logins are Windows logins for the accounts that run those tasks, and the gateway must also be told which `ScopeId` values it may read through `model.GatewayScope`:

```sql
ALTER ROLE TrailHoundCollector ADD MEMBER [CONTOSO\gmsa-identity$];
ALTER ROLE TrailHoundHealth ADD MEMBER [CONTOSO\gmsa-health$];
ALTER ROLE TrailHoundExport ADD MEMBER [CONTOSO\gmsa-export$];
ALTER ROLE TrailHoundGateway ADD MEMBER [CONTOSO\pbi-gateway];
INSERT INTO model.GatewayScope (LoginName, ScopeId)
VALUES (N'CONTOSO\pbi-gateway', N'contoso.local');
```

Row-level security hides any scope missing from `model.GatewayScope`. Members of `db_owner` and `TrailHoundExport` see every scope, because the export rebuilds the model for whichever scope it is given. Keep the administrator login out of `TrailHoundCollector`: its `DENY DELETE` would block retention.

## 3. Configure collection identities and permissions

Everything on the collection host runs as one of three group managed service accounts: `CONTOSO\gmsa-identity$` for the collectors and supervisor, `CONTOSO\gmsa-health$` for the health site and telemetry, and `CONTOSO\gmsa-export$` for the model export. Create each with `New-ADServiceAccount -PrincipalsAllowedToRetrieveManagedPassword` naming the collection host's computer account, then on the collection host run `Install-ADServiceAccount` and `Test-ADServiceAccount` for each one and grant all three the **Log on as a batch job** user right. Every registration script below creates tasks with a password logon principal, so Task Scheduler retrieves the gMSA password itself and the tasks run whether or not anyone is logged on; no password is ever typed or stored.

Separate accounts limit what a single compromised process can reach: the health site, the only network listener, can read `health` and nothing else. They do not protect against a local administrator on the collection host, who can run code as any of the three.

For on-premises Active Directory, grant the collector account (`CONTOSO\gmsa-identity$`) read access across the directory and SYSVOL so it can inspect Group Policy Preferences and GPO local-group templates. The scheduled tasks run as that account and reach SQL Server with integrated authentication, so it is the collector login from step 2.

Do not grant that account the confidential attributes. It needs no read on `ms-Mcs-AdmPwd`, `msLAPS-Password`, `msLAPS-EncryptedPassword`, or the other LAPS password attributes, and no control-access right on any attribute marked confidential. Every collector search names the attributes it loads: the LAPS collector asks only for the two expiration times, and the key credential collector counts `msDS-KeyCredentialLink` values without storing them. If an audit shows the account can read LAPS passwords, remove that right rather than relying on the collector not to ask.

Collectors targeting Entra ID and Azure Resource Manager authenticate as an app registration with a certificate, not a client secret. Each token request carries a short-lived assertion signed with the certificate's private key, which never leaves the collection host:

1. On the collection host, create or enroll an RSA certificate (2048-bit or larger) in `Cert:\LocalMachine\My`. Mark the private key non-exportable if your PKI allows it.
2. Grant `CONTOSO\gmsa-identity$` **Read** on the private key (certificate console, **All Tasks**, **Manage Private Keys**). Give no other TrailHound account access to it.
3. Export the public certificate only (`.cer`) and upload it under **Certificates & secrets** on the app registration. Remove any client secrets from the registration.
4. Set these machine-level environment variables on the collection host. None of them is a secret, so other local processes reading them gain nothing:

| Variable | Purpose |
| --- | --- |
| `ENTRA_TENANT_ID` | Tenant ID for the app registration |
| `ENTRA_CLIENT_ID` | App registration client ID |
| `ENTRA_CERT_THUMBPRINT` | Thumbprint of the certificate in `Cert:\LocalMachine\My` |

Renew the certificate before it expires by uploading the replacement alongside the old one, updating `ENTRA_CERT_THUMBPRINT`, and then removing the old certificate from the registration.

Grant and admin-consent these Microsoft Graph application permissions on the app registration: `User.Read.All`, `GroupMember.Read.All`, `Application.Read.All`, `Device.Read.All`, `Organization.Read.All`, `RoleManagement.Read.Directory`, `AdministrativeUnit.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`, and optionally `AuditLog.Read.All`. For Azure Resource Manager inventory, assign the built-in Reader role to the app registration at the tenant root management group. Every ARM call the collectors make is a read (management groups, subscriptions, resource groups, resources, role assignments, and the Key Vault resource), so Reader covers them all. Key Vault access remains strictly on the management plane.

## 4. Validate with a manual first run

Before enabling automated schedules, run a small scope by hand to verify LDAP connectivity, SQL writes, and model projection:

```powershell
pwsh -NoProfile -File .\src\Invoke-IdentityAudit.ps1 -SqlServer sql01 -Database TrailHound -Scope contoso.local -Collectors User,Group,Membership
pwsh -NoProfile -File .\src\Export-IdentitySemanticModel.ps1 -SqlServer sql01 -Database TrailHound -Scope contoso.local
```

Inspect `inventory.Run` to confirm `Status = 'succeeded'` and a non-zero `ObjectCount`. Once the baseline works, expand to the remaining collector names documented in [Collectors](collectors.md), remembering that `CaPosture`, `DcProtocol`, `HostProtocol`, and `LocalGroup` require explicit target parameters (`-CaComputer`, `-DomainController`, or `-ComputerName`).

## 5. Register scheduled tasks

The four target-bound collectors ship disabled because the manifest cannot know your hosts. To schedule one, list its targets under `arguments` and set `enabled` to `true`. Registration refuses to run while an enabled `CaPosture`, `DcProtocol`, `HostProtocol`, or `LocalGroup` entry has an empty target list:

```json
{ "name": "LocalGroup", "cronHint": "weekly Sunday 03:00", "intervalHours": 168, "graceMinutes": 360, "enabled": true, "arguments": { "ComputerName": ["srv01.contoso.local", "srv02.contoso.local"] } }
```

Each `arguments` property becomes a parameter of `Invoke-IdentityAudit.ps1` on the task's command line, with list values joined by commas. Any entry can carry them, so a collector can also be pinned to a domain controller with `"arguments": { "Server": "dc01.contoso.local" }`.

Use the registration script to create Task Scheduler entries for every enabled collector in `schedule/collectors.json`, along with the 15-minute supervisor job:

```powershell
pwsh -NoProfile -File .\src\Register-IdentityTasks.ps1 -SqlServer sql01 -Database TrailHound -Scope contoso.local -Account 'CONTOSO\gmsa-identity$'
```

Run the registration scripts from an elevated session. Each script requires `-Account` and refuses `SYSTEM`, `NETWORK SERVICE`, and `LOCAL SERVICE`, because those accounts carry far more than read rights on the host and would connect to SQL Server as the computer account. Each task carries only the server and database names and connects with integrated authentication as the task account, so no credential is written into the task definition or the process command line. Disabled collectors in the manifest are skipped.

Register the daily model export for each scope under the export account. It runs at 10:00 by default, after the shipped daily collectors and their grace periods; pass `-At` to move it:

```powershell
pwsh -NoProfile -File .\src\Register-IdentityExportTask.ps1 -SqlServer sql01 -Database TrailHound -Scope contoso.local -Account 'CONTOSO\gmsa-export$'
```

Schedule `Invoke-IdentityRetention.ps1` under an administrator login as described in [Operations](operations.md).

Before relying on the schedule, run `schtasks /query /tn TrailHound-User /v /fo list` and confirm **Logon Mode** is not **Interactive only**, then start one task with `Start-ScheduledTask` while nobody is logged on and check `inventory.Run`.

## 6. Start the health site

The lightweight HTTP status dashboard lets operators check collector health independently of Power BI. From an elevated session, register it and the telemetry export under the health account:

```powershell
pwsh -NoProfile -File .\src\Register-IdentityHealthTasks.ps1 -SqlServer sql01 -Database TrailHound -Account 'CONTOSO\gmsa-health$' -Prefix 'http://localhost:8088/'
Start-ScheduledTask -TaskName TrailHound-HealthSite
```

The script first reserves the prefix for the health account with `netsh http add urlacl`, because a non-administrator cannot bind an HTTP.sys URL without a reservation. The reservation must match the prefix exactly; `localhost`, `127.0.0.1`, and `[::1]` are separate reservations. If the prefix is already reserved for a different account, the script stops rather than replacing it. It then registers `TrailHound-HealthSite` to start at boot with no execution time limit (Task Scheduler otherwise stops tasks after 72 hours) and three restarts a minute apart, and `TrailHound-Telemetry` to run every 15 minutes.

The health account can only read `health`, so the page cannot be turned into a path to the collector's write rights. The site has no authentication of its own, so it refuses any `-Prefix` host other than `localhost`, `127.0.0.1`, or `[::1]`. If administrators should view it from their workstations without logging on to the host, publish it through an internal reverse proxy on TCP `443` that terminates TLS and requires Windows or SSO authentication before forwarding to the loopback port.

## 7. Connect Power BI through the gateway

1. Install the on-premises data gateway on the dedicated gateway host and enable HTTPS mode so Azure Relay stays on TCP `443`.
2. Register the gateway in a Power BI tenant accredited to hold PROTECTED evidence.
3. Open `reports/TrailHound.pbip` in Power BI Desktop and update the SQL Server host from `localhost` to your actual SQL Server instance before publishing.
4. Publish the report, bind the dataset to the gateway, and configure a scheduled refresh after the daily export completes (avoid DirectQuery as the default).
5. Double-check that the gateway's SQL login appears in `model.GatewayScope` for every `ScopeId` included in the refresh.

## Network and proxy allow list

Disable TLS inspection for the Power BI gateway destinations and ensure the corporate proxy supports `HTTPS CONNECT`. SQL Server traffic on TCP `1433` stays strictly on the internal LAN and must never route through the proxy.

### LAN firewall rules

| Source | Destination | Port | Purpose |
| --- | --- | --- | --- |
| Collection host | Domain controllers | TCP 636 | LDAPS directory queries; plain LDAP on TCP 389 is never used |
| Collection host | DNS servers and domain controllers | UDP and TCP 53, UDP 389 | Domain controller location (DNS SRV lookup and CLDAP ping), needed only when a collector runs without `-Server` |
| Collection host | Domain controllers | TCP 445 | SYSVOL, Group Policy Preferences, and GPO security templates |
| Collection host | Domain controllers and administered CAs | TCP 5985 or 5986, and TCP 445 | Remote PowerShell and remote registry for CA and protocol posture |
| Collection host | Every `HostProtocol` and `LocalGroup` target | TCP 5985 or 5986 | Remote PowerShell to the member servers and workstations listed in `-ComputerName` |
| Collection host | SQL Server | TCP 1433 | Inventory and health writes |
| Health host | SQL Server | TCP 1433 | Health status reads |
| Administrator workstations | Authenticating reverse proxy for the health site | TCP 443 | Viewing the collector health page |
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

GitHub access is not required on any production host because packages are imported offline. If you later enable a cloud exporter in OpenTelemetry, add that sink's endpoint to the allow list before turning it on.

## Retention and gateway access maintenance

Schedule `src/Invoke-IdentityRetention.ps1` under an administrator SQL login to prune historical runs older than the retention window; the collector login cannot delete rows. To grant the gateway access to a new domain or tenant, add its `ScopeId` to `model.GatewayScope` for the gateway login.
