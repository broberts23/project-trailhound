# Deployment

The environment is PROTECTED and network connected. It is not air-gapped. SQL Server stays on the LAN. Power BI uses an on-premises data gateway in HTTPS mode and a scheduled refresh of the `model` schema. DirectQuery is not the default. Confirm the Power BI tenant is allowed to store this evidence before the first refresh. The gateway host is inside the assessment boundary because it can read the database.

Packages are imported. The collection host does not pull GitHub. Task Scheduler runs `pwsh -File src/Invoke-IdentityAudit.ps1` as a group managed service account. `src/Register-IdentityTasks.ps1` creates the tasks. `src/Invoke-IdentitySupervisor.ps1` runs every 15 minutes and marks a collector overdue when the last success is older than its interval plus grace. A non-zero exit, a start without a finish, or a drop to zero objects is a failed run. Both the failure and the overdue state write an Application event when the `IdentityEvidence` source exists. The health site is `src/Start-IdentityHealthSite.ps1` and does not depend on Power BI.

OpenTelemetry is sent to `config/otel-collector.yaml`, which writes a local file. Azure Monitor or CloudWatch is enabled by adding that exporter and its URL here. Sink credentials stay on the telemetry host.

TLS inspection is off for the gateway destinations. The corporate proxy must allow HTTPS CONNECT. Port 1433 stays on the LAN and is not sent through the proxy.

## LAN

| Source | Destination | Port | Why |
| --- | --- | --- | --- |
| Collection host | Domain controllers | TCP 636 | LDAPS |
| Collection host | Domain controllers | TCP 445 | SYSVOL and Group Policy Preferences files |
| Collection host | Domain controllers and administered CAs | TCP 445 | Remote registry for protocol and CA posture |
| Collection host | SQL Server | TCP 1433 | Inventory inserts |
| Health site host | SQL Server | TCP 1433 | Health read |
| Administrator workstations | Health site | TCP 443 | Health page |
| Gateway host | SQL Server | TCP 1433 | Scheduled refresh |

The gateway has no path to the domain controllers.

## Proxy, Entra and Azure collection host

| URL | Port |
| --- | --- |
| https://login.microsoftonline.com | TCP 443 |
| https://graph.microsoft.com | TCP 443 |
| https://management.azure.com | TCP 443 |

## Proxy, gateway host

HTTPS mode keeps Azure Relay on TCP 443. Ports 5671-5672 and 9350-9354 apply only when HTTPS mode is off. TCP 80 is the connectivity check and certificate revocation, not the data path. These names are the public-cloud table from [Adjust communication settings for the on-premises data gateway](https://learn.microsoft.com/en-us/data-integration/gateway/service-gateway-communication). A sovereign tenant uses the GCC, GCC High, or DoD table in that article instead.

| Destination | Port |
| --- | --- |
| *.download.microsoft.com | TCP 443 |
| *.powerbi.com | TCP 443 |
| *.analysis.windows.net | TCP 443 |
| *.login.windows.net, login.live.com, aadcdn.msauth.net, login.microsoftonline.com, *.microsoftonline-p.com | TCP 443 |
| *.servicebus.windows.net | TCP 443, and 5671-5672 plus 9350-9354 when HTTPS mode is off |
| *.msftncsi.com | TCP 80 |
| *.dc.services.visualstudio.com | TCP 443 |
| ecs.office.com | TCP 443 |
| gatewayadminportal.azure.com | TCP 443 |

GitHub is not required. Optional telemetry sinks are added to this list only when that exporter is turned on.
