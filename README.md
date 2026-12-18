# Identity Evidence

PowerShell 7.6 collectors inventory Active Directory, AD CS, protocol posture, Entra ID, PIM, and Azure resource metadata into self-hosted SQL Server. Power BI reads the `model` schema through an on-premises data gateway.

This is an evidence inventory for a slice of identity services and privileged environments. It does not rate an ASD Essentials assessment. BloodHound Community Edition is the source of the object model and of the report questions that are property filters or direct joins. It is not the runtime.

- License: [LICENSE](LICENSE)
- Attribution: [NOTICE](NOTICE)
- Pin and upstream files: [docs/SOURCES.md](docs/SOURCES.md)
- Pin upgrades: [docs/UPGRADING.md](docs/UPGRADING.md)
- Evidence scope: [docs/evidence-catalogue.md](docs/evidence-catalogue.md)
- Firewall and proxy: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)

Collectors run as a group managed service account on a dedicated Windows server, from a signed package that was imported. Task Scheduler starts each script. A supervisor flags a script that fails and a script that never starts. The health site reads the `health` schema and does not depend on Power BI.

```powershell
pwsh -NoProfile -File ./src/Invoke-IdentityAudit.ps1 -ConnectionString $env:IDENTITY_SQL -Scope contoso.local -Collectors User,Group,Membership
```
