# Collectors

The entry point `src/Invoke-IdentityAudit.ps1` accepts one or more collector names and dispatches each to its function in `src/Collectors.ps1`. If you run the script without `-Collectors`, it runs `User`, `Group`, and `Membership` so you can validate a domain quickly before enabling the full suite. For how each collected kind maps to report views, BloodHound questions, and ASD Essentials actions, see [Collection map](collection-map.md).

```mermaid
flowchart TB
  audit["Invoke-IdentityAudit.ps1"]
  ad["Active Directory LDAPS"]
  sysvol["SYSVOL"]
  remote["Remote PowerShell"]
  graphApi["Microsoft Graph"]
  arm["Azure Resource Manager"]
  sql["inventory.Document"]
  audit --> ad --> sql
  audit --> sysvol --> sql
  audit --> remote --> sql
  audit --> graphApi --> sql
  audit --> arm --> sql
```

## Available collectors

Collectors span five collection surfaces: LDAPS directory reads, SYSVOL policy inspection, remote PowerShell registry checks, Microsoft Graph, and Azure Resource Manager.

Every directory read, including the RootDSE lookup that supplies the naming contexts, binds to TCP 636 with SSL and never falls back to 389. Pass `-Server` to pin a domain controller, which is also how you collect another domain or forest. Without it, the collector asks the DC locator for a domain controller in the collection host's own domain.

| Name | Function | Reads | Document kinds |
| --- | --- | --- | --- |
| `Domain` | `Get-AdDomainInventory` | Domain object and trusted domains | `Domain`, `Trust` |
| `User` | `Get-AdPrincipalInventory` | User accounts | `User` |
| `Computer` | `Get-AdPrincipalInventory` | Computer accounts | `Computer` |
| `Group` | `Get-AdPrincipalInventory` | Groups | `Group` |
| `Membership` | `Get-AdMembershipInventory` | Group `member` attribute | `Membership` |
| `Structure` | `Get-AdStructureInventory` | OUs, containers, GPOs, GPO links | `OU`, `Container`, `GPO` |
| `Site` | `Get-AdSiteInventory` | Sites, servers, subnets | `Site`, `SiteServer`, `SiteSubnet` |
| `Delegation` | `Get-AdDelegationInventory` | Delegation attributes | `Delegation` |
| `Laps` | `Get-LapsPosture` | LAPS expiration attributes only | `LapsPosture` |
| `PasswordPolicy` | `Get-AdFineGrainedPasswordPolicy` | Fine-grained policies and applies-to | `PasswordSettings` |
| `KeyCredentialLink` | `Get-AdKeyCredentialLink` | Whether the attribute has values | `KeyCredentialLink` |
| `GppPassword` | `Get-GppPasswordPresence` | SYSVOL preference files | `GppPasswordPresence` |
| `Acl` | `Get-AdAclInventory` | Security descriptors | `Acl` |
| `CertServices` | `Get-AdcsDirectoryInventory` | PKI objects in the configuration partition | `EnterpriseCA`, `CertTemplate`, `RootCA`, `AIACA`, `IssuancePolicy`, `NTAuthStore` |
| `CaPosture` | `Get-AdcsCaPosture` | CA registry on named computers | `CaPosture` |
| `DcProtocol` | `Get-DcProtocolPosture` | DC registry and local LDAP ports | `DcProtocol` |
| `HostProtocol` | `Get-HostProtocolPosture` | SMB, NTLM, and WebClient on named hosts | `HostProtocol` |
| `GpoLocalGroup` | `Get-GpoLocalGroupInventory` | `GptTmpl.inf` in SYSVOL | `GpoLocalGroup`, `UserRight` |
| `LocalGroup` | `Get-LocalPrivilegedGroupInventory` | Local groups on named hosts | `LocalPrivilegedGroup` |
| `EntraDirectory` | `Get-EntraDirectoryInventory` | Users, groups, members, owners, tenant, devices | `EntraUser`, `EntraGroup`, `EntraMembership`, `EntraOwnership`, `Tenant`, `Device` |
| `EntraApp` | `Get-EntraAppInventory` | Apps, credential key ID and expiry, app-role assignments | `Application`, `ServicePrincipal`, `AppRoleAssignment` |
| `EntraRole` | `Get-EntraRoleInventory` | Role definitions and active assignments | `EntraRole`, `RoleAssignment` |
| `Pim` | `Get-EntraPimInventory` | Eligible assignments and policy rules | `PimEligibility`, `PimPolicy` |
| `PimActivation` | `Get-EntraPimActivationInventory` | Role assignment schedule instances | `PimActivation` |
| `AuthPosture` | `Get-EntraAuthPosture` | Authentication methods and Conditional Access | `AuthMethod`, `ConditionalAccess` |
| `AzureHierarchy` | `Get-AzureHierarchyInventory` | Management groups, subscriptions, resource groups | `ManagementGroup`, `Subscription`, `ResourceGroup` |
| `AzureResource` | `Get-AzureResourceInventory` | VMs, scale sets, vaults, sites, automation, registries, AKS, logic apps | `AzureResource` |
| `AzureRbac` | `Get-AzureRbacInventory` | Role assignments at management group and subscription scope | `AzureRoleAssignment` |
| `HybridLink` | `Get-HybridLinkInventory` | Current Entra users with an on-premises SID | `HybridLink` |

## Target parameters

Most directory and cloud collectors discover their scope automatically, while host-level posture checks require explicit computer lists so remote PowerShell is never pointed at the wrong machines.

| Parameter | Used by |
| --- | --- |
| `-Server` | LDAP collectors, when overriding the default domain controller |
| `-DomainController` | `DcProtocol` |
| `-CaComputer` | `CaPosture` |
| `-ComputerName` | `HostProtocol` and `LocalGroup` |
| `-Scope` | Stamped on every document; also read by `HybridLink` to match current Entra users |

## Sensitive material excluded from storage

Several checks verify whether a protective control exists or a legacy secret is present without pulling sensitive values into SQL Server.

| Collector | Dropped before the document is written |
| --- | --- |
| `Laps` | Password attributes; only whether an expiration attribute is populated |
| `KeyCredentialLink` | Attribute values; only the count of populated entries |
| `GppPassword` | The `cpassword` value; only the GPO ID and XML file name |
| `EntraApp` | `secretText`, `hint`, and `customKeyIdentifier` |
| `AzureResource` | Key Vault secret, key, and certificate contents; only vault RBAC settings and access-policy object IDs and permissions are kept |

## Concurrency and run tracking

Each collector run takes an exclusive session lock via `sp_getapplock` so a slow job cannot overlap with its next scheduled trigger. Every run writes an `inventory.Run` row recording the script's SHA-256 hash, the package version, and the pinned BloodHound commit `4d788d206fd1ad14ed463f5723c83bf69d728796`.
