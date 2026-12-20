# Collection Map

[Collectors](collectors.md) lists what each script reads, and [query-map.json](query-map.json) maps 98 prebuilt queries from BloodHound Community Edition (`commonSearchesAGI.ts`) to TrailHound report pages. This document bridges the two: it traces what the 29 collectors gather, where those facts land in SQL Server, and which report questions or [ASD Essentials](evidence-catalogue.md) actions depend on them.

```mermaid
flowchart LR
  collectors["29 collectors"]
  kinds["52 document kinds in inventory.Document"]
  facts["Flattened dimensions and facts"]
  reportDocs["model.ReportDocument"]
  built["8 mapped BloodHound pages (65 queries)"]
  native["6 TrailHound evidence and drift pages"]
  notBuilt["33 not-built pathfinding or attack queries"]
  collectors --> kinds
  kinds --> facts --> built
  kinds --> reportDocs --> built
  facts --> native
  reportDocs --> native
  notBuilt -. "Excluded by design" .-> built
```

## Why each collector runs

Every collector writes JSON rows to `inventory.Document`, updates `model.CollectionQuality` with per-kind counts, and participates in `model.FactDrift` whenever a second run of that kind exists. Beyond quality and drift, collectors feed specific `model` tables, report views, prebuilt questions, and Essentials actions.

### Active Directory directory, groups, and topology

| Collector | Kinds collected | Key facts gathered | Model targets | Questions and actions answered |
| --- | --- | --- | --- | --- |
| `Domain` | `Domain`, `Trust` | Domain functional level, `ms-DS-MachineAccountQuota`, `dsHeuristics`, smart-card password expiration setting; trust direction, type, attributes, SID, and SID-filtering flag | `ReportDocument` -> `vw_DirectoryStructure` | Domain join quota and smart-card password expiry questions on `AD hygiene`; `Map domain trusts` on `Directory structure` |
| `User` | `User` | SID, SAM account name, DN, `adminCount`, `pwdLastSet`, `lastLogon`, `lastLogonTimestamp`, `whenCreated`, SPNs, `sIDHistory`, and UAC flags (`enabled`, `dontreqpreauth`, `pwdneverexpires`, `passwordnotreqd`, `encryptedtextpwdallowed`, `usedeskeyonly`, `unconstraineddelegation`, `smartcardrequired`) | `DimPrincipal` -> `vw_AdHygiene`; `FactEvidence` (`IT.PRO-13.1`) | Account hygiene, Kerberoasting/AS-REP prerequisites, inactivity, AdminSDHolder protection, and smart-card settings on `AD hygiene` and `Additional identity lists`; stale enabled users for `IT.PRO-13.1` |
| `Computer` | `Computer` | SID, SAM account name, DN, `adminCount`, logon/password timestamps, `operatingSystem`, SPNs, `sIDHistory`, UAC flags, and `haslaps` (from expiration attributes only) | `DimPrincipal` -> `vw_AdHygiene` | Unsupported OS, computer delegation/hygiene, and `haslaps` on `AD hygiene`; supports `IT.PRO-13.6` context |
| `Group` | `Group` | SID, SAM account name, DN, `adminCount`, `groupType` (`groupscope`), and `sIDHistory` | `DimPrincipal` | Built-in privileged RID detection (`512`, `519`, `544`, `518`, `548`, `549`, `551`, `526`, `527`), `All Domain Admins`, `All members of Protected Users`, and foreign group membership |
| `Membership` | `Membership` | Ranged `member` DNs per group | `FactMembership`, `FactMembershipClosure` -> `DimPrincipal.IsPrivileged`; `FactEvidence` (`IT.PRO-12.1` to `12.3`) | Nested group privilege (`IsPrivileged`), `Nested groups within Tier Zero / High Value`, and access-review inputs for `IT.PRO-12.1`, `IT.PRO-12.2`, and `IT.PRO-12.3` |
| `Structure` | `OU`, `Container`, `GPO` | Distinguished names, names, display names, `gPLink`, and `gPOptions` | `ReportDocument` -> `vw_DirectoryStructure` (`OU`, `GPO`); `Container` stays in `inventory.Document` (`CollectionQuality`, `FactDrift`) | `Map OU structure`, `AdminSDHolder to protected objects relationship`, and GPO link layout on `Directory structure` |
| `Site` | `Site`, `SiteServer`, `SiteSubnet` | Site DNs and `gPLink`; server and subnet DNs and `siteObject` | `ReportDocument` -> `vw_DirectoryStructure` (`Site`); `SiteServer` and `SiteSubnet` stay in `inventory.Document` (`CollectionQuality`, `FactDrift`) | `Map AD site topology`, `Map site controllers`, `Map site-linked GPOs`, `Map site-linked GPO controllers`, and `Map site servers to computers` on `Directory structure` |

### Active Directory security posture and permissions

| Collector | Kinds collected | Key facts gathered | Model targets | Questions and actions answered |
| --- | --- | --- | --- | --- |
| `Delegation` | `Delegation` | Principals with unconstrained delegation, `msDS-AllowedToDelegateTo` targets, or presence of `msDS-AllowedToActOnBehalfOfOtherIdentity` | `ReportDocument` -> `vw_AdditionalIdentityLists` | Standalone delegation inventory on `Additional identity lists` without computing shortest-path attack edges |
| `Laps` | `LapsPosture` | Computer SID, SAM account name, and booleans for whether `ms-Mcs-AdmPwdExpirationTime` or `msLAPS-PasswordExpirationTime` is populated | `ReportDocument` -> `vw_AdditionalIdentityLists`; `FactEvidence` (`IT.PRO-13.6`) | Verifies LAPS deployment posture for `IT.PRO-13.6` without ever reading LAPS password attributes |
| `PasswordPolicy` | `PasswordSettings` | Domain `minPwdLength` and fine-grained PSO precedence, minimum length, complexity flag, `appliesTo` DNs, and `weakerThanDomain` comparison | `ReportDocument` -> `vw_AdditionalIdentityLists` | Surfaces fine-grained password policies weaker than domain policy on `Additional identity lists` |
| `KeyCredentialLink` | `KeyCredentialLink` | Principal SID, SAM account name, `populated`, and `valuecount` for `msDS-KeyCredentialLink` | `ReportDocument` -> `vw_AdditionalIdentityLists` | Identifies accounts with populated shadow-credential entries on `Additional identity lists` without storing key bytes |
| `GppPassword` | `GppPasswordPresence` | GPO GUID and XML file name in SYSVOL containing `cpassword=` | `ReportDocument` -> `vw_AdditionalIdentityLists` | Flags legacy Group Policy Preferences password files on `Additional identity lists` without storing `cpassword` |
| `GpoLocalGroup` | `GpoLocalGroup`, `UserRight` | `GptTmpl.inf` `[Group Membership]` entries for Administrators, Remote Desktop Users, Distributed COM Users, and Remote Management Users, plus `[Privilege Rights]` (`Se*`) assignments | `CollectionQuality`, `FactDrift` (retained in `inventory.Document`) | Preserves GPO-pushed local privilege policy in `inventory.Document` for drift and historical audit without scoring attack paths |
| `LocalGroup` | `LocalPrivilegedGroup` | Current members of Administrators, Remote Desktop Users, Distributed COM Users, and Remote Management Users on named hosts | `CollectionQuality`, `FactDrift` (retained in `inventory.Document`) | Records actual local privileged membership on target servers for drift and manual access review |
| `Acl` | `Acl` | Security descriptor owner SID and DACL entries (`trustee`, `right`, `objecttype`, `inherited`) | `FactPermission`; `ReportDocument` -> `vw_ReplicationRights`; `FactEvidence` (`IT.PRO-12.1` to `12.3`) | Raw permission ledger for `IT.PRO-12.1` to `12.3`, issuance policy / template / AdminSDHolder permissions, and `Replication rights` (replication GUID ACEs excluding `-516`) |

### AD CS and protocol posture

| Collector | Kinds collected | Key facts gathered | Model targets | Questions and actions answered |
| --- | --- | --- | --- | --- |
| `CertServices` | `EnterpriseCA`, `CertTemplate`, `RootCA`, `AIACA`, `IssuancePolicy`, `NTAuthStore` | Published templates, template OIDs, EKUs, enrollment/name flags (`enrolleesuppliessubject`, `requiresmanagerapproval`, `nosecurityextension`), RA signatures, validity/renewal periods, and `oidgrouplink` | `ReportDocument` -> `vw_CertificatePolicy` (`EnterpriseCA`, `CertTemplate`, `RootCA`, `IssuancePolicy`); `AIACA` and `NTAuthStore` stay in `inventory.Document` (`CollectionQuality`, `FactDrift`) | `PKI hierarchy`, `Public Key Services container`, template enrollment/agent/no-security-extension checks, `Non-default permissions on IssuancePolicy nodes`, and `OIDGroupLink` on `Certificate policy` |
| `CaPosture` | `CaPosture` | CA registry `RoleSeparationEnabled`, `EditFlags` (CA and policy module, including `isuserspecifiessanenabled`), `EnrollmentAgentRights`, and `InterfaceFlags` | `ReportDocument` -> `vw_CertificatePolicy` | CA configuration posture alongside directory PKI objects on `Certificate policy` |
| `DcProtocol` | `DcProtocol` | DC registry `LDAPServerIntegrity`, `LdapEnforceChannelBinding`, loopback TCP `389`/`636` reachability, `StrongCertificateBindingEnforcement`, `CertificateMappingMethods`, `NtlmMinServerSec`, `NtlmMinClientSec`, and `LmCompatibilityLevel` | `FactProtocol` -> `vw_ProtocolFacts`; `ReportDocument` -> `vw_CertificatePolicy`, `vw_ProtocolPosture`; `FactEvidence` (`IT.PRO-13.5`) | Weak certificate binding and UPN mapping checks on `Certificate policy`, protocol posture on `Protocol posture` / `Protocol facts`, and `IT.PRO-13.5` |
| `HostProtocol` | `HostProtocol` | Member host `RequireSecuritySignature`, `EnableSecuritySignature`, `RestrictSendingNTLMTraffic`, `RestrictReceivingNTLMTraffic`, and `WebClient` service state | `FactProtocol` -> `vw_ProtocolFacts`; `ReportDocument` -> `vw_ProtocolPosture`; `FactEvidence` (`IT.PRO-13.5`) | Outgoing NTLM Deny All, WebClient running, and inbound SMB signing checks on `Protocol posture` and `Protocol facts`; `IT.PRO-13.5` |

### Entra ID, PIM, and hybrid identity

| Collector | Kinds collected | Key facts gathered | Model targets | Questions and actions answered |
| --- | --- | --- | --- | --- |
| `EntraDirectory` | `EntraUser`, `EntraGroup`, `EntraMembership`, `EntraOwnership`, `Tenant`, `Device` | User enabled state, user type, UPN, `onPremisesSecurityIdentifier`, sync flag; group security/role-assignable flags, members, owners; tenant display name; device OS, version, trust type, enabled state | `DimPrincipal` (`EntraUser`, `Device`); `EntraGroup`, `EntraMembership`, `EntraOwnership`, `Tenant` stay in `inventory.Document` (`CollectionQuality`, `FactDrift`) | External/disabled/synced user checks on `Entra privileged access`, `Devices with unsupported operating systems` on `AD hygiene`, and source documents for `HybridLink` |
| `EntraApp` | `Application`, `ServicePrincipal`, `AppRoleAssignment` | App password credential `keyId`, start/end timestamps, `longLived` (>365 days), federated identity credentials; service principal `appOwnerOrganizationId`; Graph app-role assignments with `highPrivilege` flag | `DimPrincipal` (`ServicePrincipal`); `ReportDocument` -> `vw_AppRoleAssignments` (`Application`, `ServicePrincipal`); `FactPermission` (`AppRoleAssignment`, `ObjectType = 'GraphAppRole'`) | `All service principals with Microsoft Graph privilege to grant arbitrary App Roles` and `All service principals with Microsoft Graph App Role assignments` on `App role assignments`; permission ledger for `IT.PRO-12.1` to `12.3` |
| `EntraRole` | `EntraRole`, `RoleAssignment` | Entra role definitions (`displayName`, `templateId`, `isBuiltIn`) and active assignments (`principalId`, `roleDefinitionId`, `directoryScopeId`) | `ReportDocument` -> `vw_EntraPrivileged`; `FactRoleAssignment` -> `vw_RoleAssignment` (`state = 'active'`, `plane = 'entra'`) | `All Global Administrators`, `All members of high privileged roles`, and active Entra role questions on `Entra privileged access`, `Role assignments`, and `Hybrid overlap` |
| `Pim` | `PimEligibility`, `PimPolicy` | Eligible role schedule instances and role management policy rules (`isEnabled`, `setting`, `maximumDuration`) | `ReportDocument` -> `vw_EntraPrivileged`; `FactRoleAssignment` (`state = 'eligible'`); `FactPimPolicy`; `FactEvidence` (`IT.PRO-05.2`) | Direct and group-delegated PIM eligibility and approval questions on `Entra privileged access`, plus `IT.PRO-05.2` time-bound privilege evidence |
| `PimActivation` | `PimActivation` | Active role assignment schedule instances (`startDateTime`, `endDateTime`) | `ReportDocument` -> `vw_EntraPrivileged` | Hourly visibility into active PIM role activations (`IT.PRO-05.2` and `Entra privileged access`) |
| `AuthPosture` | `AuthMethod`, `ConditionalAccess` | User MFA registration, registered methods, `phishingResistant` flag (`windowsHelloForBusiness`, `passKeyDeviceBound`, `fido2`); Conditional Access policy state, `builtInControls`, `clientAppTypes` | `ReportDocument` -> `vw_EntraPrivileged`; `FactEvidence` (`IT.PRO-13.4`) | Phishing-resistant MFA vs SMS/voice/push inventory (`IT.PRO-13.4`) and legacy-authentication Conditional Access posture (`IT.PRO-13.5`) |
| `HybridLink` | `HybridLink` | Matches current `EntraUser` documents with `onpremid` to their on-premises SID | `FactHybridLink`; `ReportDocument` -> `vw_HybridOverlap` | All 7 `Hybrid overlap` questions and synced-user privilege checks on `AD hygiene` and `Entra privileged access` |

### Azure Resource Manager

| Collector | Kinds collected | Key facts gathered | Model targets | Questions and actions answered |
| --- | --- | --- | --- | --- |
| `AzureHierarchy` | `ManagementGroup`, `Subscription`, `ResourceGroup` | Management group names and tenant ID; subscription IDs, state, parent tenants; resource group names and locations | `CollectionQuality`, `FactDrift` (retained in `inventory.Document`) | Scope boundary and asset inventory counts for `IT.IDE-01.2` |
| `AzureResource` | `AzureResource` | VMs, VM scale sets, Key Vaults (`enableRbacAuthorization` and access-policy object IDs and permissions only), App Services, Logic Apps, Automation Accounts, Container Registries, and AKS clusters | `CollectionQuality`, `FactDrift` (retained in `inventory.Document`) | Cloud compute/workload inventory and Key Vault authorization mode (`IT.IDE-01.2`) without reading vault secrets, keys, or certificates |
| `AzureRbac` | `AzureRoleAssignment` | Deduplicated role assignments across management groups and subscriptions (`principalId`, `roleDefinitionId`, `scope`) | `FactRoleAssignment` -> `vw_RoleAssignment` (`state = 'active'`, `plane = 'azureRbac'`) | Azure RBAC inputs for `Role assignments`, `Hybrid overlap`, and access reviews under `IT.PRO-12.1` to `12.3` |

## Mapped BloodHound questions by report page

Of the 98 queries in [query-map.json](query-map.json), 65 map to 8 SQL report views:

### AD hygiene (`model.vw_AdHygiene`, 20 queries)

Populated by `User`, `Computer`, `Group`, `Membership`, `Domain`, `EntraDirectory`, and `HybridLink` (bound in `TrailHound.pbip`):

- `All Domain Admins`
- `Locations of Tier Zero / High Value objects`
- `Location of AdminSDHolder Protected objects`
- `Principals with foreign domain group membership`
- `Enabled Tier Zero / High Value principals inactive for 60 days`
- `Tier Zero / High Value enabled users not requiring smart card authentication`
- `Domains where any user can join a computer to the domain`
- `Domains with smart card accounts where smart account passwords do not expire`
- `Computers with unsupported operating systems`
- `Users which do not require password to authenticate`
- `Users with passwords not rotated in over 1 year`
- `Nested groups within Tier Zero / High Value`
- `Principals with passwords stored using reversible encryption`
- `Principals with DES-only Kerberos authentication`
- `Principals with weak supported Kerberos encryption types`
- `Tier Zero / High Value users with non-expiring passwords`
- `Tier Zero principals without AdminSDHolder protection`
- `AdminSDHolder to protected objects relationship`
- `Tier Zero AD principals synchronized with Entra ID`
- `Devices with unsupported operating systems`

### Entra privileged access (`model.vw_EntraPrivileged`, 13 queries)

Populated by `EntraRole`, `Pim`, `PimActivation`, and `AuthPosture` (joined with `EntraDirectory` and `HybridLink` data):

- `Disabled Tier Zero / High Value principals`
- `All Global Administrators`
- `All members of high privileged roles`
- `Entra Users with Entra Admin Role direct eligibility`
- `Entra Users with Entra Admin Roles group delegated eligibility`
- `Entra Users with Entra Admin Role approval (direct)`
- `Entra Users with Entra Admin Role approval (group delegated)`
- `Foreign principals in Tier Zero / High Value targets`
- `Tier Zero / High Value external Entra ID users`
- `Synced Entra Users with Entra Admin Role direct eligibility`
- `Synced Entra Users with Entra Admin Roles group delegated eligibility`
- `Synced Entra Users with Entra Admin Role approval (direct)`
- `Synced Entra Users with Entra Admin Role approval (group delegated)`

### Certificate policy (`model.vw_CertificatePolicy`, 8 queries)

Populated by `CertServices`, `CaPosture`, and `DcProtocol`:

- `PKI hierarchy`
- `Enrollment rights on published certificate templates`
- `Enrollment rights on published enrollment agent certificate templates`
- `Enrollment rights on published certificate templates with no security extension`
- `Domain controllers with weak certificate binding enabled`
- `Domain controllers with UPN certificate mapping enabled`
- `Non-default permissions on IssuancePolicy nodes`
- `Enrollment rights on CertTemplates with OIDGroupLink`

### Directory structure (`model.vw_DirectoryStructure`, 8 queries)

Populated by `Domain`, `Structure`, and `Site`:

- `Map domain trusts`
- `Map OU structure`
- `Map AD site topology`
- `Map site controllers`
- `Map site-linked GPOs`
- `Map site-linked GPO controllers`
- `Map site servers to computers`
- `Public Key Services container`

### Hybrid overlap (`model.vw_HybridOverlap`, 7 queries)

Populated by `HybridLink` alongside `Membership`, `EntraRole`, `AzureRbac`, and `EntraDirectory`:

- `Entra Users synced from On-Prem Users added to Domain Admins group`
- `On-Prem Users synced to Entra Users with Entra Admin Roles (direct)`
- `On-Prem Users synced to Entra Users with Entra Admin Roles (group delegated)`
- `On-Prem Users synced to Entra Users with Azure RM Roles (direct)`
- `On-Prem Users synced to Entra Users with Azure RM Roles (group delegated)`
- `On-Prem Users synced to Entra Users that Own Entra Objects`
- `On-Prem Users synced to Entra Users with Entra Group Membership`

### Protocol posture (`model.vw_ProtocolPosture`, 4 queries)

Populated by `DcProtocol`, `HostProtocol`, and `Group` / `Membership` (for Protected Users):

- `Computers with the outgoing NTLM setting set to Deny all`
- `All members of Protected Users`
- `Computers with the WebClient running`
- `Computers not requiring inbound SMB signing`

### Additional identity lists (`model.vw_AdditionalIdentityLists`, 3 queries)

Populated by `User` (`DimPrincipal` / `vw_AdHygiene` filters), `PasswordPolicy`, `KeyCredentialLink`, `GppPassword`, `Laps`, and `Delegation`:

- `Kerberoastable members of Tier Zero / High Value groups`
- `All Kerberoastable users`
- `AS-REP Roastable users (DontReqPreAuth)`

### App role assignments (`model.vw_AppRoleAssignments`, 2 queries)

Populated by `EntraApp` (`Application`, `ServicePrincipal`, and `AppRoleAssignment` in `model.FactPermission`):

- `All service principals with Microsoft Graph privilege to grant arbitrary App Roles`
- `All service principals with Microsoft Graph App Role assignments`

## TrailHound pages outside the BloodHound query map

`reports/pages.json` and `sql/002_report_views.sql` include six views beyond the 8 mapped pages above:

| Page | SQL view | Source collectors | Role |
| --- | --- | --- | --- |
| `Collection quality` | `model.vw_CollectionQuality` | All collectors | Active snapshot object counts per kind so missing runs are spotted before trusting posture numbers (bound in `TrailHound.pbip`) |
| `Evidence` | `model.vw_Evidence` | `User`, `AuthPosture`, `DcProtocol`, `HostProtocol`, `Laps`, `Membership`, `Pim`, plus snapshot counts and drift | Maps technical observations to in-scope ASD Essentials actions (`IT.IDE-01.2`, `IT.PRO-13.1/4/5/6`, `IT.PRO-12.1-3`, `IT.PRO-05.2`, `IT.PRO-04.3`) (bound in `TrailHound.pbip`) |
| `Replication rights` | `model.vw_ReplicationRights` | `Acl` | Lists non-DC (`%-516`) trustees holding AD replication extended right GUIDs (`1131f6aa...`, `1131f6ad...`, `89e95b76...`) as raw ACL facts rather than an attack-named DCSync finding |
| `Drift` | `model.vw_Drift` | All collectors | Reports objects added or modified since the previous run of the same kind (`IT.PRO-04.3`) |
| `Role assignments` | `model.vw_RoleAssignment` | `EntraRole`, `Pim`, `AzureRbac` | Combined Entra active/eligible and Azure RBAC ledger (`model.FactRoleAssignment`) |
| `Protocol facts` | `model.vw_ProtocolFacts` | `DcProtocol`, `HostProtocol` | Flattened per-computer, per-control protocol posture (`model.FactProtocol`) |

## Why 33 upstream queries are `not-built`

The remaining 33 entries in [query-map.json](query-map.json) are marked `not-built` because TrailHound intentionally avoids pathfinding graphs, session enumeration, and attack-named findings:

| Excluded category | Count | Excluded queries | What TrailHound provides instead |
| --- | --- | --- | --- |
| Shortest-path traversal | 12 | `Paths from Domain Users to Tier Zero / High Value targets`, `Shortest paths to systems trusted for unconstrained delegation`, `Shortest paths to Domain Admins from Kerberoastable users`, `Shortest paths to Tier Zero / High Value targets`, `Shortest paths from Domain Users to Tier Zero / High Value targets`, `Shortest paths to Domain Admins`, `Shortest paths from Owned objects to Tier Zero`, `Shortest paths from Owned objects`, `Shortest paths from Entra Users to Tier Zero / High Value targets`, `Shortest paths to privileged roles`, `Shortest paths from Azure Applications to Tier Zero / High Value targets`, `Shortest paths to Azure Subscriptions` | `FactMembershipClosure` (group nesting depth up to 15), `Delegation`, `FactPermission`, and `FactRoleAssignment` provide flat inventories without graph pathing |
| ADCS ESC attack findings | 8 | `Enrollment rights on published ESC1 certificate templates`, `Enrollment rights on published ESC2 certificate templates`, `Compromising permissions on ADCS nodes (ESC5)`, `Enrollment rights on certificate templates published to Enterprise CA with User Specified SAN enabled (ESC6)`, `Enrollment rights on certificate templates published to Enterprise CA with disabled security extension (ESC16)`, `CA Administrators and CA Managers (ESC7)`, `Enrollment rights on certificate templates published to Enterprise CA with vulnerable HTTP(S) endpoint (ESC8)`, `Enrollment rights on certificate templates published to Enterprise CA with vulnerable RPC endpoint (ESC11)` | `CertServices` and `CaPosture` populate `vw_CertificatePolicy` with raw template flags (`enrolleesuppliessubject`, `nosecurityextension`), CA `EditFlags`/`InterfaceFlags`, and `Acl` permissions in `FactPermission` |
| ESC8 / ESC11 CA vulnerability labels | 2 | `ESC8-vulnerable Enterprise CAs`, `ESC11-vulnerable Enterprise CAs` | `CaPosture` captures `InterfaceFlags` and CA registry settings in `vw_CertificatePolicy` |
| Session, local-admin, and Domain Users privilege edges | 6 | `Computers where Domain Users are local administrators`, `Computers where Domain Users can read LAPS passwords`, `Workstations where Domain Users can RDP`, `Servers where Domain Users can RDP`, `Dangerous privileges for Domain Users groups`, `Domain Admins logons to non-Domain Controllers` | `LocalGroup`, `GpoLocalGroup`, `Laps`, and `Acl` capture group membership, GPO privilege rights, LAPS expiration posture, and ACLs without collecting active user logon sessions or computing effective RDP/LAPS edges |
| NTLM relay and coercion edges | 2 | `All coerce and NTLM relay edges`, `DCs vulnerable to NTLM relay to LDAP attacks` | `DcProtocol` and `HostProtocol` record LDAP signing, EPA/channel binding, SMB signing, `WebClient`, and NTLM restriction settings in `vw_ProtocolPosture` and `vw_ProtocolFacts` |
| Other attack-named or edge queries | 3 | `Principals with DCSync privileges`, `Kerberoastable users with most admin privileges`, `Cross-forest trusts with abusable configuration` | `vw_ReplicationRights` lists raw replication ACEs; `vw_AdHygiene` lists SPN accounts alongside `IsPrivileged`; `vw_DirectoryStructure` records trust attributes and `spoofsidhistoryblocked` |
