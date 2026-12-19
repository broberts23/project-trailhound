# Contract gaps

Every fixture in this folder traces to an entry in a `_sources.json` file. The surfaces below have no official contract we could find, so the tests either avoid asserting the unknown part or pin only the behaviour the code chooses. Each entry says what is missing, what the tests do in the meantime, and how to close the gap. When one closes, add the evidence to the matching `_sources.json`, tighten the named test, and delete the entry here.

## Microsoft Graph

### `methodsRegistered` enumeration

The `userRegistrationDetails` example shows only `microsoftAuthenticatorPush`, `mobilePhone` and `softwareOneTimePasscode`. `Get-EntraAuthPosture` also treats `windowsHelloForBusiness`, `passKeyDeviceBound` and `fido2` as phishing resistant. Those three strings appear in our fixtures only as Conditional Access authentication-strength combinations (`conditional-access-policies-list.json`), which is a different enum. The `passKeyDeviceBound` test in `Collectors.Entra.Tests.ps1` therefore proves the code path only, not the wire value.

To close it, fetch the `userRegistrationDetails` resource page and the `$metadata` document for v1.0, and record the `methodsRegistered` member list:

```powershell
Invoke-MgGraphRequest -Uri 'https://graph.microsoft.com/v1.0/$metadata' -OutputFilePath metadata.xml
Select-Xml -Path metadata.xml -XPath "//*[local-name()='EnumType']" | Where-Object { $_.Node.Name -match 'method' }
```

If the field is a plain `Collection(Edm.String)`, run `GET /reports/authenticationMethods/userRegistrationDetails?$top=50` in a test tenant that has a FIDO2 key and Windows Hello enrolled. Record the observed strings as observed rather than documented.

### `grantControls` nullability

The Conditional Access example always populates `grantControls`. The collector now reads `builtInControls` through `Get-OptionalProperty`, because a session-only policy plausibly returns `grantControls: null`, but no page we found says so. To close it, create a report-only policy with session controls and no grant controls in a test tenant, then capture `GET /identity/conditionalAccess/policies/{id}`.

### `$select` with null and navigation properties

The fixtures assume Graph omits nothing when `$select` names a property whose value is null. The documentation examples only show populated values. To close it, capture `GET /users?$select=id,onPremisesSecurityIdentifier,lastPasswordChangeDateTime` for a cloud-only user, and confirm the key is present with `null`.

## Active Directory and Windows hosts

### `EDITF_ATTRIBUTESUBJECTALTNAME2`

Neither the numeric value nor the full `PolicyModules\...\EditFlags` registry path appears on any official page (see `ad/flag-contracts.json`, `caEditFlags`). The CA test in `Collectors.Remote.Tests.ps1` feeds only `0` and `-1`, so it doesn't depend on the bit's position. To close it, install the Windows SDK and read the constant from `certsrv.h`:

```powershell
Select-String -Path "${env:ProgramFiles(x86)}\Windows Kits\10\Include\*\um\certsrv.h" -Pattern 'EDITF_ATTRIBUTESUBJECTALTNAME2'
```

On a lab CA, run `certutil -getreg policy\EditFlags` before and after `certutil -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2`, then read the key with `Get-ItemProperty` to confirm the path the collector uses.

### CA registry values `RoleSeparationEnabled`, `InterfaceFlags`, `EnrollmentAgentRights`

The collector reads these from `CertSvc\Configuration\<CA>`, but no fixture documents their type or encoding. In particular, `EnrollmentAgentRights` may be a binary security descriptor rather than a number, in which case `[string]` would store `System.Byte[]`. Tests pass them through unchanged and assert nothing about their meaning. To close it, export the key from a lab CA with `reg query ... /v <name>` and record the `REG_*` type of each value.

### NTLM restriction values

The registry location and type of `RestrictSendingNTLMTraffic` and `RestrictReceivingNTLMTraffic` are undocumented. `NtlmMinServerSec` and `NtlmMinClientSec` were observed as `REG_DWORD` under `Lsa\MSV1_0` on one host only (see `ad/registry-contracts.json`). To close it, set each policy through `secpol.msc` on a lab host, then diff `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` and `Lsa\MSV1_0` before and after with `reg export`.

### `LmCompatibilityLevel` value type

The path is documented, but the type is not. Tests feed an `[int]`, which matches the `Get-ItemProperty` read type observed for a DWORD on Windows PowerShell 5.1.26100. Confirm it with `(Get-Item HKLM:\SYSTEM\CurrentControlSet\Control\Lsa).GetValueKind('LmCompatibilityLevel')` on a host where the policy is set.

### `Get-ItemProperty` and `Get-LocalGroupMember` shapes

Both shapes are observed only. The runtime type of `Get-LocalGroupMember` output differs from the documented type name. The tests mock only `Name`, `SID`, `ObjectClass` and `PrincipalSource`, with the observed types. To close it, repeat the observation on PowerShell 7.6 on a domain-joined Windows Server 2022 host and record it in `ad/_sources.json`.

### `DirectorySearcher` marshalling on .NET Framework

`ad/directorysearcher-marshalling.md` verifies the .NET (Core) implementation only. The entry-point scripts declare `#Requires -Version 7.6`, so Windows PowerShell 5.1 is out of scope unless that changes. If it does, run `New-LdapSearchResult`'s attribute set through a real `DirectorySearcher` on 5.1 against a lab DC, and compare the property value types.

## Azure Resource Manager

### List response examples

`arm/resource-groups-list.schema-derived.json` and `arm/resources-list.schema-derived.json` are built from the OpenAPI schema at the commit recorded in `arm/_sources.json`, because the specification ships no example for these operations. The fields follow the schema, but the values are illustrative. To close it, capture real responses from a test subscription:

```powershell
Invoke-AzRestMethod -Path '/subscriptions/<id>/resourcegroups?api-version=2021-04-01' -Method GET
Invoke-AzRestMethod -Path '/subscriptions/<id>/resources?api-version=2021-04-01' -Method GET
```

Scrub tenant-specific identifiers, then replace the schema-derived files.

### Role assignments across scopes

The collector lists each management group and subscription with `$filter=atScope()`, which the REST reference describes as returning assignments "at or above the scope". An assignment made at a management group can therefore come back again at every child subscription, so the collector keeps the first row for each assignment `id`, and the tests feed it the same assignment at two scopes. The documentation still shows no recorded response for an inherited assignment. To close the gap, assign a role at a management group, list assignments at a child subscription with `atScope()`, and record the response.
