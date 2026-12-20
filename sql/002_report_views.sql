-- Copyright 2026 TrailHound contributors
-- SPDX-License-Identifier: Apache-2.0
USE TrailHound;
GO

CREATE OR ALTER VIEW model.vw_CollectionQuality AS
SELECT ScopeId, Kind, ObjectCount, RunId FROM model.CollectionQuality;
GO

CREATE OR ALTER VIEW model.vw_AdHygiene AS
SELECT ScopeId, ObjectId, Kind, Name, Enabled, IsPrivileged,
    JSON_VALUE(Properties, '$.pwdlastset') AS pwdlastset,
    JSON_VALUE(Properties, '$.passwordnotreqd') AS passwordnotreqd,
    JSON_VALUE(Properties, '$.encryptedtextpwdallowed') AS reversibleencryption,
    JSON_VALUE(Properties, '$.usedeskeyonly') AS desonly,
    JSON_VALUE(Properties, '$.dontreqpreauth') AS dontreqpreauth,
    JSON_VALUE(Properties, '$.hasspn') AS hasspn,
    JSON_VALUE(Properties, '$.pwdneverexpires') AS pwdneverexpires,
    RunId
FROM model.DimPrincipal
WHERE Kind IN (N'User', N'Computer');
GO

CREATE OR ALTER VIEW model.vw_DirectoryStructure AS
SELECT ScopeId, Kind, ObjectId, Properties, RunId
FROM model.ReportDocument
WHERE Kind IN (N'OU', N'GPO', N'Site', N'Trust', N'Domain');
GO

CREATE OR ALTER VIEW model.vw_CertificatePolicy AS
SELECT ScopeId, Kind, ObjectId, Properties, RunId
FROM model.ReportDocument
WHERE Kind IN (N'EnterpriseCA', N'CertTemplate', N'RootCA', N'IssuancePolicy', N'CaPosture', N'DcProtocol');
GO

CREATE OR ALTER VIEW model.vw_ProtocolPosture AS
SELECT ScopeId, Kind, ObjectId, Properties, RunId
FROM model.ReportDocument
WHERE Kind IN (N'DcProtocol', N'HostProtocol');
GO

CREATE OR ALTER VIEW model.vw_EntraPrivileged AS
SELECT ScopeId, Kind, ObjectId, Properties, RunId
FROM model.ReportDocument
WHERE Kind IN (N'EntraRole', N'RoleAssignment', N'PimEligibility', N'PimActivation', N'PimPolicy', N'AuthMethod', N'ConditionalAccess');
GO

CREATE OR ALTER VIEW model.vw_AppRoleAssignments AS
SELECT ScopeId, ObjectId, Properties, RunId
FROM model.ReportDocument
WHERE Kind IN (N'Application', N'ServicePrincipal');
GO

CREATE OR ALTER VIEW model.vw_HybridOverlap AS
SELECT ScopeId, ObjectId, Properties, RunId
FROM model.ReportDocument
WHERE Kind = N'HybridLink';
GO

CREATE OR ALTER VIEW model.vw_AdditionalIdentityLists AS
SELECT d.ScopeId, d.Kind, d.ObjectId, d.Properties, d.RunId
FROM model.ReportDocument d
WHERE d.Kind IN (N'PasswordSettings', N'KeyCredentialLink', N'GppPasswordPresence', N'LapsPosture', N'Delegation');
GO

CREATE OR ALTER VIEW model.vw_ReplicationRights AS
SELECT d.ScopeId, d.ObjectId,
    JSON_VALUE(ace.value, '$.trustee') AS TrusteeId,
    JSON_VALUE(ace.value, '$.objecttype') AS ObjectType,
    d.RunId
FROM model.ReportDocument d
CROSS APPLY OPENJSON(d.Properties, '$.aces') AS ace
WHERE d.Kind = N'Acl'
  AND JSON_VALUE(ace.value, '$.objecttype') IN (
      N'1131f6aa-9c07-11d1-f79f-00c04fc2dcd2',
      N'1131f6ad-9c07-11d1-f79f-00c04fc2dcd2',
      N'89e95b76-444d-4c62-991a-0facbeda640c'
  )
  AND JSON_VALUE(ace.value, '$.trustee') NOT LIKE N'%-516';
GO

CREATE OR ALTER VIEW model.vw_Evidence AS
SELECT ScopeId, ActionId, DomainName, Condition, Proves, CoverageNote, ObjectId, RunId
FROM model.FactEvidence;
GO

CREATE OR ALTER VIEW model.vw_Drift AS
SELECT ScopeId, ObjectId, Kind, ChangeType, Detail, RunId, PreviousRunId
FROM model.FactDrift;
GO

CREATE OR ALTER VIEW model.vw_RoleAssignment AS
SELECT ScopeId, PrincipalId, RoleId, AssignmentScope, State, Plane, RunId
FROM model.FactRoleAssignment;
GO

CREATE OR ALTER VIEW model.vw_ProtocolFacts AS
SELECT ScopeId, Computer, ControlName, ControlValue, RunId
FROM model.FactProtocol;
GO
