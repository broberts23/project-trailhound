-- Copyright 2026 Identity Evidence contributors
-- SPDX-License-Identifier: Apache-2.0
USE IdentityEvidence;
GO

IF OBJECT_ID(N'model.FactRoleAssignment', N'U') IS NULL
CREATE TABLE model.FactRoleAssignment (
    ScopeId nvarchar(256) NOT NULL,
    PrincipalId nvarchar(512) NOT NULL,
    RoleId nvarchar(512) NOT NULL,
    AssignmentScope nvarchar(512) NULL,
    State nvarchar(16) NOT NULL,
    Plane nvarchar(16) NOT NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.FactPimPolicy', N'U') IS NULL
CREATE TABLE model.FactPimPolicy (
    ScopeId nvarchar(256) NOT NULL,
    RoleId nvarchar(512) NOT NULL,
    PolicyId nvarchar(512) NOT NULL,
    Rules nvarchar(max) NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.FactProtocol', N'U') IS NULL
CREATE TABLE model.FactProtocol (
    ScopeId nvarchar(256) NOT NULL,
    Computer nvarchar(256) NOT NULL,
    ControlName nvarchar(128) NOT NULL,
    ControlValue nvarchar(256) NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.FactHybridLink', N'U') IS NULL
CREATE TABLE model.FactHybridLink (
    ScopeId nvarchar(256) NOT NULL,
    EntraObjectId nvarchar(512) NOT NULL,
    OnPremId nvarchar(512) NOT NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.GatewayScope', N'U') IS NULL
CREATE TABLE model.GatewayScope (
    LoginName sysname NOT NULL,
    ScopeId nvarchar(256) NOT NULL,
    CONSTRAINT PK_GatewayScope PRIMARY KEY (LoginName, ScopeId)
);
GO

CREATE OR ALTER FUNCTION model.fn_scope (@ScopeId nvarchar(256))
RETURNS TABLE
WITH SCHEMABINDING
AS
RETURN
    SELECT 1 AS allowed
    WHERE IS_ROLEMEMBER(N'db_owner') = 1
       OR EXISTS (
            SELECT 1
            FROM model.GatewayScope
            WHERE LoginName = USER_NAME() AND ScopeId = @ScopeId
       );
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'IdentityEvidenceGateway')
    CREATE ROLE IdentityEvidenceGateway;
GO

GRANT SELECT ON SCHEMA::model TO IdentityEvidenceGateway;
GRANT SELECT ON SCHEMA::health TO IdentityEvidenceGateway;
GO

DECLARE @tables TABLE (Name sysname);
INSERT INTO @tables (Name)
VALUES (N'DimPrincipal'), (N'FactMembership'), (N'FactMembershipClosure'), (N'FactDrift'),
       (N'FactEvidence'), (N'FactPermission'), (N'CollectionQuality'), (N'FactRoleAssignment'),
       (N'FactPimPolicy'), (N'FactProtocol'), (N'FactHybridLink');

DECLARE @name sysname;
DECLARE table_cursor CURSOR LOCAL FOR SELECT Name FROM @tables;
OPEN table_cursor;
FETCH NEXT FROM table_cursor INTO @name;
WHILE @@FETCH_STATUS = 0
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sys.security_policies WHERE name = N'ScopePolicy_' + @name)
    BEGIN
        DECLARE @sql nvarchar(max) = N'CREATE SECURITY POLICY model.ScopePolicy_' + @name +
            N' ADD FILTER PREDICATE model.fn_scope(ScopeId) ON model.' + QUOTENAME(@name) +
            N' WITH (STATE = ON);';
        EXEC sys.sp_executesql @sql;
    END
    FETCH NEXT FROM table_cursor INTO @name;
END
CLOSE table_cursor;
DEALLOCATE table_cursor;
GO
