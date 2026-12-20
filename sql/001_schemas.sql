-- Copyright 2026 TrailHound contributors
-- SPDX-License-Identifier: Apache-2.0

IF DB_ID(N'TrailHound') IS NULL
BEGIN
    CREATE DATABASE TrailHound;
END
GO

USE TrailHound;
GO

IF SCHEMA_ID(N'inventory') IS NULL EXEC(N'CREATE SCHEMA inventory');
IF SCHEMA_ID(N'model') IS NULL EXEC(N'CREATE SCHEMA model');
IF SCHEMA_ID(N'health') IS NULL EXEC(N'CREATE SCHEMA health');
GO

IF OBJECT_ID(N'inventory.Run', N'U') IS NULL
CREATE TABLE inventory.Run (
    RunId uniqueidentifier NOT NULL PRIMARY KEY,
    ScopeId nvarchar(256) NOT NULL,
    Collector nvarchar(128) NOT NULL,
    StartedAt datetime2 NOT NULL,
    FinishedAt datetime2 NULL,
    ExitCode int NULL,
    Status nvarchar(32) NOT NULL,
    PackageVersion nvarchar(64) NULL,
    ScriptHash char(64) NULL,
    SchemaCommit char(40) NOT NULL,
    ObjectCount int NOT NULL CONSTRAINT DF_Run_ObjectCount DEFAULT (0),
    ErrorMessage nvarchar(4000) NULL
);
GO

IF OBJECT_ID(N'inventory.Document', N'U') IS NULL
CREATE TABLE inventory.Document (
    DocumentId bigint IDENTITY(1,1) NOT NULL PRIMARY KEY,
    RunId uniqueidentifier NOT NULL,
    CollectedAt datetime2 NOT NULL,
    Source nvarchar(32) NOT NULL,
    Kind nvarchar(64) NOT NULL,
    ObjectId nvarchar(512) NOT NULL,
    ScopeId nvarchar(256) NOT NULL,
    SchemaCommit char(40) NOT NULL,
    Properties nvarchar(max) NOT NULL,
    CONSTRAINT FK_Document_Run FOREIGN KEY (RunId) REFERENCES inventory.Run(RunId)
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_Document_Scope_Kind')
    CREATE INDEX IX_Document_Scope_Kind ON inventory.Document(ScopeId, Kind, RunId);
GO

IF OBJECT_ID(N'inventory.CurrentSnapshot', N'U') IS NULL
CREATE TABLE inventory.CurrentSnapshot (
    ScopeId nvarchar(256) NOT NULL,
    Kind nvarchar(64) NOT NULL,
    RunId uniqueidentifier NOT NULL,
    CONSTRAINT PK_CurrentSnapshot PRIMARY KEY (ScopeId, Kind)
);
GO

IF OBJECT_ID(N'health.Schedule', N'U') IS NULL
CREATE TABLE health.Schedule (
    Collector nvarchar(128) NOT NULL PRIMARY KEY,
    CronHint nvarchar(64) NOT NULL,
    GraceMinutes int NOT NULL,
    Enabled bit NOT NULL
);
GO

IF OBJECT_ID(N'health.Heartbeat', N'U') IS NULL
CREATE TABLE health.Heartbeat (
    Collector nvarchar(128) NOT NULL PRIMARY KEY,
    LastAttempt datetime2 NULL,
    LastSuccess datetime2 NULL,
    LastFailure datetime2 NULL,
    NextDue datetime2 NULL,
    LastObjectCount int NULL,
    LastExitCode int NULL,
    Overdue bit NOT NULL CONSTRAINT DF_Heartbeat_Overdue DEFAULT (0),
    PackageHash char(64) NULL,
    Detail nvarchar(4000) NULL
);
GO

IF OBJECT_ID(N'model.DimRun', N'U') IS NULL
CREATE TABLE model.DimRun (
    RunId uniqueidentifier NOT NULL PRIMARY KEY,
    ScopeId nvarchar(256) NOT NULL,
    StartedAt datetime2 NOT NULL,
    SchemaCommit char(40) NOT NULL
);
GO

IF OBJECT_ID(N'model.DimPrincipal', N'U') IS NULL
CREATE TABLE model.DimPrincipal (
    ScopeId nvarchar(256) NOT NULL,
    ObjectId nvarchar(512) NOT NULL,
    Kind nvarchar(64) NOT NULL,
    Name nvarchar(512) NULL,
    Enabled bit NULL,
    IsPrivileged bit NOT NULL CONSTRAINT DF_Principal_Priv DEFAULT (0),
    Properties nvarchar(max) NOT NULL,
    RunId uniqueidentifier NOT NULL,
    CONSTRAINT PK_DimPrincipal PRIMARY KEY (ScopeId, ObjectId)
);
GO

IF OBJECT_ID(N'model.ReportDocument', N'U') IS NULL
CREATE TABLE model.ReportDocument (
    ScopeId nvarchar(256) NOT NULL,
    Kind nvarchar(64) NOT NULL,
    ObjectId nvarchar(512) NOT NULL,
    Properties nvarchar(max) NOT NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ReportDocument_Scope_Kind')
    CREATE INDEX IX_ReportDocument_Scope_Kind ON model.ReportDocument(ScopeId, Kind);
GO

IF OBJECT_ID(N'model.FactMembership', N'U') IS NULL
CREATE TABLE model.FactMembership (
    ScopeId nvarchar(256) NOT NULL,
    PrincipalId nvarchar(512) NOT NULL,
    GroupId nvarchar(512) NOT NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.FactMembershipClosure', N'U') IS NULL
CREATE TABLE model.FactMembershipClosure (
    ScopeId nvarchar(256) NOT NULL,
    PrincipalId nvarchar(512) NOT NULL,
    GroupId nvarchar(512) NOT NULL,
    Depth int NOT NULL,
    PathNames nvarchar(max) NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.FactDrift', N'U') IS NULL
CREATE TABLE model.FactDrift (
    ScopeId nvarchar(256) NOT NULL,
    ObjectId nvarchar(512) NOT NULL,
    Kind nvarchar(64) NOT NULL,
    ChangeType nvarchar(64) NOT NULL,
    Detail nvarchar(4000) NULL,
    RunId uniqueidentifier NOT NULL,
    PreviousRunId uniqueidentifier NULL
);
GO

IF OBJECT_ID(N'model.FactEvidence', N'U') IS NULL
CREATE TABLE model.FactEvidence (
    ScopeId nvarchar(256) NOT NULL,
    ActionId nvarchar(32) NOT NULL,
    DomainName nvarchar(64) NOT NULL,
    Condition nvarchar(16) NOT NULL,
    Proves nvarchar(32) NOT NULL,
    CoverageNote nvarchar(400) NOT NULL,
    ObjectId nvarchar(512) NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.FactPermission', N'U') IS NULL
CREATE TABLE model.FactPermission (
    ScopeId nvarchar(256) NOT NULL,
    ObjectId nvarchar(512) NOT NULL,
    TrusteeId nvarchar(512) NOT NULL,
    RightName nvarchar(128) NOT NULL,
    ObjectType nvarchar(64) NULL,
    Inherited bit NOT NULL,
    RunId uniqueidentifier NOT NULL
);
GO

IF OBJECT_ID(N'model.CollectionQuality', N'U') IS NULL
CREATE TABLE model.CollectionQuality (
    ScopeId nvarchar(256) NOT NULL,
    Kind nvarchar(64) NOT NULL,
    ObjectCount int NOT NULL,
    RunId uniqueidentifier NOT NULL,
    CONSTRAINT PK_CollectionQuality PRIMARY KEY (ScopeId, Kind, RunId)
);
GO
