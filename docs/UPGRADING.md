# Upgrading the Upstream Pin

The upstream BloodHound reference in [Sources](SOURCES.md) is an explicit contract lock rather than a live dependency on `main`. Every execution stored in `inventory.Run` records the pinned BloodHound commit SHA in `SchemaCommit`, keeping historical snapshots unambiguous across upgrades.

## How schema diffs behave

Because collectors store the CUE `representation` property strings verbatim, evaluating an upstream schema change is mechanical:

- A **new** `representation` adds a new JSON field; older historical documents simply omit it.
- A **removed** `representation` stops being emitted by collectors while existing history retains the old field.
- A **renamed** `representation` must be recorded in `docs/schema-renames.json` rather than rewriting historical documents in place.
- A **display-name or symbol change** that preserves the `representation` string requires no collector change.

## Upgrade workflow

1. Pick a target BloodHound commit, typically the commit behind a release tag, and note the tag label for traceability.
2. Diff the six vendored contract files between the current pin and the candidate SHA, along with SharpHound's collection methods and AzureHound's `list` commands if those SHAs are also advancing.
3. Classify every change before moving the pin: a new object kind requires collector support so Collection quality does not show empty counts; a new or modified prebuilt query updates `docs/query-map.json` (property filters and direct joins update report views, while `shortestPath` and attack-edge queries stay `not-built`); and a new `DomainMap` or `TenantMap` entry is added only once collected.
4. Update the PowerShell collectors, `src/Export-IdentitySemanticModel.ps1` (including `model.ReportDocument` if a new `Kind` feeds a report view), `sql/002_report_views.sql`, `NOTICE`, and `docs/SOURCES.md` together. Place unmodified copies of the new contract files under `third-party/specterops/bloodhound/<new-sha>/`; if a vendored file is ever annotated, add a prominent change notice per Apache-2.0 section 4(b).
5. Commit the complete upgrade as a single unit on `identity-audit` so the pin never moves ahead of the collectors or query map.
6. Run the updated collectors; new runs will stamp the new `SchemaCommit` while older runs keep their original SHA.

Note that `model.FactDrift` can only compare two runs accurately when both share the same `SchemaCommit`, or when `docs/schema-renames.json` accounts for every renamed field between them.
