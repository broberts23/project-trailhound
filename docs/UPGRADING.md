# Upgrading the pin

The pin is a lock. It is not a dependency on `main`. `docs/SOURCES.md` holds one BloodHound commit SHA plus the SharpHound and AzureHound SHAs. Every run row stores the BloodHound SHA in `schemaCommit`.

Collectors persist cue `representation` strings.

- A new `representation` is a new field. Older documents omit it.
- A removed `representation` is no longer collected. History keeps the old field.
- A renamed `representation` needs an entry in `docs/schema-renames.json`. History is not rewritten in place.
- A display-name or symbol change with the same `representation` is ignored.

Steps:

1. Choose a newer BloodHound commit, usually the commit a release tag points at. Record the tag as a label.
2. Diff the six vendored contract files from the pinned SHA to the candidate SHA. Diff the SharpHound collection-method list and the AzureHound `list` commands when those SHAs move.
3. Classify each hunk before moving the pin. A new kind needs a collector. A new or edited prebuilt query updates `docs/query-map.json`: a property filter or direct join changes a report filter; a `shortestPath` or attack-edge walk stays `not-built`. A new `DomainMap` or `TenantMap` key adds a count only after the collector emits that kind.
4. Update collectors, report filters, `NOTICE`, and `docs/SOURCES.md` together. Copy the new unmodified files under `third-party/specterops/bloodhound/<new-sha>/`. Do not edit the vendored copies. If a copy is annotated later, add a notice that the file changed.
5. Commit that upgrade on `identity-audit`. Do not move the pin in a commit that leaves collectors or the query map behind.
6. The next collection writes the new `schemaCommit`. Older runs keep the old SHA.

`model.FactDrift` compares two runs only when they share a `schemaCommit`, or when `docs/schema-renames.json` maps every renamed field between those SHAs.
