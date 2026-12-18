# Sources

The pin is the commit SHA. A tag is a label only.

| Repository | Commit | Tag label | File | Blob | Use |
| --- | --- | --- | --- | --- | --- |
| SpecterOps/BloodHound | 4d788d206fd1ad14ed463f5723c83bf69d728796 | main at pin | packages/cue/bh/ad/ad.cue | 14dbda58d4239ff7aa148e797aa89082f62c283d | vendored |
| SpecterOps/BloodHound | 4d788d206fd1ad14ed463f5723c83bf69d728796 | main at pin | packages/cue/bh/azure/azure.cue | 81db624da03c1a2665fc257c8b30a4cc86782b8a | vendored |
| SpecterOps/BloodHound | 4d788d206fd1ad14ed463f5723c83bf69d728796 | main at pin | packages/javascript/bh-shared-ui/src/commonSearchesAGI.ts | 4eef670919e5d17b0f36a988ea2849df2407c9c5 | vendored |
| SpecterOps/BloodHound | 4d788d206fd1ad14ed463f5723c83bf69d728796 | main at pin | packages/javascript/bh-shared-ui/src/commonSearchesAGT.ts | bd1b786821980726fd99054cda7a189e1b516c25 | vendored |
| SpecterOps/BloodHound | 4d788d206fd1ad14ed463f5723c83bf69d728796 | main at pin | packages/javascript/bh-shared-ui/src/views/DataQuality/DomainInfo.tsx | 5c1be5e72045b67b23bcfc918e34185aa576fdfe | vendored |
| SpecterOps/BloodHound | 4d788d206fd1ad14ed463f5723c83bf69d728796 | main at pin | packages/javascript/bh-shared-ui/src/views/DataQuality/TenantInfo.tsx | 9468b2a72e00c4d54d689e9b7a0d7efb5b05f1d9 | vendored |
| SpecterOps/SharpHound | 3a227dd49008416508e4aabf3a489a5c53cac940 | main at pin | collection methods | n/a | reimplemented |
| SpecterOps/AzureHound | bebffccae147d6c5ba76289a15742861bbbf2a7f | v3.1.6 | list az-ad and list az-rm | n/a | reimplemented |
| cyber.gov.au | publication 15 October 2026 | n/a | Essentials for enterprise IT | n/a | cited, not copied |
| cyber.gov.au | publication 15 October 2026 | n/a | Assessment evidence guide for enterprise IT | n/a | cited, not copied |

SharpHound flags: https://bloodhound.specterops.io/collect-data/ce-collection/sharphound-flags

AzureHound permissions: https://bloodhound.specterops.io/collect-data/azurehound-data-permissions

Gateway endpoints: https://learn.microsoft.com/en-us/data-integration/gateway/service-gateway-communication

Query names map to report pages in docs/query-map.json. commonSearchesAGT.ts is vendored because Community Edition swaps to it when tier_management_engine is on. The page map is taken from commonSearchesAGI.ts, which is the default list.
