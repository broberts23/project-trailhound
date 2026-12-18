# Evidence catalogue

This tool records technical conditions for a slice of ASD Essentials for enterprise IT. It does not rate an action not effective, partially effective, or fully effective. Indicators of good practice are cited from the assessment evidence guide published 15 October 2026. A person rates effectiveness.

In scope, for Identity services and Privileged environments:

- IT.IDE-01.2. Current identity, computer, and Azure resource records this tool collects, plus drift. Coverage is those systems only.
- IT.PRO-13.1. Enabled state, both last-logon attributes, RID 500 and RID 501, password-not-required. An approved exception is joined from `config/exceptions.json` when that file exists. A missing file leaves exception status unknown.
- IT.PRO-13.4. Authentication method type and Conditional Access. SMS, voice, and push-only methods are recorded as not phishing-resistant. Coverage outside Entra is unknown.
- IT.PRO-13.5. Domain controller and host protocol settings, plus Entra legacy-auth policy. A decommissioning plan is not inferred.
- IT.PRO-13.6. `haslaps` and LAPS expiration-attribute presence. The password is not read. Uniqueness is unknown.
- IT.PRO-12.1, IT.PRO-12.2, IT.PRO-12.3. Membership closure, role assignments, PIM eligibility, and the permission ledger. A completed access review is unknown.
- IT.PRO-05.2. PIM policy fields and activation rows. Dedicated admin workstations are out of catalogue.
- IT.PRO-04.3. Drift of collected settings against the previous successful run. An approved baseline document is not inferred.

Not collected, and not a pass: governance, secret scanning of code and file shares, dedicated admin workstations, administrative audit logs, backups, application control, patching, network segmentation, content filtering, and every other Essentials action.

`model.FactEvidence.condition` is `true`, `false`, or `unknown`. `proves` is `configuration` or `operation`.
