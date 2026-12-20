# Evidence Catalogue

TrailHound gathers technical observations for a focused slice of [ASD Essentials for enterprise IT](https://www.cyber.gov.au/essentials/publication/essentials-for-enterprise-it), covering parts of **Identity services** and **Privileged environments**. It acts as an evidence feeder rather than an assessment engine: the indicators of good practice from the 15 October 2026 [assessment evidence guide](https://www.cyber.gov.au/essentials/publication/assessment-evidence-guide-for-enterprise-it) guide what the scripts collect, while determining whether an action is `not effective`, `partially effective`, or `fully effective` remains a human judgement.

## In-scope actions

Each action below maps to specific directory, cloud, or configuration facts, along with explicit notes on what cannot be inferred from telemetry alone:

- **IT.IDE-01.2.** Tracks current identity, computer, and Azure resource records collected by this tool alongside run-to-run drift. Visibility stops at the directories and subscriptions in scope.
- **IT.PRO-13.1.** Captures account enabled state, both last-logon attributes, built-in RID `500` and RID `501` status, and password-not-required flags in `model.DimPrincipal`, and emits `IT.PRO-13.1` evidence rows for enabled users without `lastlogontimestamp`. The export does not read an exceptions list, so whether an account has an approved exception remains `unknown` unless joined separately.
- **IT.PRO-13.4.** Records Entra authentication method types and Conditional Access grant controls, explicitly distinguishing SMS, voice, and push-only methods from phishing-resistant MFA. Coverage outside Entra remains `unknown`.
- **IT.PRO-13.5.** Observes domain controller and host protocol posture alongside Entra legacy-authentication blocking policies. It does not infer whether a time-bound decommissioning plan exists.
- **IT.PRO-13.6.** Checks `haslaps` and whether LAPS password-expiration attributes are populated without ever reading password values. Whether passwords are truly unique across every host stays `unknown`.
- **IT.PRO-12.1, IT.PRO-12.2, and IT.PRO-12.3.** Supplies group membership closures, active and eligible role assignments, and the raw permission ledger as inputs to access reviews, without assuming a review was completed.
- **IT.PRO-05.2.** Collects PIM role management policy rules and activation schedule instances for time-bound privilege. Dedicated administrative workstations fall outside this catalogue.
- **IT.PRO-04.3.** Surfaces configuration drift between the current snapshot and previous successful runs for settings collected by the tool, without inferring an approved baseline document.

## Out of scope

Governance processes, secret scanning across codebases and file shares, dedicated admin workstations, centralized administrative audit logs, backups, application control, patching, network segmentation, content filtering, and all other Essentials actions are not collected here. In `model.FactEvidence`, `Condition` is recorded strictly as `true`, `false`, or `unknown`, and `Proves` as `configuration` or `operation`; an uncollected action is never treated as a pass.
