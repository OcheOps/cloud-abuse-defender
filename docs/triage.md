# Triaging an alert

An alert means the detector saw a pattern that often comes with stolen
credentials or abuse. It doesn't mean an attack happened: every indicator also
has ordinary explanations. This guide is about telling them apart quickly.

## First five minutes

1. **Who is the principal?** Is it a person, a CI role, a service account, or
   one you don't recognise? An unknown principal, or a person's key used at
   3 a.m. from an unfamiliar IP, raises the stakes.
2. **Is it expected?** Check with the owner, the deploy calendar or the
   change log. Most false positives end here.
3. **Is it still going?** Compare the alert's time range with now. Run the
   detector on recent logs, or watch for an "Escalated:" alert.
4. **What does it cost?** The projected cost tells you how fast this gets
   expensive. A GPU fleet across regions can cost thousands of dollars a day.
5. **Write it down.** Keep the alert, the incident ID and the evidence hash. The
   evidence log already holds the finding itself.

If the principal is unknown or the activity unexplained, treat it as an
incident: follow your incident process, and consider containment. Containment
here is something you do in AWS yourself; `cad approve` only records the
decision.

## What each indicator usually means

| Indicator | Worrying when | Usually harmless when |
|---|---|---|
| `gpu_instance_launch` | in a region you don't use, by a principal that never launches GPUs, many at once | an ML team's known training or inference job |
| `bulk_instance_launch` | GPU or large types, several regions, outside deploy hours | Auto Scaling, a planned scale-out |
| `quota_increase_request` | followed quickly by large launches, by an unfamiliar principal | capacity planning by an admin |
| `alternate_compute_launch` | combined with tampering or new credentials | normal ECS, Batch, SageMaker or Lambda deploys |
| `monitoring_tampering` | almost always worth a look, especially with other indicators | a documented change to trail or GuardDuty settings |
| `bedrock_logging_disabled` | almost always worth a look: it hides model abuse | a planned change of logging destination |
| `bedrock_model_access_change` | by a principal that has never used Bedrock, with logging disabled | a team onboarding to a new model |
| `credential_creation` | new keys or users created by a key you don't recognise | user onboarding, key rotation |
| `privilege_escalation` | `AdministratorAccess` attached by anything other than your admin process | break-glass procedures |
| `access_denied` | many denials across services in a few minutes (`enumeration_burst`) | a mis-configured tool, a few denials while someone works out permissions |
| `root_activity` | any root use you didn't plan | account-level tasks that genuinely need root |

Two combinations deserve the fastest response:

- **Evasion plus resource use** (`evasion_with_resource_abuse`): someone turned
  monitoring off and started spending. This is rarely innocent.
- **New identities** (`created_identity_activity` and "created identities" in
  the alert): the principal created a user or key, then that new identity did
  the suspicious work. Look at both, and remember that disabling the original
  key doesn't disable the one it created.

## Known false positives

- **GPU training jobs** after a quota increase score around 72 and alert. If a
  team does this routinely, add a [suppression rule](detection.md#suppress-known-workloads)
  for that principal and those indicators, with an expiry.
- **Auto Scaling** large scale-outs score 25 alone and don't alert, but can
  combine with other signals.
- **Trail configuration changes** score 45 and don't alert alone.

Suppress narrowly and with an expiry. A suppressed principal is exactly what an
attacker who takes it over would hide behind, which is why tampering signals
can't be suppressed at all.

## Escalations and reminders

- **"Escalated:"** means the same incident got worse: confidence rose, or the
  policy decision changed (often to `recommend_containment` once a cost was
  known). Look again even if you dismissed the first alert.
- **"Reminder:"** means the incident is unchanged but still active after the
  suppression period (default 24h). Close it out or suppress it.

## When you're done

- **False positive**: if it will recur, add a suppression rule. If the scoring
  looks wrong in general, open an issue with the indicator names and scores
  (no raw logs).
- **Real incident**: after containment, record the decision against the
  incident with `cad approve`, `cad reject` or `cad revoke` so the evidence log
  holds the whole story, and keep the evidence log with the incident record.
