# soc2-evidence-collector

[![ci](https://github.com/surajm2021/soc2-evidence-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/surajm2021/soc2-evidence-collector/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-read--only-FF9900?logo=amazonaws&logoColor=white)
![SOC 2](https://img.shields.io/badge/SOC%202-CC6%20%7C%20CC7%20%7C%20A1-6f42c1)
![License](https://img.shields.io/badge/license-MIT-blue)

**Collect SOC 2 audit evidence from AWS accounts into dated, reviewable bundles: pass or fail for
each control, the failing resources, and the raw data behind every decision.**

Preparing for a SOC 2 audit usually means screenshots, exported CSVs and spreadsheets assembled
by hand the week before fieldwork. `soc2-evidence` replaces that with a repeatable command. Each
check calls read-only AWS APIs, decides PASS or FAIL against a documented rule, maps the result to
the SOC 2 Trust Services Criteria, and keeps the exact data it looked at, so an auditor can see
what was checked, when, and why it passed.

```text
$ soc2-evidence run --profile audit --all-regions
PASS   access-key-age               CC6.1        all 14 active access keys rotated within 90 days
PASS   cloudtrail-enabled           CC7.2        multi-region trail logging: org-trail
PASS   config-recording             CC7.1        AWS Config recording on in all 4 regions
PASS   ebs-default-encryption       CC6.1        EBS encryption by default on in all 4 regions
PASS   guardduty-enabled            CC7.2        GuardDuty on in all 4 regions
FAIL   iam-console-mfa              CC6.1        1 of 9 console users have no MFA device
FAIL   kms-key-rotation             CC6.1        1 of 6 customer managed KMS keys fail the check
PASS   rds-encryption-backups       CC6.1,A1.2   all 3 RDS databases pass
PASS   root-account                 CC6.1        root has MFA and no access keys
PASS   s3-encryption-public-access  CC6.1,CC6.7  all 22 buckets are encrypted and block public access
PASS   securityhub-standards        CC7.1        Security Hub standards on in all 4 regions

9 passed, 2 need attention
```

---

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Checks](#checks)
- [Trust Services Criteria mapping](#trust-services-criteria-mapping)
- [Installation](#installation)
- [IAM permissions](#iam-permissions)
- [Usage](#usage)
- [Multiple accounts](#multiple-accounts)
- [Evidence bundles](#evidence-bundles)
- [Running it for an audit period](#running-it-for-an-audit-period)
- [Project layout](#project-layout)
- [Development](#development)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## Features

- **Eleven automated checks** across identity, logging, monitoring, encryption and backups, each
  mapped to SOC 2 criteria (CC6.1, CC6.7, CC7.1, CC7.2, A1.2).
- **Evidence, not just a verdict**: every result keeps the raw API data it was based on and the
  list of failing resources.
- **Dated bundles per account**: one JSON file per check, a `metadata.json` describing the run,
  and a human-readable `summary.md` with a pass/fail table and a section per criterion.
- **Multi-region**: regional checks run in the home region, a list of regions, or every enabled
  region. A region that can't be queried counts as failing, with the error kept as evidence.
- **Multi-account**: check a list of accounts or every account in an AWS Organization through a
  read-only role, with one evidence bundle per account.
- **Pipeline-friendly**: `run` exits non-zero when anything fails; `collect --strict` does the same.
  `--json` prints machine-readable results.
- **Fault-isolated**: one check failing with an exception is reported as `ERROR` and doesn't hide
  the other results.
- **Read-only**: only `Describe*`, `Get*`, `List*` and the IAM credential report.
- **Tested without AWS**: the suite runs against [moto](https://github.com/getmoto/moto).

## How it works

```mermaid
flowchart LR
    CLI["soc2-evidence run / collect"] --> CTX["Context<br/>regions, key age,<br/>backup retention"]
    CTX --> G["Global checks<br/>IAM, credential report,<br/>CloudTrail, S3"]
    CTX --> R["Regional checks<br/>GuardDuty, Config, EBS,<br/>KMS, RDS, Security Hub"]
    G --> RES["CheckResult<br/>status, criteria, summary,<br/>failing resources, evidence"]
    R --> RES
    RES --> T["Console table<br/>or --json"]
    RES --> B["Evidence bundle<br/>account / date /"]
    B --> S["summary.md"]
    B --> M["metadata.json"]
    B --> J["one JSON file per check"]
```

1. The CLI builds a `Context` with the regions to check and the thresholds
   (`--max-key-age-days`, `--min-backup-days`).
2. Each check runs independently and returns a `CheckResult`: status (`PASS`, `FAIL` or `ERROR`),
   the criteria it supports, a one-line summary, the failing resources, and the raw evidence.
3. `run` prints the results; `collect` also writes them to a dated bundle for the account.

## Checks

| Check | Criteria | Passes when | Evidence kept |
|-------|----------|-------------|---------------|
| `iam-console-mfa` | CC6.1 | Every IAM user with a console password has an MFA device | Console users, users without MFA |
| `root-account` | CC6.1 | The root user has MFA and no active access keys | Root row of the IAM credential report |
| `access-key-age` | CC6.1 | Every active access key was rotated within `--max-key-age-days` (default 90) | Each active key's user, last rotation and age |
| `cloudtrail-enabled` | CC7.2 | At least one multi-region trail is logging, with log file validation on | Trails and their status |
| `s3-encryption-public-access` | CC6.1, CC6.7 | Every bucket has default encryption, and Block Public Access at bucket or account level | Per-bucket encryption and Block Public Access state |
| `guardduty-enabled` | CC7.2 | GuardDuty has an enabled detector in every checked region | Detectors per region |
| `config-recording` | CC7.1 | An AWS Config recorder is recording, without a failing last status, in every checked region | Recorder status per region |
| `securityhub-standards` | CC7.1 | Security Hub is enabled and at least one security standard is `READY` in every checked region, including every standard named with `--require-standard` | Standards, versions and status per region, and any required standard that is missing |
| `ebs-default-encryption` | CC6.1 | EBS encryption by default is on in every checked region | Setting per region |
| `kms-key-rotation` | CC6.1 | Every enabled, customer managed, symmetric KMS key has automatic rotation on | Keys checked and their rotation status |
| `rds-encryption-backups` | CC6.1, A1.2 | Every RDS instance and Aurora cluster is encrypted at rest and keeps at least `--min-backup-days` (default 7) of automated backups | Encryption and retention per database |

### Notes

- **Credential report.** `root-account` and `access-key-age` use the IAM credential report. The
  tool asks IAM to generate it and waits for it to be ready, so the first run in an account can
  take a few seconds longer.
- **Regional checks** run in the home region (`--region`, default `us-east-1`) unless you pass
  `--regions` or `--all-regions`. `--all-regions` uses the regions the account has enabled.
- **Errors count as failures.** If a region returns access denied or isn't enabled for a service,
  the check fails for that region and the error is kept in the evidence. An audit tool that skips
  what it can't see would overstate compliance.
- **KMS scope.** AWS managed keys rotate on their own and asymmetric or HMAC keys can't use
  automatic rotation, so only enabled, customer managed, symmetric keys are checked.
- **Aurora.** Aurora instances are covered through their cluster, which is where encryption and
  backup retention are configured.
- **Security Hub standards.** A standard counts only when its subscription is `READY`; `PENDING`,
  `INCOMPLETE` and `FAILED` standards are listed in the evidence but don't pass the region. Name
  standards by the part of their ARN before the version, such as
  `aws-foundational-security-best-practices`, `cis-aws-foundations-benchmark` or `pci-dss`. The
  check confirms the standards are running; it doesn't yet summarise their failed controls.

## Trust Services Criteria mapping

| Criterion | Summary | Checks |
|-----------|---------|--------|
| **CC6.1** | Logical access security: restricting access to information assets, including authentication and encryption | `iam-console-mfa`, `root-account`, `access-key-age`, `s3-encryption-public-access`, `ebs-default-encryption`, `kms-key-rotation`, `rds-encryption-backups` |
| **CC6.7** | Restricting the transmission, movement and removal of information | `s3-encryption-public-access` |
| **CC7.1** | Detecting configuration changes that introduce vulnerabilities | `config-recording`, `securityhub-standards` |
| **CC7.2** | Monitoring system components for anomalies and security events | `cloudtrail-enabled`, `guardduty-enabled` |
| **A1.2** | Backup and recovery infrastructure that supports availability commitments | `rds-encryption-backups` |

These mappings are common starting points, not an audit opinion. Your auditor and your own
control descriptions decide which evidence supports which criterion. Automated checks also cover
only part of each criterion; policies, reviews and people processes still need their own evidence.

## Installation

```bash
git clone https://github.com/surajm2021/soc2-evidence-collector.git
cd soc2-evidence-collector
python -m venv .venv && source .venv/bin/activate
pip install -e .
soc2-evidence --version
```

Requires Python 3.11+ and AWS credentials that boto3 can find (profile, SSO, environment variables
or an instance or task role).

## IAM permissions

The collector only reads. A dedicated audit role needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Soc2EvidenceReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "iam:ListUsers",
        "iam:GetLoginProfile",
        "iam:ListMFADevices",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "s3:ListAllMyBuckets",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetAccountPublicAccessBlock",
        "ec2:DescribeRegions",
        "ec2:GetEbsEncryptionByDefault",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "config:DescribeConfigurationRecorderStatus",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "securityhub:GetEnabledStandards"
      ],
      "Resource": "*"
    }
  ]
}
```

The AWS managed `SecurityAudit` policy is a common alternative for audit roles and covers these
read actions, but grants much more. `iam:GenerateCredentialReport` is the only call that asks AWS to
do work; it creates a report and changes nothing.

## Usage

Two commands share the same options:

| Command | Does | Exit status |
|---------|------|-------------|
| `soc2-evidence run` | Runs the checks and prints a table (or JSON with `--json`) | `1` if any check is not PASS, else `0` |
| `soc2-evidence collect` | Runs the checks, prints the table and writes an evidence bundle | `0`, or `1` with `--strict` when a check is not PASS |

| Option | Default | Description |
|--------|---------|-------------|
| `--profile` | | AWS named profile |
| `--region` | `us-east-1` | Home region, used for global APIs and as the default regional scope |
| `--regions` | | Comma-separated regions for regional checks |
| `--all-regions` | | Run regional checks in every enabled region |
| `--check` | all | Run only this check; repeatable |
| `--max-key-age-days` | `90` | Maximum active access key age for `access-key-age` |
| `--min-backup-days` | `7` | Minimum RDS automated backup retention for `rds-encryption-backups` |
| `--require-standard` | | Security Hub standard that must be `READY` in every checked region, by name (for example `aws-foundational-security-best-practices`); repeatable |
| `--json` | | `run` only: print raw results as JSON |
| `--out` | `evidence` | `collect` only: output directory |
| `--strict` | | `collect` only: exit 1 if any check is not PASS |
| `--accounts` | | Comma-separated account IDs to check (see [Multiple accounts](#multiple-accounts)) |
| `--org` | | Check every `ACTIVE` account in the AWS Organization |
| `--role-name` | | Role to assume in each account; required with `--accounts` or `--org` |
| `--external-id` | | External ID the role's trust policy requires, if any |
| `--skip-accounts` | | Comma-separated account IDs to leave out |

### Examples

```bash
# quick posture check of the home region
soc2-evidence run --profile audit

# specific regions, tighter key rotation policy
soc2-evidence run --regions eu-west-1,ap-south-1 --max-key-age-days 60

# require AWS Foundational Security Best Practices and CIS in every enabled region
soc2-evidence run --all-regions --check securityhub-standards \
  --require-standard aws-foundational-security-best-practices \
  --require-standard cis-aws-foundations-benchmark

# only identity checks
soc2-evidence run --check iam-console-mfa --check root-account --check access-key-age

# failing resources as JSON for a ticket or a dashboard
soc2-evidence run --all-regions --json \
  | jq '.[] | select(.status != "PASS") | {check, failing_resources}'

# write this month's evidence for the account
soc2-evidence collect --profile audit --all-regions --out evidence/
```

## Multiple accounts

SOC 2 scope usually covers every production account, not just one. `--org` checks every `ACTIVE`
account in the AWS Organization, and `--accounts` checks a list you choose; both reach each account
by assuming a read-only role:

```bash
# from the management account (or a delegated administrator for AWS Organizations)
soc2-evidence collect --org --role-name SOC2EvidenceReadOnly --all-regions --out evidence/

# a fixed set of accounts, with an external ID
soc2-evidence run --accounts 111111111111,222222222222 \
  --role-name SOC2EvidenceReadOnly --external-id soc2-2026

# everything except the sandbox accounts
soc2-evidence run --org --role-name SOC2EvidenceReadOnly --skip-accounts 333333333333
```

Output groups the results by account, and `collect` writes the usual bundle under each account's
ID:

```text
== 210987654321 (prod)
FAIL   iam-console-mfa              CC6.1        1 of 4 console users have no MFA device
...
evidence written to evidence/210987654321/2026-12-17

== 345678901234 (staging)
ERROR  could not assume SOC2EvidenceReadOnly: An error occurred (AccessDenied) when calling the AssumeRole operation: ...

3 accounts: 1 fully passed, 2 need attention
```

### The audit role

Deploy the same read-only role to every member account, for example with a CloudFormation StackSet
that targets the organization. Attach the read-only policy from [IAM permissions](#iam-permissions)
and trust the account you run the collector from:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::123456789012:role/soc2-collector" },
      "Action": "sts:AssumeRole",
      "Condition": { "StringEquals": { "sts:ExternalId": "soc2-2026" } }
    }
  ]
}
```

The identity running the collector additionally needs `sts:AssumeRole` on
`arn:aws:iam::*:role/SOC2EvidenceReadOnly` and, for `--org`, `organizations:ListAccounts`.

### How accounts are handled

- **Your own account** is checked with your own credentials, since the audit role usually isn't
  deployed to the management account itself.
- **An account whose role can't be assumed** is reported as an error, with the reason, and the run
  carries on with the others. Missing evidence is never silent: any such error makes the exit
  status `1`, for `collect` too, even without `--strict`.
- **Suspended or closing accounts** are left out of `--org`.
- **Regions** are worked out per account with `--all-regions`, since accounts can opt into
  different regions.
- **`--json`** with several accounts prints a list of `{account_id, account_name, results}` (or
  `error`) objects, one per account. Single-account output is unchanged.

## Evidence bundles

`collect` writes one bundle per account per day:

```text
evidence/
└── 123456789012/
    └── 2026-11-24/
        ├── summary.md                        # pass/fail table, failing resources, checks per criterion
        ├── metadata.json                     # account, regions, timestamp, tool version, checks run
        ├── iam-console-mfa.json              # one file per check: result plus raw evidence
        ├── root-account.json
        ├── access-key-age.json
        ├── cloudtrail-enabled.json
        ├── s3-encryption-public-access.json
        ├── guardduty-enabled.json
        ├── config-recording.json
        ├── ebs-default-encryption.json
        ├── kms-key-rotation.json
        ├── rds-encryption-backups.json
        └── securityhub-standards.json
```

Running `collect` again on the same day replaces that day's bundle, so the bundle on disk is always
the latest collection for that date.

Each check file holds the result and the data behind it:

```json
{
  "collected_at": "2026-11-24T08:30:22+00:00",
  "check": "iam-console-mfa",
  "controls": ["CC6.1"],
  "status": "FAIL",
  "summary": "1 of 9 console users have no MFA device",
  "failing_resources": ["contractor-dev"],
  "evidence": {
    "console_users": ["alice", "bob", "contractor-dev", "..."]
  }
}
```

`summary.md` is written for people: a table of every check, a list of the resources that need
attention, and the checks grouped by criterion, ready to attach to an evidence request.

```markdown
# SOC 2 evidence: account 123456789012

Collected 2026-11-24 08:30 UTC: 9 of 11 checks passed.

| Status | Check | Criteria | Result |
|--------|-------|----------|--------|
| PASS | `access-key-age` | CC6.1 | all 14 active access keys rotated within 90 days |
| FAIL | `iam-console-mfa` | CC6.1 | 1 of 9 console users have no MFA device |
| ... | | | |

## Resources needing attention

- `iam-console-mfa`: contractor-dev
- `kms-key-rotation`: arn:aws:kms:eu-west-1:123456789012:key/...

## By criterion

- **A1.2**: `rds-encryption-backups`
- **CC6.1**: `access-key-age`, `ebs-default-encryption`, `iam-console-mfa`, ...
```

## Running it for an audit period

A SOC 2 Type II report covers a period, typically six or twelve months, and auditors sample
evidence from across it. Point-in-time bundles collected on a fixed schedule give them that
sample without anyone remembering to take screenshots.

```yaml
# .github/workflows/soc2-evidence.yml
name: soc2-evidence
on:
  schedule:
    - cron: "0 5 1 * *"   # 05:00 UTC on the 1st of every month
  workflow_dispatch:

permissions:
  id-token: write
  contents: read

jobs:
  collect:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/soc2-evidence-readonly
          aws-region: us-east-1
      - run: pip install git+https://github.com/surajm2021/soc2-evidence-collector.git
      - run: soc2-evidence collect --org --role-name SOC2EvidenceReadOnly --all-regions --out evidence/
      - uses: actions/upload-artifact@v4
        with:
          name: soc2-evidence-${{ github.run_id }}
          path: evidence/
          retention-days: 400
```

For long-term retention, copy the bundles to an S3 bucket with versioning and Object Lock so they
can't be altered after collection; built-in upload is on the [roadmap](#roadmap).

## Project layout

```text
soc2-evidence-collector/
├── src/soc2_evidence/
│   ├── cli.py               # run and collect commands, options, exit codes
│   ├── accounts.py          # account lists, Organizations, AssumeRole sessions
│   ├── models.py            # Status, CheckResult, Context
│   ├── bundle.py            # evidence bundle and summary.md
│   └── checks/
│       ├── __init__.py      # ALL_CHECKS registry
│       ├── iam.py           # iam-console-mfa
│       ├── credentials.py   # root-account, access-key-age (credential report)
│       ├── cloudtrail.py    # cloudtrail-enabled
│       ├── s3.py            # s3-encryption-public-access
│       ├── regional.py      # guardduty-enabled, config-recording, ebs-default-encryption
│       ├── data_protection.py  # kms-key-rotation, rds-encryption-backups
│       └── securityhub.py   # securityhub-standards
├── tests/                   # pytest + moto
└── pyproject.toml
```

## Development

```bash
pip install -e '.[dev]'
pytest           # runs against moto, no AWS account needed
ruff check .
ruff format .
```

CI runs ruff and pytest on every push and pull request.

### Adding a check

1. Write a function `check(session, ctx) -> CheckResult` in the right module under
   `src/soc2_evidence/checks/`, with a `CHECK_ID` constant.
2. Decide PASS/FAIL from the data, put the data itself in `evidence`, and list failing resources
   by a name an auditor will recognise (user name, bucket name, key ARN, region).
3. Map it to criteria conservatively, and explain the mapping in the check's docstring.
4. For regional checks, reuse the per-region helper so access errors become failures with
   evidence.
5. Register it in `checks/__init__.py`, add moto tests for passing and failing accounts, and update
   the checks table, the criteria table and `CHANGELOG.md`.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full checklist.

## Limitations

- **Configuration evidence only.** The tool shows that controls are configured. It doesn't prove
  that people followed processes, such as access reviews or incident response.
- **Not an audit opinion.** Results support an audit; they don't replace one.

## Roadmap

Planned work, roughly in order:

- [ ] SHA-256 manifest for evidence integrity
- [ ] Upload bundles to S3, with optional Object Lock
- [ ] HTML report
- [ ] Config file for control mapping overrides
- [ ] Scheduled Lambda deployment example
- [ ] IAM password policy check
- [ ] Failed Security Hub controls per standard, with counts by severity
- [ ] CloudWatch alarms for root sign-in and IAM policy changes
- [ ] IAM access review export (users, roles, last used)
- [ ] Drift report comparing two bundles
- [ ] Organization-wide summary report across account bundles
- [ ] Versioned releases

Changes are recorded in [CHANGELOG.md](CHANGELOG.md).

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first; in
short: checks stay read-only, every result carries its evidence, and every check has moto tests.

Idea, design and AWS testing by Suraj Shinare. The code was written with AI tools.

## License

[MIT](LICENSE)
