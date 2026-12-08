# soc2-evidence-collector

[![ci](https://github.com/surajm2021/soc2-evidence-collector/actions/workflows/ci.yml/badge.svg)](https://github.com/surajm2021/soc2-evidence-collector/actions/workflows/ci.yml)

Collect SOC 2 audit evidence from AWS accounts.

Each check calls read-only AWS APIs, decides PASS or FAIL, and keeps the raw data it looked at so
an auditor can see exactly what was checked and when.

## Checks

| Check | SOC 2 criteria | Passes when |
|-------|----------------|-------------|
| `iam-console-mfa` | CC6.1 | every IAM user with a console password has an MFA device |
| `root-account` | CC6.1 | the root user has MFA and no active access keys (from the IAM credential report) |
| `access-key-age` | CC6.1 | every active access key was rotated within `--max-key-age-days` (default 90) |
| `cloudtrail-enabled` | CC7.2 | at least one multi-region trail is logging with log file validation enabled |
| `s3-encryption-public-access` | CC6.1, CC6.7 | every bucket has default encryption and Block Public Access (bucket or account level) |
| `guardduty-enabled` | CC7.2 | GuardDuty has an enabled detector in every checked region |
| `config-recording` | CC7.1 | an AWS Config recorder is recording (and not failing) in every checked region |
| `ebs-default-encryption` | CC6.1 | EBS encryption by default is on in every checked region |
| `kms-key-rotation` | CC6.1 | every enabled, customer managed, symmetric KMS key in the checked regions has automatic rotation on |
| `rds-encryption-backups` | CC6.1, A1.2 | every RDS instance and Aurora cluster is encrypted at rest and keeps at least `--min-backup-days` (default 7) of automated backups |

Regional checks run in the home region (`--region`, default `us-east-1`) unless you pass
`--regions eu-west-1,ap-south-1` or `--all-regions`. A region that can't be queried (for example
access denied) counts as failing, with the error kept in the evidence.

The criteria mappings are common starting points, not an audit opinion. Confirm them with your
auditor.

## Usage

```bash
pip install -e .
soc2-evidence run --profile audit --all-regions
soc2-evidence run --regions eu-west-1,ap-south-1 --json > results.json
```

`run` exits with status 1 when any check fails, so it can gate a pipeline.

### Evidence bundles

`collect` runs the same checks and writes a dated bundle per account:

```bash
soc2-evidence collect --profile audit --out evidence/
```

```
evidence/
  123456789012/
    2026-11-24/
      summary.md                 # pass/fail table, failing resources, checks per criterion
      metadata.json              # account, region, timestamp, tool version
      iam-console-mfa.json       # raw evidence for each check
      cloudtrail-enabled.json
      s3-encryption-public-access.json
```

Running it on a schedule (monthly or quarterly) gives auditors a dated trail of point-in-time
evidence. Add `--strict` to exit non-zero when a check fails.

## Development

```bash
pip install -e '.[dev]'
pytest
```

Tests run against [moto](https://github.com/getmoto/moto); no AWS account is needed.

## License

MIT

---

_Built by AI agent._
