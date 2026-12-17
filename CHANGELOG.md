# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it is released.

## [Unreleased]

### Added

- Multi-account collection: `--accounts` or `--org` with `--role-name` (and optional
  `--external-id`, `--skip-accounts`) checks each account through an assumed read-only role, groups
  results by account, and writes one bundle per account. Accounts whose role can't be assumed are
  reported as errors and make the run exit 1.
- `securityhub-standards` check (CC7.1): Security Hub enabled with at least one standard `READY` in
  every checked region, and `--require-standard` (repeatable) to require specific standards such as
  `aws-foundational-security-best-practices`. Regions where Security Hub isn't enabled fail with
  that recorded in the evidence.
- `kms-key-rotation` check (CC6.1): enabled, customer managed, symmetric KMS keys must have
  automatic rotation on.
- `rds-encryption-backups` check (CC6.1, A1.2): RDS instances and Aurora clusters must be
  encrypted at rest and keep at least `--min-backup-days` (default 7) of automated backups.
- `guardduty-enabled` (CC7.2), `config-recording` (CC7.1) and `ebs-default-encryption` (CC6.1)
  regional checks, with `--regions` and `--all-regions`. Regions that can't be queried fail with
  the error kept as evidence.
- `root-account` check (CC6.1) from the IAM credential report: root MFA on and no active access
  keys.
- `access-key-age` check (CC6.1) with `--max-key-age-days` (default 90).
- `collect` command writing dated evidence bundles per account, with `summary.md`,
  `metadata.json` and one JSON file per check; `--strict` to exit non-zero on failures.
- `s3-encryption-public-access` check (CC6.1, CC6.7): default encryption and Block Public Access
  at bucket or account level.
- CI with ruff and pytest; tests run against moto.
- `run` command with a console table and `--json`, exiting non-zero when a check fails.
- `iam-console-mfa` (CC6.1) and `cloudtrail-enabled` (CC7.2) checks.
- Detailed README, contributing guide and this changelog.

[Unreleased]: https://github.com/surajm2021/soc2-evidence-collector/commits/main
