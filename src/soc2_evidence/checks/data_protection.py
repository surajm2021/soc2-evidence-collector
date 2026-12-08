"""Encryption and backup checks for keys and databases, across regions."""

from collections.abc import Callable

from botocore.exceptions import BotoCoreError, ClientError

from soc2_evidence.models import CheckResult, Context, Status

KMS_CHECK_ID = "kms-key-rotation"
RDS_CHECK_ID = "rds-encryption-backups"

# Collector: (session, region, ctx) -> (resources checked, failing resource ids, evidence rows)
Collector = Callable[[object, str, Context], tuple[int, list[str], list[dict]]]


def _across_regions(
    session, ctx: Context, check_id: str, controls: list[str], collect: Collector, noun: str
) -> CheckResult:
    checked, failing, rows, errors = 0, [], [], {}
    for region in ctx.regions:
        try:
            n, bad, evidence = collect(session, region, ctx)
        except (ClientError, BotoCoreError) as exc:
            errors[region] = f"{type(exc).__name__}: {exc}"
            continue
        checked += n
        failing += bad
        rows += evidence
    if errors:
        status = Status.ERROR if not checked else Status.FAIL
        summary = f"could not check {noun} in {', '.join(sorted(errors))}"
        if failing:
            summary = f"{len(failing)} of {checked} {noun} fail; " + summary
    elif failing:
        status, summary = Status.FAIL, f"{len(failing)} of {checked} {noun} fail the check"
    else:
        status, summary = Status.PASS, f"all {checked} {noun} pass"
    return CheckResult(
        check=check_id,
        controls=controls,
        status=status,
        summary=summary,
        failing_resources=sorted(failing),
        evidence={"regions": list(ctx.regions), "resources": rows, "errors": errors},
    )


def _kms(session, region: str, ctx: Context):
    kms = session.client("kms", region_name=region)
    checked, failing, rows = 0, [], []
    for page in kms.get_paginator("list_keys").paginate():
        for key in page["Keys"]:
            meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
            # Rotation applies to enabled, customer managed, symmetric keys with KMS key material.
            if (
                meta.get("KeyManager") != "CUSTOMER"
                or meta.get("KeyState") != "Enabled"
                or meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
                or meta.get("Origin", "AWS_KMS") != "AWS_KMS"
            ):
                continue
            checked += 1
            enabled = kms.get_key_rotation_status(KeyId=key["KeyId"])["KeyRotationEnabled"]
            rows.append({"region": region, "key_arn": meta["Arn"], "rotation_enabled": enabled})
            if not enabled:
                failing.append(meta["Arn"])
    return checked, failing, rows


def _rds(session, region: str, ctx: Context):
    rds = session.client("rds", region_name=region)
    checked, failing, rows = 0, [], []

    def record(kind: str, ident: str, arn: str, encrypted: bool, retention: int):
        nonlocal checked
        checked += 1
        problems = []
        if not encrypted:
            problems.append("storage not encrypted")
        if retention < ctx.min_backup_retention_days:
            problems.append(f"backup retention {retention}d < {ctx.min_backup_retention_days}d")
        rows.append(
            {
                "region": region,
                "type": kind,
                "id": ident,
                "storage_encrypted": encrypted,
                "backup_retention_days": retention,
                "problems": problems,
            }
        )
        if problems:
            failing.append(arn)

    for page in rds.get_paginator("describe_db_clusters").paginate():
        for c in page["DBClusters"]:
            record(
                "cluster",
                c["DBClusterIdentifier"],
                c["DBClusterArn"],
                c.get("StorageEncrypted", False),
                c.get("BackupRetentionPeriod", 0),
            )
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page["DBInstances"]:
            if db.get("DBClusterIdentifier"):
                continue  # Aurora members: encryption and backups live on the cluster
            record(
                "instance",
                db["DBInstanceIdentifier"],
                db["DBInstanceArn"],
                db.get("StorageEncrypted", False),
                db.get("BackupRetentionPeriod", 0),
            )
    return checked, failing, rows


def kms_key_rotation(session, ctx: Context | None = None) -> CheckResult:
    """Customer managed symmetric KMS keys have automatic rotation enabled (CC6.1)."""
    return _across_regions(
        session, ctx or Context(), KMS_CHECK_ID, ["CC6.1"], _kms, "customer managed KMS keys"
    )


def rds_encryption_backups(session, ctx: Context | None = None) -> CheckResult:
    """RDS instances and Aurora clusters are encrypted and keep enough backups (CC6.1, A1.2)."""
    return _across_regions(
        session, ctx or Context(), RDS_CHECK_ID, ["CC6.1", "A1.2"], _rds, "RDS databases"
    )
