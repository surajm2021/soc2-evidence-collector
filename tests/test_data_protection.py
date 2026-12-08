from botocore.exceptions import ClientError

from soc2_evidence.checks import data_protection
from soc2_evidence.checks.data_protection import kms_key_rotation, rds_encryption_backups
from soc2_evidence.cli import main
from soc2_evidence.models import Context, Status

REGIONS = ("us-east-1", "eu-west-1")


def test_kms_rotation_flags_keys_without_rotation(session):
    rotated = session.client("kms", region_name="us-east-1").create_key()["KeyMetadata"]
    session.client("kms", region_name="us-east-1").enable_key_rotation(KeyId=rotated["KeyId"])
    stale = session.client("kms", region_name="eu-west-1").create_key()["KeyMetadata"]

    result = kms_key_rotation(session, Context(regions=REGIONS))

    assert result.status is Status.FAIL
    assert result.failing_resources == [stale["Arn"]]
    assert result.summary == "1 of 2 customer managed KMS keys fail the check"


def test_kms_rotation_skips_asymmetric_and_disabled_keys(session):
    kms = session.client("kms", region_name="us-east-1")
    kms.create_key(KeySpec="RSA_2048", KeyUsage="SIGN_VERIFY")
    disabled = kms.create_key()["KeyMetadata"]["KeyId"]
    kms.disable_key(KeyId=disabled)

    result = kms_key_rotation(session, Context(regions=("us-east-1",)))

    assert result.status is Status.PASS
    assert result.summary == "all 0 customer managed KMS keys pass"


def _db(session, region, name, encrypted, retention):
    session.client("rds", region_name=region).create_db_instance(
        DBInstanceIdentifier=name,
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        AllocatedStorage=20,
        MasterUsername="dbadmin",
        MasterUserPassword="not-a-real-password-1",
        StorageEncrypted=encrypted,
        BackupRetentionPeriod=retention,
    )


def test_rds_encryption_and_backups(session):
    _db(session, "us-east-1", "orders", encrypted=True, retention=14)
    _db(session, "us-east-1", "reports", encrypted=False, retention=14)
    _db(session, "eu-west-1", "audit", encrypted=True, retention=1)

    result = rds_encryption_backups(session, Context(regions=REGIONS))

    assert result.status is Status.FAIL
    assert len(result.failing_resources) == 2
    problems = {r["id"]: r["problems"] for r in result.evidence["resources"]}
    assert problems["orders"] == []
    assert problems["reports"] == ["storage not encrypted"]
    assert problems["audit"] == ["backup retention 1d < 7d"]
    assert result.controls == ["CC6.1", "A1.2"]


def test_retention_threshold_is_configurable(session):
    _db(session, "us-east-1", "orders", encrypted=True, retention=7)

    assert rds_encryption_backups(session, Context(min_backup_retention_days=7)).status is (
        Status.PASS
    )
    assert rds_encryption_backups(session, Context(min_backup_retention_days=30)).status is (
        Status.FAIL
    )


def test_unreachable_region_is_reported(session, monkeypatch):
    def denied(_session, region, _ctx):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListKeys")

    monkeypatch.setattr(data_protection, "_kms", denied)

    result = kms_key_rotation(session, Context(regions=("ap-south-1",)))

    assert result.status is Status.ERROR
    assert "ap-south-1" in result.evidence["errors"]


def test_cli_flag_sets_backup_threshold(session, capsys):
    _db(session, "us-east-1", "orders", encrypted=True, retention=10)

    code = main(["run", "--check", "rds-encryption-backups", "--min-backup-days", "14"])

    assert code == 1
    assert "1 of 1 RDS databases fail the check" in capsys.readouterr().out
