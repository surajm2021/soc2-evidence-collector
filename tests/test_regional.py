from botocore.exceptions import ClientError

from soc2_evidence.checks import regional
from soc2_evidence.checks.regional import (
    config_recording,
    ebs_default_encryption,
    enabled_regions,
    guardduty_enabled,
)
from soc2_evidence.cli import build_parser, main, resolve_regions
from soc2_evidence.models import Context, Status

REGIONS = ("us-east-1", "eu-west-1")


def test_guardduty_enabled_everywhere(session):
    for region in REGIONS:
        session.client("guardduty", region_name=region).create_detector(Enable=True)

    result = guardduty_enabled(session, Context(regions=REGIONS))

    assert result.status is Status.PASS
    assert result.summary == "GuardDuty on in all 2 regions"


def test_guardduty_missing_in_one_region(session):
    session.client("guardduty", region_name="us-east-1").create_detector(Enable=True)

    result = guardduty_enabled(session, Context(regions=REGIONS))

    assert result.status is Status.FAIL
    assert result.failing_resources == ["eu-west-1"]
    assert result.evidence["regions"]["eu-west-1"] == {"ok": False, "detectors": []}


def _start_recorder(session, region):
    s3 = session.client("s3", region_name="us-east-1")
    bucket = f"config-{region}"
    s3.create_bucket(Bucket=bucket)
    cfg = session.client("config", region_name=region)
    cfg.put_configuration_recorder(
        ConfigurationRecorder={
            "name": "default",
            "roleARN": "arn:aws:iam::123456789012:role/config",
            "recordingGroup": {"allSupported": True, "includeGlobalResourceTypes": True},
        }
    )
    cfg.put_delivery_channel(DeliveryChannel={"name": "default", "s3BucketName": bucket})
    cfg.start_configuration_recorder(ConfigurationRecorderName="default")


def test_config_recording(session):
    _start_recorder(session, "us-east-1")

    result = config_recording(session, Context(regions=REGIONS))

    assert result.status is Status.FAIL
    assert result.failing_resources == ["eu-west-1"]
    assert result.evidence["regions"]["us-east-1"]["recorders"][0]["recording"] is True


def test_ebs_default_encryption(session):
    for region in REGIONS:
        session.client("ec2", region_name=region).enable_ebs_encryption_by_default()

    result = ebs_default_encryption(session, Context(regions=REGIONS))

    assert result.status is Status.PASS
    assert result.evidence["regions"]["eu-west-1"]["encryption_by_default"] is True


def test_region_errors_count_as_failures(session, monkeypatch):
    def denied(_session, region):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, "ListDetectors")

    monkeypatch.setattr(regional, "_guardduty", denied)

    result = guardduty_enabled(session, Context(regions=("ap-south-1",)))

    assert result.status is Status.FAIL
    assert "AccessDenied" in result.evidence["regions"]["ap-south-1"]["error"]


def test_enabled_regions(session):
    regions = enabled_regions(session)

    assert "us-east-1" in regions and regions == tuple(sorted(regions))


def test_resolve_regions_from_flags(session):
    args = build_parser().parse_args(["run", "--regions", "eu-west-1, ap-south-1"])
    assert resolve_regions(args, session) == ("eu-west-1", "ap-south-1")

    args = build_parser().parse_args(["run", "--region", "eu-central-1"])
    assert resolve_regions(args, session) == ("eu-central-1",)


def test_cli_runs_regional_check(session, capsys):
    session.client("ec2", region_name="eu-west-1").enable_ebs_encryption_by_default()

    code = main(["run", "--regions", "eu-west-1", "--check", "ebs-default-encryption"])

    assert code == 0
    assert "EBS encryption by default on in all 1 regions" in capsys.readouterr().out
