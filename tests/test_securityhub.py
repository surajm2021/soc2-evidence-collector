"""Tests for securityhub-standards.

moto does not model GetEnabledStandards, so these tests use botocore's Stubber.
"""

import boto3
import pytest
from botocore.stub import Stubber

from soc2_evidence import cli
from soc2_evidence.checks import ALL_CHECKS
from soc2_evidence.checks.securityhub import CHECK_ID, securityhub_standards, standard_name
from soc2_evidence.models import Context, Status

FSBP = "arn:aws:securityhub:{region}::standards/aws-foundational-security-best-practices/v/1.0.0"
CIS = "arn:aws:securityhub:{region}::standards/cis-aws-foundations-benchmark/v/1.4.0"


def subscription(arn: str, region: str, status: str = "READY") -> dict:
    standard = arn.format(region=region)
    return {
        "StandardsSubscriptionArn": f"arn:aws:securityhub:{region}:123456789012:subscription/x",
        "StandardsArn": standard,
        "StandardsInput": {},
        "StandardsStatus": status,
    }


class FakeSession:
    """Hands out one stubbed Security Hub client per region."""

    def __init__(self, region_name="us-east-1"):
        self.region_name = region_name
        self.clients = {}
        self.stubbers = []

    def stub(self, region: str):
        client = boto3.client("securityhub", region_name=region)
        stubber = Stubber(client)
        self.clients[region] = client
        self.stubbers.append(stubber)
        return stubber

    def client(self, service, region_name=None):
        assert service == "securityhub", service
        return self.clients[region_name]

    def activate(self):
        for s in self.stubbers:
            s.activate()
        return self

    def verify(self):
        for s in self.stubbers:
            s.assert_no_pending_responses()


def enabled(session: FakeSession, region: str, *subs: dict) -> None:
    session.stub(region).add_response(
        "get_enabled_standards", {"StandardsSubscriptions": list(subs)}, None
    )


def not_enabled(session: FakeSession, region: str) -> None:
    session.stub(region).add_client_error(
        "get_enabled_standards",
        service_error_code="InvalidAccessException",
        service_message="Account 123456789012 is not subscribed to AWS Security Hub",
        http_status_code=401,
    )


def test_passes_when_a_standard_is_ready_everywhere():
    session = FakeSession()
    enabled(session, "us-east-1", subscription(FSBP, "us-east-1"))
    enabled(
        session,
        "eu-west-1",
        subscription(FSBP, "eu-west-1"),
        subscription(CIS, "eu-west-1", "INCOMPLETE"),
    )

    result = securityhub_standards(session.activate(), Context(regions=("us-east-1", "eu-west-1")))

    session.verify()
    assert result.status is Status.PASS
    assert result.controls == ["CC7.1"]
    assert result.summary == "Security Hub standards on in all 2 regions"
    assert result.evidence["regions"]["eu-west-1"] == {
        "ok": True,
        "enabled": True,
        "standards": [
            {
                "name": "aws-foundational-security-best-practices",
                "version": "1.0.0",
                "status": "READY",
            },
            {"name": "cis-aws-foundations-benchmark", "version": "1.4.0", "status": "INCOMPLETE"},
        ],
        "missing": [],
    }


def test_region_without_security_hub_fails():
    session = FakeSession()
    enabled(session, "us-east-1", subscription(FSBP, "us-east-1"))
    not_enabled(session, "ap-south-1")

    result = securityhub_standards(session.activate(), Context(regions=("us-east-1", "ap-south-1")))

    assert result.status is Status.FAIL
    assert result.failing_resources == ["ap-south-1"]
    assert result.summary == "Security Hub standards missing in 1 of 2 regions: ap-south-1"
    assert result.evidence["regions"]["ap-south-1"] == {
        "ok": False,
        "enabled": False,
        "standards": [],
        "missing": [],
    }


@pytest.mark.parametrize("status", ["PENDING", "INCOMPLETE", "FAILED"])
def test_standards_that_are_not_ready_do_not_count(status):
    session = FakeSession()
    enabled(session, "us-east-1", subscription(FSBP, "us-east-1", status))

    result = securityhub_standards(session.activate(), Context(regions=("us-east-1",)))

    assert result.status is Status.FAIL


def test_enabled_hub_with_no_standards_fails():
    session = FakeSession()
    enabled(session, "us-east-1")

    result = securityhub_standards(session.activate(), Context(regions=("us-east-1",)))

    assert result.status is Status.FAIL
    assert result.evidence["regions"]["us-east-1"]["enabled"] is True


def test_required_standard_must_be_ready():
    session = FakeSession()
    enabled(session, "us-east-1", subscription(FSBP, "us-east-1"))
    ctx = Context(
        regions=("us-east-1",),
        required_standards=(
            "cis-aws-foundations-benchmark",
            "aws-foundational-security-best-practices",
        ),
    )

    result = securityhub_standards(session.activate(), ctx)

    assert result.status is Status.FAIL
    assert result.evidence["regions"]["us-east-1"]["missing"] == ["cis-aws-foundations-benchmark"]


def test_other_errors_are_failures_with_evidence():
    session = FakeSession()
    session.stub("us-east-1").add_client_error(
        "get_enabled_standards", service_error_code="AccessDeniedException", http_status_code=403
    )

    result = securityhub_standards(session.activate(), Context(regions=("us-east-1",)))

    assert result.status is Status.FAIL
    assert "AccessDeniedException" in result.evidence["regions"]["us-east-1"]["error"]


@pytest.mark.parametrize(
    ("arn", "expected"),
    [
        (FSBP.format(region="eu-west-1"), ("aws-foundational-security-best-practices", "1.0.0")),
        (
            "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0",
            ("cis-aws-foundations-benchmark", "1.2.0"),
        ),
        (
            "arn:aws:securityhub:us-east-1::standards/pci-dss/v/3.2.1",
            ("pci-dss", "3.2.1"),
        ),
    ],
)
def test_standard_name(arn, expected):
    assert standard_name(arn) == expected


def test_check_is_registered():
    assert ALL_CHECKS[CHECK_ID] is securityhub_standards


def test_cli_passes_required_standards(monkeypatch, capsys):
    session = FakeSession()
    enabled(session, "us-east-1", subscription(FSBP, "us-east-1"))
    session.activate()
    monkeypatch.setattr(cli.boto3, "Session", lambda **kwargs: session)

    code = cli.main(
        [
            "run",
            "--check",
            CHECK_ID,
            "--require-standard",
            "aws-foundational-security-best-practices",
        ]
    )

    assert code == 0
    assert "Security Hub standards on in all 1 regions" in capsys.readouterr().out
