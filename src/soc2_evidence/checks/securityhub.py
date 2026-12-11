"""Security Hub is enabled with at least one security standard running, in every region."""

from botocore.exceptions import ClientError

from soc2_evidence.checks.regional import _per_region
from soc2_evidence.models import CheckResult, Context

CHECK_ID = "securityhub-standards"

# Standards subscriptions in this state are evaluating controls.
READY = "READY"

# Security Hub answers this when the account hasn't enabled it in the region.
NOT_ENABLED_CODES = {"InvalidAccessException"}


def standard_name(arn: str) -> tuple[str, str]:
    """Split a standards ARN into (name, version).

    arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0
      -> ("aws-foundational-security-best-practices", "1.0.0")
    arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0
      -> ("cis-aws-foundations-benchmark", "1.2.0")
    """
    resource = arn.split(":", 5)[-1]
    for prefix in ("standards/", "ruleset/"):
        if resource.startswith(prefix):
            resource = resource[len(prefix) :]
            break
    name, _, version = resource.partition("/v/")
    return name, version


def _probe(required: tuple[str, ...]):
    def probe(session, region: str) -> tuple[bool, dict]:
        hub = session.client("securityhub", region_name=region)
        try:
            subscriptions = [
                sub
                for page in hub.get_paginator("get_enabled_standards").paginate()
                for sub in page.get("StandardsSubscriptions", [])
            ]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in NOT_ENABLED_CODES:
                return False, {"enabled": False, "standards": [], "missing": list(required)}
            raise

        standards = []
        for sub in subscriptions:
            name, version = standard_name(sub["StandardsArn"])
            standards.append(
                {"name": name, "version": version, "status": sub.get("StandardsStatus", "")}
            )
        standards.sort(key=lambda s: (s["name"], s["version"]))
        ready = {s["name"] for s in standards if s["status"] == READY}
        missing = sorted(set(required) - ready)
        ok = bool(ready) and not missing
        return ok, {"enabled": True, "standards": standards, "missing": missing}

    return probe


def securityhub_standards(session, ctx: Context | None = None) -> CheckResult:
    """Security Hub runs at least one standard (and every required one) in each region (CC7.1).

    A standard in READY state means Security Hub is continuously evaluating the
    account's configuration against its controls, which is evidence for detecting
    configuration changes that introduce vulnerabilities. Standards that are
    PENDING, INCOMPLETE or FAILED don't count. ``Context.required_standards``
    names standards (such as ``aws-foundational-security-best-practices``) that
    must be READY in every region.
    """
    ctx = ctx or Context()
    return _per_region(
        session,
        ctx,
        CHECK_ID,
        ["CC7.1"],
        _probe(tuple(ctx.required_standards)),
        "Security Hub standards",
    )
