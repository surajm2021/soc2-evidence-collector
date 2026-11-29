"""Checks that must hold in every region the account uses."""

from collections.abc import Callable

from botocore.exceptions import BotoCoreError, ClientError

from soc2_evidence.models import CheckResult, Context, Status

GUARDDUTY_CHECK_ID = "guardduty-enabled"
CONFIG_CHECK_ID = "config-recording"
EBS_CHECK_ID = "ebs-default-encryption"


def _per_region(
    session,
    ctx: Context,
    check_id: str,
    controls: list[str],
    probe: Callable[[object, str], tuple[bool, dict]],
    noun: str,
) -> CheckResult:
    """Run probe(session, region) everywhere; a region fails if probe says so or errors."""
    evidence, failing = {}, []
    for region in ctx.regions:
        try:
            ok, detail = probe(session, region)
        except (ClientError, BotoCoreError) as exc:
            ok, detail = False, {"error": f"{type(exc).__name__}: {exc}"}
        evidence[region] = {"ok": ok, **detail}
        if not ok:
            failing.append(region)
    total = len(ctx.regions)
    if failing:
        summary = f"{noun} missing in {len(failing)} of {total} regions: {', '.join(failing)}"
    else:
        summary = f"{noun} on in all {total} regions"
    return CheckResult(
        check=check_id,
        controls=controls,
        status=Status.FAIL if failing else Status.PASS,
        summary=summary,
        failing_resources=failing,
        evidence={"regions": evidence},
    )


def _guardduty(session, region: str) -> tuple[bool, dict]:
    gd = session.client("guardduty", region_name=region)
    detectors = gd.list_detectors()["DetectorIds"]
    if not detectors:
        return False, {"detectors": []}
    statuses = {d: gd.get_detector(DetectorId=d)["Status"] for d in detectors}
    return any(s == "ENABLED" for s in statuses.values()), {"detectors": statuses}


def _config(session, region: str) -> tuple[bool, dict]:
    cfg = session.client("config", region_name=region)
    recorders = cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
    detail = {
        "recorders": [
            {
                "name": r["name"],
                "recording": r.get("recording", False),
                "last_status": r.get("lastStatus"),
            }
            for r in recorders
        ]
    }
    ok = any(r.get("recording") and r.get("lastStatus") != "FAILURE" for r in recorders)
    return ok, detail


def _ebs(session, region: str) -> tuple[bool, dict]:
    ec2 = session.client("ec2", region_name=region)
    enabled = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    return enabled, {"encryption_by_default": enabled}


def guardduty_enabled(session, ctx: Context | None = None) -> CheckResult:
    """GuardDuty has an enabled detector in every region (CC7.2: monitoring)."""
    return _per_region(
        session, ctx or Context(), GUARDDUTY_CHECK_ID, ["CC7.2"], _guardduty, "GuardDuty"
    )


def config_recording(session, ctx: Context | None = None) -> CheckResult:
    """AWS Config is recording in every region (CC7.1: configuration change detection)."""
    return _per_region(
        session, ctx or Context(), CONFIG_CHECK_ID, ["CC7.1"], _config, "AWS Config recording"
    )


def ebs_default_encryption(session, ctx: Context | None = None) -> CheckResult:
    """New EBS volumes are encrypted by default in every region (CC6.1)."""
    return _per_region(
        session, ctx or Context(), EBS_CHECK_ID, ["CC6.1"], _ebs, "EBS encryption by default"
    )


def enabled_regions(session) -> tuple[str, ...]:
    """Regions the account can use (opted in, or not requiring opt-in)."""
    ec2 = session.client("ec2", region_name=session.region_name or "us-east-1")
    resp = ec2.describe_regions(
        Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}]
    )
    return tuple(sorted(r["RegionName"] for r in resp["Regions"]))
