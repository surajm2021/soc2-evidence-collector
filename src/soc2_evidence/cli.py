"""Command line entry point: `soc2-evidence run`."""

import argparse
import json
import sys

import boto3

from soc2_evidence import __version__
from soc2_evidence.bundle import write_bundle
from soc2_evidence.checks import ALL_CHECKS
from soc2_evidence.checks.regional import enabled_regions
from soc2_evidence.models import CheckResult, Context, Status


def run_checks(session, names: list[str], ctx: Context | None = None) -> list[CheckResult]:
    ctx = ctx or Context()
    results = []
    for name in names:
        try:
            results.append(ALL_CHECKS[name](session, ctx))
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others
            results.append(
                CheckResult(
                    check=name,
                    controls=[],
                    status=Status.ERROR,
                    summary=f"{type(exc).__name__}: {exc}",
                )
            )
    return results


def render_table(results: list[CheckResult]) -> str:
    lines = [f"{r.status:<6} {r.check:<28} {','.join(r.controls):<12} {r.summary}" for r in results]
    failed = sum(r.status != Status.PASS for r in results)
    lines += ["", f"{len(results) - failed} passed, {failed} need attention"]
    return "\n".join(lines)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--profile", help="AWS named profile")
    p.add_argument("--region", default="us-east-1", help="home region (used for global APIs)")
    where = p.add_mutually_exclusive_group()
    where.add_argument("--regions", help="comma-separated regions for regional checks")
    where.add_argument(
        "--all-regions", action="store_true", help="run regional checks in every enabled region"
    )
    p.add_argument("--check", action="append", choices=sorted(ALL_CHECKS))
    p.add_argument(
        "--max-key-age-days",
        type=int,
        default=Context.max_key_age_days,
        help="access keys older than this fail access-key-age (default: %(default)s)",
    )
    p.add_argument(
        "--min-backup-days",
        type=int,
        default=Context.min_backup_retention_days,
        help="RDS backup retention below this fails rds-encryption-backups (default: %(default)s)",
    )
    p.add_argument(
        "--require-standard",
        action="append",
        default=[],
        metavar="NAME",
        help="Security Hub standard that must be READY in every region, e.g. "
        "aws-foundational-security-best-practices (repeatable)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc2-evidence", description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run checks and print the results")
    _common(run)
    run.add_argument("--json", action="store_true", help="print raw results as JSON")

    collect = sub.add_parser("collect", help="run checks and write a dated evidence bundle")
    _common(collect)
    collect.add_argument("--out", default="evidence", help="output directory (default: evidence)")
    collect.add_argument(
        "--strict", action="store_true", help="exit with status 1 if any check does not pass"
    )
    return parser


def resolve_regions(args, session) -> tuple[str, ...]:
    """Regions for regional checks: --all-regions, --regions, else the home region."""
    if args.all_regions:
        return enabled_regions(session)
    if args.regions:
        return tuple(r.strip() for r in args.regions.split(",") if r.strip())
    return (args.region,)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    ctx = Context(
        regions=resolve_regions(args, session),
        max_key_age_days=args.max_key_age_days,
        min_backup_retention_days=args.min_backup_days,
        required_standards=tuple(args.require_standard),
    )
    results = run_checks(session, args.check or sorted(ALL_CHECKS), ctx)
    all_passed = all(r.status == Status.PASS for r in results)

    if args.command == "collect":
        account_id = session.client("sts").get_caller_identity()["Account"]
        bundle = write_bundle(results, args.out, account_id, args.region, regions=ctx.regions)
        print(render_table(results))
        print(f"\nevidence written to {bundle}")
        return 1 if args.strict and not all_passed else 0

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2, default=str))
    else:
        print(render_table(results))
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
