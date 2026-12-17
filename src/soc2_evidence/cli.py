"""Command line entry point: `soc2-evidence run`."""

import argparse
import json
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from soc2_evidence import __version__
from soc2_evidence.accounts import (
    Account,
    AccountError,
    assume,
    caller,
    org_accounts,
    parse_account_ids,
)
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
    many = p.add_argument_group("multiple accounts")
    which = many.add_mutually_exclusive_group()
    which.add_argument(
        "--accounts", help="comma-separated account IDs to check through --role-name"
    )
    which.add_argument(
        "--org", action="store_true", help="check every ACTIVE account in the AWS Organization"
    )
    many.add_argument("--role-name", help="read-only role to assume in each account")
    many.add_argument("--external-id", help="external ID required by the role's trust policy")
    many.add_argument(
        "--skip-accounts", default="", help="comma-separated account IDs to leave out"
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


def make_context(args, session) -> Context:
    return Context(
        regions=resolve_regions(args, session),
        max_key_age_days=args.max_key_age_days,
        min_backup_retention_days=args.min_backup_days,
        required_standards=tuple(args.require_standard),
    )


def target_accounts(args, session) -> list[Account]:
    targets = org_accounts(session) if args.org else parse_account_ids(args.accounts)
    skip = {a.id for a in parse_account_ids(args.skip_accounts)} if args.skip_accounts else set()
    return [a for a in targets if a.id not in skip]


def run_accounts(args, session) -> int:
    """Run the checks in every target account; one bundle per account with `collect`."""
    if not args.role_name:
        print("error: --accounts and --org need --role-name", file=sys.stderr)
        return 2
    try:
        targets = target_accounts(args, session)
        home, partition = caller(session)
    except AccountError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (ClientError, BotoCoreError) as exc:
        print(f"error: could not list accounts: {exc}", file=sys.stderr)
        return 2
    if not targets:
        print("error: no accounts to check", file=sys.stderr)
        return 2

    names = args.check or sorted(ALL_CHECKS)
    as_json = args.command == "run" and args.json
    report, passed, failed = [], 0, 0
    for account in targets:
        entry = {"account_id": account.id, "account_name": account.name}
        try:
            if account.id == home:
                target = session
            else:
                target = assume(
                    session, account, args.role_name, args.region, partition, args.external_id
                )
            ctx = make_context(args, target)
            results = run_checks(target, names, ctx)
        except (ClientError, BotoCoreError, AccountError) as exc:
            entry["error"] = f"could not assume {args.role_name}: {exc}"
            failed += 1
            report.append(entry)
            if not as_json:
                print(f"== {account.label}\nERROR  {entry['error']}\n")
            continue
        entry["results"] = [r.to_dict() for r in results]
        ok = all(r.status == Status.PASS for r in results)
        passed, failed = passed + ok, failed + (not ok)
        report.append(entry)
        if args.command == "collect":
            bundle = write_bundle(results, args.out, account.id, args.region, regions=ctx.regions)
            print(f"== {account.label}\n{render_table(results)}\nevidence written to {bundle}\n")
        elif not as_json:
            print(f"== {account.label}\n{render_table(results)}\n")

    if as_json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(f"{len(targets)} accounts: {passed} fully passed, {failed} need attention")

    errors = any("error" in e for e in report)
    if args.command == "collect":
        return 1 if errors or (args.strict and failed) else 0
    return 1 if failed else 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    if args.accounts or args.org:
        return run_accounts(args, session)
    ctx = make_context(args, session)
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
