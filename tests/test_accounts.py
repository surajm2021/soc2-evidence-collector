import json

import boto3
import pytest
from botocore.exceptions import ClientError

from soc2_evidence import accounts, cli
from soc2_evidence.accounts import Account, AccountError, org_accounts, parse_account_ids


@pytest.fixture
def org(session):
    """An organization with two member accounts; returns {name: account_id}."""
    client = session.client("organizations")
    client.create_organization(FeatureSet="ALL")
    for name in ("prod", "staging"):
        client.create_account(Email=f"{name}@example.com", AccountName=name)
    ids = {a["Name"]: a["Id"] for a in client.list_accounts()["Accounts"]}
    return ids


def member_session(session, account_id):
    return accounts.assume(session, Account(account_id), "SOC2EvidenceReadOnly", "us-east-1")


def add_console_user_without_mfa(session, account_id):
    iam = member_session(session, account_id).client("iam")
    iam.create_user(UserName="contractor")
    iam.create_login_profile(UserName="contractor", Password="Example-Passw0rd!")


def test_parse_account_ids():
    assert parse_account_ids("111111111111, 222222222222,111111111111") == [
        Account("111111111111"),
        Account("222222222222"),
    ]
    with pytest.raises(AccountError, match="not 12-digit account IDs: 1234"):
        parse_account_ids("1234,111111111111")
    with pytest.raises(AccountError, match="at least one"):
        parse_account_ids(" , ")


def test_org_accounts_lists_active_accounts(session, org):
    found = org_accounts(session)
    assert {a.name for a in found} == {"master", "prod", "staging"}
    assert [a.id for a in found] == sorted(a.id for a in found)


def test_assumed_sessions_see_their_own_account(session, org):
    target = member_session(session, org["prod"])
    assert target.client("sts").get_caller_identity()["Account"] == org["prod"]


def test_invalid_role_name(session):
    with pytest.raises(AccountError, match="invalid role name"):
        accounts.assume(session, Account("111111111111"), "bad role!", "us-east-1")


def run(argv, capsys):
    code = cli.main(argv)
    return code, capsys.readouterr()


def test_org_run_reports_each_account(session, org, capsys):
    add_console_user_without_mfa(session, org["prod"])

    code, out = run(
        [
            "run",
            "--org",
            "--role-name",
            "SOC2EvidenceReadOnly",
            "--check",
            "iam-console-mfa",
            "--json",
        ],
        capsys,
    )

    assert code == 1
    report = {entry["account_name"]: entry for entry in json.loads(out.out)}
    assert set(report) == {"master", "prod", "staging"}
    prod = report["prod"]["results"][0]
    assert prod["status"] == "FAIL" and prod["failing_resources"] == ["contractor"]
    assert report["staging"]["results"][0]["status"] == "PASS"
    assert report["master"]["results"][0]["status"] == "PASS"


def test_skip_accounts_and_text_output(session, org, capsys):
    add_console_user_without_mfa(session, org["prod"])

    code, out = run(
        [
            "run",
            "--org",
            "--role-name",
            "SOC2EvidenceReadOnly",
            "--check",
            "iam-console-mfa",
            "--skip-accounts",
            org["prod"],
        ],
        capsys,
    )

    assert code == 0
    assert f"== {org['staging']} (staging)" in out.out
    assert org["prod"] not in out.out
    assert out.out.rstrip().endswith("2 accounts: 2 fully passed, 0 need attention")


def test_own_account_uses_own_credentials(session, org, capsys, monkeypatch):
    assumed = []
    real = accounts.assume

    def spy(base, account, *args, **kwargs):
        assumed.append(account.id)
        return real(base, account, *args, **kwargs)

    monkeypatch.setattr(cli, "assume", spy)
    code, _ = run(
        [
            "run",
            "--accounts",
            f"{org['master']},{org['staging']}",
            "--role-name",
            "SOC2EvidenceReadOnly",
            "--check",
            "iam-console-mfa",
        ],
        capsys,
    )

    assert code == 0
    assert assumed == [org["staging"]]


def test_collect_writes_a_bundle_per_account(session, org, tmp_path, capsys):
    code, out = run(
        [
            "collect",
            "--accounts",
            f"{org['prod']},{org['staging']}",
            "--role-name",
            "SOC2EvidenceReadOnly",
            "--check",
            "iam-console-mfa",
            "--out",
            str(tmp_path),
        ],
        capsys,
    )

    assert code == 0
    written = sorted(p.name for p in tmp_path.iterdir())
    assert written == sorted([org["prod"], org["staging"]])
    for account_id in written:
        (bundle,) = (tmp_path / account_id).iterdir()
        assert (bundle / "iam-console-mfa.json").exists()
        assert json.loads((bundle / "metadata.json").read_text())["account_id"] == account_id
    assert out.out.count("evidence written to") == 2


def test_unreachable_account_is_an_error_even_without_strict(
    session, org, tmp_path, capsys, monkeypatch
):
    real = accounts.assume

    def assume(base, account, *args, **kwargs):
        if account.id == org["prod"]:
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, "AssumeRole"
            )
        return real(base, account, *args, **kwargs)

    monkeypatch.setattr(cli, "assume", assume)
    code, out = run(
        [
            "collect",
            "--org",
            "--role-name",
            "SOC2EvidenceReadOnly",
            "--check",
            "iam-console-mfa",
            "--out",
            str(tmp_path),
        ],
        capsys,
    )

    assert code == 1
    assert "ERROR  could not assume SOC2EvidenceReadOnly" in out.out
    assert org["prod"] not in {p.name for p in tmp_path.iterdir()}
    assert "3 accounts: 2 fully passed, 1 need attention" in out.out


def test_errors_are_in_the_json_report(session, org, capsys, monkeypatch):
    def assume(*args, **kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, "AssumeRole")

    monkeypatch.setattr(cli, "assume", assume)
    code, out = run(
        [
            "run",
            "--accounts",
            org["prod"],
            "--role-name",
            "Audit",
            "--check",
            "iam-console-mfa",
            "--json",
        ],
        capsys,
    )

    assert code == 1
    (entry,) = json.loads(out.out)
    assert "AccessDenied" in entry["error"] and "results" not in entry


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["run", "--accounts", "111111111111"], "need --role-name"),
        (["run", "--accounts", "12345", "--role-name", "Audit"], "not 12-digit account IDs"),
        (
            [
                "run",
                "--accounts",
                "111111111111",
                "--skip-accounts",
                "111111111111",
                "--role-name",
                "Audit",
            ],
            "no accounts to check",
        ),
    ],
)
def test_usage_errors(session, argv, message, capsys):
    code, out = run(argv, capsys)
    assert code == 2
    assert message in out.err


def test_org_listing_failure(session, capsys, monkeypatch):
    def not_in_org(session):
        raise ClientError(
            {
                "Error": {
                    "Code": "AWSOrganizationsNotInUseException",
                    "Message": "not in an organization",
                }
            },
            "ListAccounts",
        )

    monkeypatch.setattr(cli, "org_accounts", not_in_org)
    code, out = run(["run", "--org", "--role-name", "Audit"], capsys)
    assert code == 2
    assert "could not list accounts" in out.err and "AWSOrganizationsNotInUseException" in out.err


def test_org_without_accounts(session, capsys, monkeypatch):
    monkeypatch.setattr(cli, "org_accounts", lambda session: [])
    code, out = run(["run", "--org", "--role-name", "Audit"], capsys)
    assert code == 2
    assert "no accounts to check" in out.err


def test_accounts_and_org_are_exclusive(capsys):
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["run", "--org", "--accounts", "111111111111"])


def test_single_account_mode_is_unchanged(session, capsys):
    code, out = run(["run", "--check", "iam-console-mfa"], capsys)
    assert code == 0
    assert "==" not in out.out
    assert boto3  # imported for fixtures
