"""Run the checks across several AWS accounts by assuming a role in each.

Accounts come from --accounts (a list of IDs) or --org (every ACTIVE account in the
AWS Organization, read from the management or a delegated administrator account).
The account you run from is checked with your own credentials; every other account
is checked through `role_name`, which should be a read-only audit role deployed to
all member accounts (for example with CloudFormation StackSets).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

import boto3

ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
ROLE_NAME_RE = re.compile(r"^[\w+=,.@/-]{1,128}$")
SESSION_NAME = "soc2-evidence"


class AccountError(ValueError):
    pass


@dataclass(frozen=True)
class Account:
    id: str
    name: str = ""

    @property
    def label(self) -> str:
        return f"{self.id} ({self.name})" if self.name else self.id


def parse_account_ids(value: str) -> list[Account]:
    """'111111111111, 222222222222' -> accounts, rejecting anything that isn't a 12-digit ID."""
    ids = [part.strip() for part in value.split(",") if part.strip()]
    bad = [i for i in ids if not ACCOUNT_ID_RE.match(i)]
    if bad:
        raise AccountError(f"not 12-digit account IDs: {', '.join(bad)}")
    if not ids:
        raise AccountError("--accounts needs at least one account ID")
    seen: dict[str, Account] = {}
    for i in ids:
        seen.setdefault(i, Account(i))
    return list(seen.values())


def org_accounts(session) -> list[Account]:
    """Every ACTIVE account in the organization, sorted by ID."""
    client = session.client("organizations")
    accounts = []
    for page in client.get_paginator("list_accounts").paginate():
        for item in page["Accounts"]:
            # Newer API responses carry State; older ones only Status.
            state = item.get("State") or item.get("Status")
            if state == "ACTIVE":
                accounts.append(Account(item["Id"], item.get("Name", "")))
    return sorted(accounts, key=lambda a: a.id)


def caller(session) -> tuple[str, str]:
    """(account ID, partition) of the credentials in use."""
    identity = session.client("sts").get_caller_identity()
    return identity["Account"], identity["Arn"].split(":")[1]


def assume(
    session,
    account: Account,
    role_name: str,
    region: str,
    partition: str = "aws",
    external_id: str | None = None,
):
    """A boto3 session with temporary credentials for `role_name` in `account`."""
    if not ROLE_NAME_RE.match(role_name):
        raise AccountError(f"invalid role name {role_name!r}")
    params = {
        "RoleArn": f"arn:{partition}:iam::{account.id}:role/{role_name.strip('/')}",
        "RoleSessionName": SESSION_NAME,
        "DurationSeconds": 3600,
    }
    if external_id:
        params["ExternalId"] = external_id
    creds = session.client("sts").assume_role(**params)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )
