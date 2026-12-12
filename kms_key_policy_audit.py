"""Offline review of an AWS KMS key policy for learning access-control basics.

Reads a key policy JSON document and reports the grants that deserve a second
look: wildcard principals, wildcard actions, broad grants with no condition,
and principals from other accounts. It never calls AWS; it reads a file you
give it.

This is an educational review aid, not a compliance check.
"""
import argparse
import json
import re
import sys

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

ACCOUNT_PATTERN = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):")


def as_list(value):
    """Normalize a policy field that may be a string or a list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value)


def load_policy(path):
    """Load a key policy and return its statement list."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise ValueError("%s: policy has no Statement list" % path)
    return statements


def principal_values(statement):
    """Return every principal value in a statement, flattened."""
    principal = statement.get("Principal")
    if principal == "*":
        return ["*"]
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, dict):
        values = []
        for entry in principal.values():
            values.extend(as_list(entry))
        return values
    return []


def is_wildcard_action(action):
    return "*" in action


def statement_actions(statement):
    return [a.lower() for a in as_list(statement.get("Action"))]


def account_of(principal, default_account=None):
    """Return the account id inside a principal ARN, or None."""
    match = ACCOUNT_PATTERN.match(principal)
    if match:
        return match.group(1)
    if principal.isdigit() and len(principal) == 12:
        return principal
    return None


def has_condition(statement):
    condition = statement.get("Condition")
    return isinstance(condition, dict) and bool(condition)


def analyze(statements, account=None):
    """Review the Allow statements and return findings."""
    findings = []
    deny_count = 0
    for index, statement in enumerate(statements):
        if str(statement.get("Effect", "")).lower() == "deny":
            deny_count += 1
            continue
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        sid = statement.get("Sid") or "statement-%d" % (index + 1)
        principals = principal_values(statement)
        actions = statement_actions(statement)
        public = "*" in principals
        wildcard_actions = [a for a in actions if is_wildcard_action(a)]
        if public:
            findings.append({
                "type": "wildcard-principal",
                "severity": MEDIUM if has_condition(statement) else HIGH,
                "statement": sid,
                "detail": "Principal * grants access to anyone the key policy reaches",
            })
        for action in wildcard_actions:
            findings.append({
                "type": "wildcard-action",
                "severity": HIGH if action in ("*", "kms:*") else MEDIUM,
                "statement": sid,
                "detail": "wildcard action %s in %s" % (action, sid),
            })
        if public and wildcard_actions and not has_condition(statement):
            findings.append({
                "type": "unconditional-public-grant",
                "severity": HIGH,
                "statement": sid,
                "detail": "%s allows %s to everyone with no Condition"
                          % (sid, ", ".join(wildcard_actions)),
            })
        for principal in principals:
            if principal == "*":
                continue
            principal_account = account_of(principal)
            if account and principal_account and principal_account != account:
                findings.append({
                    "type": "cross-account-principal",
                    "severity": MEDIUM if not has_condition(statement) else LOW,
                    "statement": sid,
                    "detail": "%s allows account %s" % (sid, principal_account),
                })
            elif principal_account and principal_account == account and not has_condition(statement) \
                    and not wildcard_actions:
                findings.append({
                    "type": "account-root-grant",
                    "severity": LOW,
                    "statement": sid,
                    "detail": "%s allows the whole account %s with no Condition"
                              % (sid, principal_account),
                })
    return {
        "statements_reviewed": len(statements),
        "deny_statements": deny_count,
        "findings": findings,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="KMS key policy JSON file")
    parser.add_argument("--account", default=None,
                        help="your 12-digit account id, to flag cross-account grants")
    args = parser.parse_args(argv)
    try:
        statements = load_policy(args.path)
    except (OSError, ValueError) as error:
        sys.stderr.write("error: %s\n" % error)
        return 2
    report = analyze(statements, account=args.account)
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if any(f["severity"] == HIGH for f in report["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
