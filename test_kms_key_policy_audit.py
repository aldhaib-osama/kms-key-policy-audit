import json
import os
import tempfile
import unittest

from kms_key_policy_audit import (
    account_of,
    analyze,
    has_condition,
    load_policy,
    principal_values,
    statement_actions,
)


def allow(sid, principal, action="kms:Decrypt", condition=None):
    statement = {"Sid": sid, "Effect": "Allow", "Principal": principal,
                 "Action": action, "Resource": "*"}
    if condition:
        statement["Condition"] = condition
    return statement


class ParsingTests(unittest.TestCase):
    def test_star_principal(self):
        self.assertEqual(principal_values({"Principal": "*"}), ["*"])

    def test_string_principal(self):
        self.assertEqual(principal_values({"Principal": "arn:aws:iam::1:root"}),
                         ["arn:aws:iam::1:root"])

    def test_dict_principal_flattens_lists(self):
        statement = {"Principal": {"AWS": ["a", "b"], "Service": "s3.amazonaws.com"}}
        self.assertEqual(principal_values(statement), ["a", "b", "s3.amazonaws.com"])

    def test_missing_principal(self):
        self.assertEqual(principal_values({}), [])

    def test_actions_lowercased(self):
        self.assertEqual(statement_actions({"Action": ["KMS:Decrypt"]}),
                         ["kms:decrypt"])

    def test_account_from_arn(self):
        self.assertEqual(account_of("arn:aws:iam::123456789012:role/x"),
                         "123456789012")

    def test_account_from_bare_id(self):
        self.assertEqual(account_of("123456789012"), "123456789012")

    def test_account_unknown(self):
        self.assertIsNone(account_of("s3.amazonaws.com"))

    def test_has_condition(self):
        self.assertFalse(has_condition({}))
        self.assertTrue(has_condition({"Condition": {"Bool": {"a": "b"}}}))


class AnalyzeTests(unittest.TestCase):
    def test_wildcard_principal_flagged_high(self):
        report = analyze([allow("Public", "*")])
        types = [(f["type"], f["severity"]) for f in report["findings"]]
        self.assertIn(("wildcard-principal", "high"), types)

    def test_wildcard_action_flagged(self):
        report = analyze([allow("Broad", {"AWS": "arn:aws:iam::123456789012:root"},
                                 action="kms:*")])
        self.assertIn("wildcard-action",
                      [f["type"] for f in report["findings"]])

    def test_scoped_wildcard_action_is_medium(self):
        statement = allow("Admin", {"AWS": "arn:aws:iam::123456789012:role/key-admin"},
                          action="kms:Create*")
        report = analyze([statement], account="123456789012")
        wild = [f for f in report["findings"] if f["type"] == "wildcard-action"]
        self.assertEqual(len(wild), 1)
        self.assertEqual(wild[0]["severity"], "medium")

    def test_full_wildcard_action_is_high(self):
        statement = allow("Open", "*", action="kms:*")
        report = analyze([statement])
        wild = [f for f in report["findings"] if f["type"] == "wildcard-action"]
        self.assertEqual(wild[0]["severity"], "high")

    def test_public_principal_with_condition_is_medium(self):
        statement = allow("Scoped", "*", action="kms:Decrypt",
                          condition={"StringEquals": {"kms:ViaService": "s3"}})
        report = analyze([statement])
        wild = [f for f in report["findings"] if f["type"] == "wildcard-principal"]
        self.assertEqual(wild[0]["severity"], "medium")

    def test_unconditional_public_grant(self):
        report = analyze([allow("Open", "*", action="kms:*")])
        self.assertIn("unconditional-public-grant",
                      [f["type"] for f in report["findings"]])

    def test_conditional_public_grant_not_flagged_as_unconditional(self):
        statement = allow("Scoped", "*", action="kms:Decrypt",
                          condition={"StringEquals": {"kms:ViaService": "s3"}})
        report = analyze([statement])
        self.assertNotIn("unconditional-public-grant",
                         [f["type"] for f in report["findings"]])

    def test_cross_account_medium_without_condition(self):
        statement = allow("Other", {"AWS": "arn:aws:iam::999999999999:root"})
        report = analyze([statement], account="123456789012")
        cross = [f for f in report["findings"]
                 if f["type"] == "cross-account-principal"]
        self.assertEqual(len(cross), 1)
        self.assertEqual(cross[0]["severity"], "medium")

    def test_cross_account_with_condition_is_low(self):
        statement = allow("Other", {"AWS": "arn:aws:iam::999999999999:root"},
                          condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}})
        report = analyze([statement], account="123456789012")
        cross = [f for f in report["findings"]
                 if f["type"] == "cross-account-principal"]
        self.assertEqual(cross[0]["severity"], "low")

    def test_own_account_root_grant_low(self):
        statement = allow("Own", {"AWS": "arn:aws:iam::123456789012:root"})
        report = analyze([statement], account="123456789012")
        root = [f for f in report["findings"]
                if f["type"] == "account-root-grant"]
        self.assertEqual(len(root), 1)
        self.assertEqual(root[0]["severity"], "low")

    def test_deny_statements_counted_not_analyzed(self):
        deny = {"Sid": "D", "Effect": "Deny", "Principal": "*", "Action": "kms:*"}
        report = analyze([deny, allow("Ok", {"AWS": "arn:aws:iam::123456789012:root"})])
        self.assertEqual(report["deny_statements"], 1)
        self.assertNotIn("wildcard-principal",
                         [f["type"] for f in report["findings"]])

    def test_clean_policy_has_no_high_findings(self):
        statement = allow("Normal", {"AWS": "arn:aws:iam::123456789012:role/app"},
                          action="kms:Decrypt")
        report = analyze([statement], account="123456789012")
        self.assertEqual([f for f in report["findings"]
                          if f["severity"] == "high"], [])


class FileTests(unittest.TestCase):
    def test_single_statement_object(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"Statement": allow("One", "*")}, handle)
            loaded = load_policy(path)
        self.assertEqual(len(loaded), 1)

    def test_missing_statement_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "policy.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"Statement": "nope"}, handle)
            with self.assertRaises(ValueError):
                load_policy(path)


if __name__ == "__main__":
    unittest.main()
