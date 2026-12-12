# kms-key-policy-audit

Offline review of an AWS KMS key policy, for learning how key access actually works.

You give it a key policy JSON document. It reports the grants that deserve a second look: wildcard principals, wildcard actions, public grants with no condition, principals from other accounts, and whole-account grants.

## What it is

- An offline educational reviewer. It reads one JSON file and prints findings.
- A reminder of the thing most people miss: in KMS the key policy is the access boundary. An IAM policy that says `kms:Decrypt` gets you nothing if the key policy does not also allow it.

## What it is NOT

- Not a compliance check or a security certification. It does not know your key's purpose, its aliases, grants, or how the key is used.
- Not a full policy engine. It does not evaluate conditions, `NotPrincipal`, grants, or multi-account key sharing patterns.
- It never calls AWS; it reads a file you give it.

## Usage

```
python kms_key_policy_audit.py key-policy-sample.json --account 123456789012
```

`--account` is optional: pass your 12-digit account id and cross-account principals get flagged. `key-policy-sample.json` is fictional and intentionally bad so you can see every finding type. Exit code is 1 when any high-severity finding exists, 0 otherwise.

## Output

```json
{
  "statements_reviewed": 6,
  "deny_statements": 1,
  "findings": [
    {"type": "wildcard-principal", "severity": "high",
     "statement": "OpenForEveryone", "detail": "..."}
  ]
}
```

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahab's own review notes.]
