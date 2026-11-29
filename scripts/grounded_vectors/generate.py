"""Generate the grounded-tier corpus, cross-sdk-tests/grounded_tier_vectors.json.

The corpus pins spec v0.7.0 §7.9 (ADR-0041): each case is one receipt, a fixed
resolver answer and the expected outcome and warnings. The Go, TypeScript and
Python SDKs all run it, which makes it the verifier-agreement gate of ADR-0041
D8. Edit the cases here, not in the JSON.

Run from the repo root:

    python3 scripts/grounded_vectors/generate.py          # rewrite the corpus
    python3 scripts/grounded_vectors/generate.py --check  # fail if it is stale

cross-sdk-tests runs --check, so a hand edit to the JSON fails CI.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path

CORPUS = Path(__file__).resolve().parents[2] / "cross-sdk-tests" / "grounded_tier_vectors.json"

VF = "2026-03-01T12:00:00Z"
EXP = "2026-03-01T13:00:00Z"
T = "2026-03-01T12:30:00Z"

GRANT = {
    "subject": "did:user:alice",
    "scopes": ["files:read", "files:write"],
    "valid_from": VF,
    "expires_at": EXP,
    "revocation": "not_revoked",
    "issuer": "https://auth.example.com",
}
AUTH = {"scopes": ["files:read"], "granted_at": VF, "expires_at": EXP, "grant_ref": "grant-1"}
RECEIPT = {"risk_level": "high", "principal_id": "did:user:alice", "action_timestamp": T, "authorization": AUTH}

cases: list[dict] = []


def case(name, spec, *, receipt=None, grant=None, drop=(), error=None, skew=0, outcome=None,
         warnings=(), checked=True, config_error=False, auth=None, drop_auth=()):
    r = copy.deepcopy(RECEIPT)
    if receipt:
        r.update(receipt)
    if auth is not None or drop_auth:
        a = copy.deepcopy(AUTH)
        a.update(auth or {})
        for k in drop_auth:
            a.pop(k, None)
        r["authorization"] = a
    g = copy.deepcopy(GRANT)
    if grant:
        g.update(grant)
    for k in drop:
        g.pop(k, None)
    c = {"name": name, "spec": spec, "clock_skew_ms": skew, "receipt": r}
    c["resolver"] = {"error": error} if error else {"grant": g}
    if config_error:
        c["expected"] = {"config_error": True}
    elif not checked:
        c["expected"] = {"checked": False}
    else:
        c["expected"] = {"checked": True, "outcome": outcome, "warnings": list(warnings)}
    cases.append(c)


NV, UNR, SCOPE = "GRANT_NOT_VALID_AT_ACTION_TIME", "GRANT_VALIDITY_UNRESOLVED", "GRANT_SCOPE_EXCEEDED"
UNG, MIS = "UNGROUNDED_PRINCIPAL", "PRINCIPAL_GRANT_MISMATCH"

# Applicability and the ADR-0038 steps.
case("low_risk_not_checked", "§7.9.5", receipt={"risk_level": "low"}, checked=False)
case("medium_risk_not_checked", "§7.9.5", receipt={"risk_level": "medium"}, checked=False)
case("grounded_high", "§7.9.2", outcome=None)
case("grounded_critical", "§7.9.2", receipt={"risk_level": "critical"}, outcome=None)
case("authorization_absent", "§7.9.2 step 1", receipt={"authorization": None}, outcome=UNG)
case("grant_ref_empty", "§7.9.2 step 1", auth={"grant_ref": ""}, outcome=UNG)
case("grant_ref_absent", "§7.9.2 step 1", drop_auth=("grant_ref",), outcome=UNG)
case("resolution_error", "§7.9.2 step 2", error="grant not found", outcome=UNG)
case("subject_mismatch", "§7.9.2 step 3", grant={"subject": "did:user:bob"}, outcome=MIS)

# Malformed grants (§7.9.1) are resolution failures.
case("malformed_missing_subject", "§7.9.1", drop=("subject",), outcome=UNG)
case("malformed_missing_scopes", "§7.9.1", drop=("scopes",), outcome=UNG)
case("malformed_empty_scopes", "§7.9.1", grant={"scopes": []}, outcome=UNG)
case("malformed_missing_valid_from", "§7.9.1", drop=("valid_from",), outcome=UNG)
case("malformed_missing_revocation", "§7.9.1", drop=("revocation",), outcome=UNG)
case("malformed_unknown_revocation_value", "§7.9.1", grant={"revocation": "maybe"}, outcome=UNG)
case("malformed_missing_issuer", "§7.9.1", drop=("issuer",), outcome=UNG)
case("malformed_expires_equal_valid_from", "§7.9.1", grant={"expires_at": VF}, outcome=UNG)
case("malformed_expires_before_valid_from", "§7.9.1", grant={"expires_at": "2026-03-01T11:00:00Z"}, outcome=UNG)
case("malformed_expires_equal_after_floor", "§7.9.1, §7.9 time comparison",
     grant={"valid_from": "2026-03-01T12:00:00.000400Z", "expires_at": "2026-03-01T12:00:00.000600Z"},
     auth={"granted_at": "2026-03-01T12:00:00.000400Z"}, outcome=UNG)
case("malformed_revoked_at_without_revoked", "§7.9.1", grant={"revoked_at": "2026-03-01T12:45:00Z"}, outcome=UNG)
case("malformed_checked_before_subject", "§7.9.2 order", grant={"subject": "did:user:bob", "scopes": []}, outcome=UNG)

# Validity window, δ = 0 (§7.9.3).
case("at_valid_from", "§7.9.3", receipt={"action_timestamp": VF}, outcome=None)
case("before_valid_from", "§7.9.3 case 1", receipt={"action_timestamp": "2026-03-01T11:59:59.999Z"}, outcome=NV)
case("just_before_expiry", "§7.9.3", receipt={"action_timestamp": "2026-03-01T12:59:59.999Z"}, outcome=None)
case("at_expiry", "§7.9.3 case 1", receipt={"action_timestamp": EXP}, outcome=NV)
case("after_expiry", "§7.9.3 case 1", receipt={"action_timestamp": "2026-03-01T14:00:00Z"}, outcome=NV)
case("no_expiry_unbounded", "§7.9.3", grant={"expires_at": None}, drop=("expires_at",),
     receipt={"action_timestamp": "2030-01-01T00:00:00Z"}, drop_auth=("expires_at",), outcome=None)
case("revoked_after_action", "§7.9.3 case 3",
     grant={"revocation": "revoked", "revoked_at": "2026-03-01T12:45:00Z"}, outcome=None)
case("revoked_at_action_time", "§7.9.3 case 1",
     grant={"revocation": "revoked", "revoked_at": T}, outcome=NV)
case("revoked_before_action", "§7.9.3 case 1",
     grant={"revocation": "revoked", "revoked_at": "2026-03-01T12:15:00Z"}, outcome=NV)
case("revoked_without_time", "§7.9.3 case 3", grant={"revocation": "revoked"}, outcome=UNR)
case("revocation_unknown_inside_window", "§7.9.3 case 3", grant={"revocation": "unknown"}, outcome=UNR)
case("revocation_unknown_before_valid_from", "§7.9.3 case 1", grant={"revocation": "unknown"},
     receipt={"action_timestamp": "2026-03-01T11:00:00Z"}, outcome=NV)
case("revocation_unknown_after_expiry", "§7.9.3 case 1", grant={"revocation": "unknown"},
     receipt={"action_timestamp": "2026-03-01T14:00:00Z"}, outcome=NV)
case("revoked_before_valid_from_empty_window", "§7.9.1, §7.9.3",
     grant={"revocation": "revoked", "revoked_at": "2026-03-01T11:00:00Z"}, outcome=NV)

# Validity window, δ > 0.
case("skew_inside_window", "§7.9.3", skew=1000, outcome=None)
case("skew_just_after_valid_from", "§7.9.3 case 2", skew=1000,
     receipt={"action_timestamp": "2026-03-01T12:00:00.500Z"}, outcome=UNR)
case("skew_t_plus_delta_equals_valid_from", "§7.9.3 case 2", skew=1000,
     receipt={"action_timestamp": "2026-03-01T11:59:59Z"}, outcome=UNR)
case("skew_t_minus_delta_equals_expiry", "§7.9.3 case 1", skew=1000,
     receipt={"action_timestamp": "2026-03-01T13:00:01Z"}, outcome=NV)
case("skew_just_before_expiry", "§7.9.3 case 2", skew=1000,
     receipt={"action_timestamp": "2026-03-01T12:59:59.500Z"}, outcome=UNR)
case("skew_window_shorter_than_two_delta", "§7.9.3 case 2", skew=1000,
     grant={"expires_at": "2026-03-01T12:00:01.500Z"},
     auth={"expires_at": "2026-03-01T12:00:01.500Z"},
     receipt={"action_timestamp": "2026-03-01T12:00:00.750Z"}, outcome=UNR)
case("negative_skew_is_config_error", "§7.9.3", skew=-1, config_error=True)

# Time comparison: UTC, floored to the millisecond.
case("offset_action_time_at_expiry", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T14:00:00+01:00"}, outcome=NV)
case("offset_action_time_inside", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T07:30:00-05:00"}, outcome=None)
case("sub_millisecond_floored_before_expiry", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T12:59:59.999999Z"}, outcome=None)
case("sub_millisecond_floored_at_valid_from", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T12:00:00.000999Z"}, outcome=None)

# Scope containment (§7.9.2 step 5).
case("scope_exceeded", "§7.9.2 step 5", auth={"scopes": ["files:read", "files:delete"]}, outcome=SCOPE)
case("scope_no_hierarchy", "§7.9.2 step 5", grant={"scopes": ["files:*"]}, outcome=SCOPE)
case("scope_all_granted", "§7.9.2 step 5", auth={"scopes": ["files:write", "files:read"]}, outcome=None)

# Order (§7.9.2).
case("subject_mismatch_before_validity", "§7.9.2 order", grant={"subject": "did:user:bob"},
     receipt={"action_timestamp": "2026-03-01T14:00:00Z"}, outcome=MIS)
case("validity_before_scope", "§7.9.2 order", auth={"scopes": ["files:delete"]},
     receipt={"action_timestamp": "2026-03-01T14:00:00Z"}, outcome=NV)

# Warnings (§7.9.4).
case("warn_granted_at_disagrees", "§7.9.4", auth={"granted_at": "2026-03-01T11:00:00Z"},
     outcome=None, warnings=["GRANTED_AT_DISAGREES"])
case("warn_expires_at_disagrees", "§7.9.4", auth={"expires_at": "2026-03-01T14:00:00Z"},
     outcome=None, warnings=["EXPIRES_AT_DISAGREES"])
case("warn_expires_at_stated_grant_has_none", "§7.9.4", drop=("expires_at",),
     outcome=None, warnings=["EXPIRES_AT_DISAGREES"])
case("no_warn_receipt_omits_expires_at", "§7.9.4", drop_auth=("expires_at",), outcome=None)
case("no_warn_equal_after_floor", "§7.9.4", auth={"granted_at": "2026-03-01T12:00:00.000999Z"}, outcome=None)
case("warn_both_fields", "§7.9.4",
     auth={"granted_at": "2026-03-01T11:00:00Z", "expires_at": "2026-03-01T14:00:00Z"},
     outcome=None, warnings=["GRANTED_AT_DISAGREES", "EXPIRES_AT_DISAGREES"])
case("warn_with_failed_outcome", "§7.9.4", grant={"subject": "did:user:bob"},
     auth={"granted_at": "2026-03-01T11:00:00Z"}, outcome=MIS, warnings=["GRANTED_AT_DISAGREES"])
case("no_warn_when_resolution_fails", "§7.9.4", error="unreachable",
     auth={"granted_at": "2026-03-01T11:00:00Z"}, outcome=UNG)

# Reading receipt times (§7.9 time comparison).
case("action_time_lowercase_t_and_z", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01t12:30:00z"}, outcome=None)
case("action_time_without_offset", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T12:30:00"}, outcome=UNR)
case("action_time_date_only", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01"}, outcome=UNR)
case("action_time_space_separator", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01 12:30:00Z"}, outcome=UNR)
case("action_time_no_seconds", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T12:30Z"}, outcome=UNR)
case("action_time_offset_without_colon", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T13:30:00+0100"}, outcome=UNR)
case("action_time_offset_hours_only", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T13:30:00+01"}, outcome=UNR)
case("action_time_comma_fraction", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T12:30:00,5Z"}, outcome=UNR)
case("action_time_basic_format", "§7.9 time comparison",
     receipt={"action_timestamp": "20260301T123000Z"}, outcome=UNR)
case("action_time_impossible_date", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-02-30T12:30:00Z"}, outcome=UNR)
case("action_time_hour_24", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T24:00:00Z"}, outcome=UNR)
case("action_time_leap_second", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T12:29:60Z"}, outcome=UNR)
case("action_time_leap_day", "§7.9 time comparison",
     grant={"valid_from": "2028-02-29T00:00:00Z", "expires_at": "2028-03-01T00:00:00Z"},
     auth={"granted_at": "2028-02-29T00:00:00Z", "expires_at": "2028-03-01T00:00:00Z"},
     receipt={"action_timestamp": "2028-02-29T12:00:00Z"}, outcome=None)
case("action_time_long_fraction_floored", "§7.9 time comparison",
     receipt={"action_timestamp": "2026-03-01T12:59:59.9999999999Z"}, outcome=None)
case("warnings_kept_when_action_time_unreadable", "§7.9.2 step 4, §7.9.4",
     receipt={"action_timestamp": "2026-03-01T12:30:00"}, auth={"granted_at": "2026-03-01T11:00:00Z"},
     outcome=UNR, warnings=["GRANTED_AT_DISAGREES"])
case("unreadable_granted_at_ignored", "§7.9.4",
     auth={"granted_at": "2026-03-01"}, outcome=None)
case("unreadable_expires_at_ignored", "§7.9.4",
     auth={"expires_at": "next tuesday"}, outcome=None)

# Window coverage the first corpus left implicit.
case("skew_spans_empty_window", "§7.9.3 case 1", skew=3600000,
     grant={"revocation": "revoked", "revoked_at": "2026-03-01T11:00:00Z"},
     receipt={"action_timestamp": "2026-03-01T11:30:00Z"}, outcome=NV)
case("end_is_expiry_when_revoked_later", "§7.9.3 case 1",
     grant={"revocation": "revoked", "revoked_at": "2026-03-01T14:00:00Z"},
     receipt={"action_timestamp": "2026-03-01T13:30:00Z"}, outcome=NV)
case("revoked_without_time_after_expiry", "§7.9.3 case 1", grant={"revocation": "revoked"},
     receipt={"action_timestamp": "2026-03-01T14:00:00Z"}, outcome=NV)
case("revoked_no_expiry_after_revocation", "§7.9.3 case 1", drop=("expires_at",),
     grant={"revocation": "revoked", "revoked_at": "2026-03-01T12:45:00Z"},
     receipt={"action_timestamp": "2026-03-01T12:50:00Z"}, drop_auth=("expires_at",), outcome=NV)
case("revoked_no_expiry_before_revocation", "§7.9.3 case 3", drop=("expires_at",),
     grant={"revocation": "revoked", "revoked_at": "2026-03-01T12:45:00Z"},
     drop_auth=("expires_at",), outcome=None)
case("skew_unknown_revocation_inside_window", "§7.9.3 case 3", skew=1000,
     grant={"revocation": "unknown"}, outcome=UNR)
case("receipt_scopes_empty", "§7.9.2 step 5", auth={"scopes": []}, outcome=None)

# Drop explicit None placeholders.
for c in cases:
    g = c["resolver"].get("grant")
    if g is not None:
        for k in [k for k, v in g.items() if v is None]:
            del g[k]

# Receipts that fail the receipt schema on purpose: §7.9 defines how a
# verifier treats them. cross-sdk-tests checks this list against the schema.
SCHEMA_INVALID = {
    "action_time_basic_format", "action_time_comma_fraction", "action_time_date_only",
    "action_time_hour_24", "action_time_impossible_date", "action_time_leap_second",
    "action_time_no_seconds", "action_time_offset_hours_only",
    "action_time_offset_without_colon", "action_time_space_separator",
    "action_time_without_offset", "receipt_scopes_empty",
    "unreadable_expires_at_ignored", "unreadable_granted_at_ignored",
    "warnings_kept_when_action_time_unreadable",
}
for c in cases:
    if c["name"] in SCHEMA_INVALID:
        c["schema_valid"] = False
assert SCHEMA_INVALID <= {c["name"] for c in cases}

names = [c["name"] for c in cases]
assert len(names) == len(set(names)), "duplicate case names"

doc = {
    "description": (
        "Grounded-principal tier corpus (spec v0.7.0 §7.9, ADR-0041). Each case is one receipt, "
        "the answer a fixed resolver gives for its grant_ref, and the expected result. All three "
        "SDKs run every case and must agree: this is the verifier-agreement gate of ADR-0041 D8."
    ),
    "format": {
        "clock_skew_ms": "The verifier's tolerance δ in milliseconds.",
        "receipt": (
            "Keys risk_level, principal_id, action_timestamp and authorization: the values of "
            "credentialSubject.action.risk_level, credentialSubject.principal.id, "
            "credentialSubject.action.timestamp and credentialSubject.authorization (null means "
            "absent) on an otherwise minimal, unsigned receipt."
        ),
        "resolver": (
            "Either {grant}: the resolved grant, fields as in §7.9.1 with times as RFC 3339 strings "
            "and missing fields omitted, or {error}: a resolution failure."
        ),
        "schema_valid": (
            "Present and false on cases whose receipt fails the receipt schema, with formats "
            "asserted (date-time per RFC 3339 §5.6), on purpose: unreadable times and empty "
            "authorization.scopes. §7.9 defines how a verifier treats them. Absent on every other "
            "case. A verifier that schema-validates first will reject these before the grounded "
            "tier runs."
        ),
        "receipt_times": (
            "Receipt times are read as RFC 3339 date-times (T/t, Z/z or a numeric offset with "
            "minutes, optional fraction, no leap second). An unreadable action.timestamp gives "
            "GRANT_VALIDITY_UNRESOLVED; an unreadable granted_at or expires_at raises no warning."
        ),
        "expected": (
            "{config_error: true} when the options are invalid; {checked: false} when the receipt is "
            "outside the tier; otherwise {checked: true, outcome, warnings}, where outcome null means "
            "grounded and warnings are codes in order: GRANTED_AT_DISAGREES, EXPIRES_AT_DISAGREES."
        ),
    },
    "cases": cases,
}


def render() -> str:
    """The corpus as it should be committed."""
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the committed corpus is stale")
    parser.add_argument("--output", type=Path, default=CORPUS, help="corpus path (default: %(default)s)")
    args = parser.parse_args()

    want = render()
    if args.check:
        have = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        if have != want:
            print(
                f"{args.output} is stale: run python3 scripts/grounded_vectors/generate.py",
                file=sys.stderr,
            )
            return 1
        print(f"{args.output}: up to date ({len(cases)} cases)")
        return 0
    args.output.write_text(want, encoding="utf-8")
    print(f"wrote {args.output} ({len(cases)} cases)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
