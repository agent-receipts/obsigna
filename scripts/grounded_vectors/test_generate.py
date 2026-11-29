"""Unit tests for the grounded-tier corpus generator.

These check what the generator produces, independently of the committed JSON:
the shape of every case (so the three SDK harnesses can rely on it), that
missing grant fields are omitted rather than written as null, that the
schema_valid flag matches SCHEMA_INVALID, that output is deterministic, and the
--check / --output command line. Whether the committed corpus is up to date is
checked separately by cross-sdk-tests (TestGroundedCorpusUpToDate).

Run with:
    python3 -m pytest scripts/grounded_vectors/test_generate.py
    python3 scripts/grounded_vectors/test_generate.py   # quick self-check
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))

import generate  # noqa: E402

SCRIPT = Path(__file__).with_name("generate.py")
OUTCOMES = {
    None,
    "UNGROUNDED_PRINCIPAL",
    "PRINCIPAL_GRANT_MISMATCH",
    "GRANT_NOT_VALID_AT_ACTION_TIME",
    "GRANT_VALIDITY_UNRESOLVED",
    "GRANT_SCOPE_EXCEEDED",
}
WARNINGS = ["GRANTED_AT_DISAGREES", "EXPIRES_AT_DISAGREES"]
GRANT_FIELDS = {"subject", "scopes", "valid_from", "expires_at", "revocation", "revoked_at", "issuer"}


def _doc() -> dict:
    return json.loads(generate.render())


def _case(name: str) -> dict:
    return next(c for c in _doc()["cases"] if c["name"] == name)


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestShape:
    def test_render_is_deterministic_json_with_trailing_newline(self) -> None:
        first, second = generate.render(), generate.render()
        assert first == second
        assert first.endswith("\n")
        json.loads(first)

    def test_case_names_are_unique(self) -> None:
        names = [c["name"] for c in _doc()["cases"]]
        assert len(names) == len(set(names))

    def test_every_case_has_the_documented_keys(self) -> None:
        for c in _doc()["cases"]:
            assert set(c) <= {"name", "spec", "clock_skew_ms", "receipt", "resolver", "expected", "schema_valid"}, c["name"]
            assert isinstance(c["clock_skew_ms"], int), c["name"]
            assert set(c["receipt"]) == {"risk_level", "principal_id", "action_timestamp", "authorization"}, c["name"]
            assert len(c["resolver"]) == 1, c["name"]
            assert set(c["resolver"]) <= {"grant", "error"}, c["name"]

    def test_expected_is_one_of_the_three_forms(self) -> None:
        for c in _doc()["cases"]:
            e = c["expected"]
            if e.get("config_error"):
                assert e == {"config_error": True}, c["name"]
            elif not e["checked"]:
                assert e == {"checked": False}, c["name"]
            else:
                assert set(e) == {"checked", "outcome", "warnings"}, c["name"]
                assert e["outcome"] in OUTCOMES, c["name"]
                assert e["warnings"] == [w for w in WARNINGS if w in e["warnings"]], c["name"]

    def test_grant_fields_are_known_and_never_null(self) -> None:
        for c in _doc()["cases"]:
            grant = c["resolver"].get("grant")
            if grant is None:
                continue
            assert set(grant) <= GRANT_FIELDS, c["name"]
            assert None not in grant.values(), c["name"]

    def test_format_block_documents_every_case_key(self) -> None:
        doc = _doc()
        for key in ("clock_skew_ms", "receipt", "resolver", "expected", "schema_valid"):
            assert key in doc["format"], key


class TestCaseConstruction:
    def test_drop_omits_the_grant_field(self) -> None:
        assert "subject" not in _case("malformed_missing_subject")["resolver"]["grant"]

    def test_drop_auth_omits_the_authorization_field(self) -> None:
        auth = _case("no_warn_receipt_omits_expires_at")["receipt"]["authorization"]
        assert "expires_at" not in auth
        assert "granted_at" in auth

    def test_error_case_has_no_grant(self) -> None:
        assert _case("resolution_error")["resolver"] == {"error": "grant not found"}

    def test_absent_authorization_is_null(self) -> None:
        assert _case("authorization_absent")["receipt"]["authorization"] is None

    def test_defaults_are_not_shared_between_cases(self) -> None:
        # A case that overrides authorization must not leak into the defaults.
        assert _case("scope_exceeded")["receipt"]["authorization"]["scopes"] == ["files:read", "files:delete"]
        assert _case("grounded_high")["receipt"]["authorization"]["scopes"] == ["files:read"]


class TestSchemaValidFlag:
    def test_flag_matches_schema_invalid(self) -> None:
        flagged = {c["name"] for c in _doc()["cases"] if "schema_valid" in c}
        assert flagged == generate.SCHEMA_INVALID

    def test_flag_is_only_ever_false(self) -> None:
        for c in _doc()["cases"]:
            if "schema_valid" in c:
                assert c["schema_valid"] is False, c["name"]


class TestCommandLine:
    def test_write_then_check_passes(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "corpus.json"
            assert _run("--output", str(out)).returncode == 0
            assert out.read_text(encoding="utf-8") == generate.render()
            assert _run("--check", "--output", str(out)).returncode == 0

    def test_check_fails_on_a_stale_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "corpus.json"
            out.write_text(generate.render().replace("GRANT_SCOPE_EXCEEDED", "GRANT_NOT_VALID_AT_ACTION_TIME", 1), encoding="utf-8")
            result = _run("--check", "--output", str(out))
            assert result.returncode == 1
            assert "stale" in result.stderr

    def test_check_fails_on_a_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            assert _run("--check", "--output", str(Path(d) / "missing.json")).returncode == 1


def _run_all() -> int:
    failures = 0
    for suite_cls in (TestShape, TestCaseConstruction, TestSchemaValidFlag, TestCommandLine):
        suite = suite_cls()
        for name in sorted(dir(suite_cls)):
            if not name.startswith("test_"):
                continue
            try:
                getattr(suite, name)()
                print(f"ok   {suite_cls.__name__}.{name}")
            except AssertionError as exc:
                failures += 1
                print(f"FAIL {suite_cls.__name__}.{name}: {exc}")
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print(f"ERROR {suite_cls.__name__}.{name}: {type(exc).__name__}: {exc}")
    return failures


if __name__ == "__main__":
    sys.exit(1 if _run_all() else 0)
