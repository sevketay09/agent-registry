import copy
from pathlib import Path

from agent_registry.gate import gate_passed, load_catalogs, run_gate

from .conftest import EVAL, MANIFEST

CATALOGS = load_catalogs(Path(__file__).resolve().parents[1] / "catalogs")


def test_full_pass():
    checks = run_gate(MANIFEST, EVAL, CATALOGS, conflicts=[])
    failed = [c for c in checks if not c.passed]
    assert not failed, failed
    assert len(checks) == 13


def test_unknown_tool_fails():
    checks = run_gate(dict(MANIFEST, tools=["claim_read", "ghost_tool"]), EVAL, CATALOGS)
    tool_check = next(c for c in checks if c.name == "tools")
    assert not tool_check.passed


def test_agent_without_tools_passes():
    checks = run_gate(dict(MANIFEST, tools=[], data_scopes=[]), EVAL, CATALOGS, conflicts=[])
    assert not [c for c in checks if not c.passed]


def test_scope_outside_team_fails():
    checks = run_gate(dict(MANIFEST, data_scopes=["claims:read", "salaries:read"]), EVAL, CATALOGS)
    assert not next(c for c in checks if c.name == "data_scopes").passed


def test_low_eval_rate_fails():
    bad = dict(EVAL, success_rate=0.80)
    checks = run_gate(MANIFEST, bad, CATALOGS)
    assert not next(c for c in checks if c.name == "eval").passed


def test_failed_must_pass_suite_fails():
    bad = dict(EVAL, suites={"regression-core": {"passed": False}})
    checks = run_gate(MANIFEST, bad, CATALOGS)
    assert not next(c for c in checks if c.name == "eval").passed


def test_scope_conflict_with_other_team_fails():
    conflicts = [{"name": "other-agent", "owner_team": "platform", "scopes": ["claims:read"]}]
    checks = run_gate(MANIFEST, EVAL, CATALOGS, conflicts=conflicts)
    assert not next(c for c in checks if c.name == "scope_conflict").passed


def test_same_team_overlap_is_not_conflict():
    conflicts = [{"name": "sibling", "owner_team": "hasar-operasyon", "scopes": ["claims:read"]}]
    checks = run_gate(MANIFEST, EVAL, CATALOGS, conflicts=conflicts)
    assert next(c for c in checks if c.name == "scope_conflict").passed


def test_missing_eval_fails_gate():
    checks = run_gate(MANIFEST, None, CATALOGS)
    assert not gate_passed(checks)


def test_unverifiable_conflict_check_fails_closed():
    checks = run_gate(MANIFEST, EVAL, CATALOGS, conflicts=[], conflict_error="db down")
    conflict = next(c for c in checks if c.name == "scope_conflict")

    assert not conflict.passed
    assert "db down" in conflict.detail
    assert len(checks) == 13


def test_allowed_callers_must_be_registered():
    checks = run_gate(
        dict(MANIFEST, allowed_callers=["claim-workflow", "ghost-system"]),
        EVAL,
        CATALOGS,
        conflicts=[],
    )
    callers = next(c for c in checks if c.name == "callers")
    assert not callers.passed
    assert "ghost-system" in callers.detail


def test_registered_allowed_callers_pass():
    checks = run_gate(
        dict(MANIFEST, allowed_callers=["claim-workflow"]), EVAL, CATALOGS, conflicts=[]
    )
    callers = next(c for c in checks if c.name == "callers")
    assert callers.passed
    assert "1 callers registered" in callers.detail


def test_without_allowed_callers_the_gate_says_so_instead_of_claiming_a_restriction():
    checks = run_gate(MANIFEST, EVAL, CATALOGS, conflicts=[])
    callers = next(c for c in checks if c.name == "callers")
    assert callers.passed
    assert callers.detail == "no allowed_callers declared"


def _models_check(manifest, catalogs=None):
    checks = run_gate(manifest, EVAL, catalogs or CATALOGS, conflicts=[])
    return next(c for c in checks if c.name == "models")


def test_a_rolling_model_is_refused():
    catalogs = copy.deepcopy(CATALOGS)
    for model in catalogs["models"]["models"]:
        if model["name"] == "small-classifier":
            model["rolling"] = True
    check = _models_check(MANIFEST, catalogs)
    assert not check.passed
    assert "rolling model" in check.detail


def test_a_model_without_a_pinned_version_is_refused():
    catalogs = copy.deepcopy(CATALOGS)
    for model in catalogs["models"]["models"]:
        if model["name"] == "small-classifier":
            model.pop("version")
    check = _models_check(MANIFEST, catalogs)
    assert not check.passed
    assert "pinned" in check.detail


def test_a_cloud_model_needs_cloud_allowed():
    manifest = {k: v for k, v in MANIFEST.items() if k != "cloud_allowed"}
    check = _models_check(manifest)
    assert not check.passed
    assert "cloud model without cloud_allowed" in check.detail


def test_a_cloud_model_with_permission_passes():
    check = _models_check(MANIFEST)
    assert check.passed
    assert check.detail == "all models registered and pinned"
