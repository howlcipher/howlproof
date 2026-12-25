"""A damaged ledger is named and refused when it is opened, not found halfway through a run."""

import json
from pathlib import Path
from typing import Any

import pytest

from howlproof.cli import main
from howlproof.ledger import LEDGER_SCHEMA, Ledger, LedgerError

ROOT = Path(__file__).resolve().parents[1]


def _write_ledger(root: Path, artifacts: dict[str, Any]) -> None:
    document = {"schema": LEDGER_SCHEMA, "artifacts": artifacts}
    (root / "ledger.json").write_text(json.dumps(document), encoding="utf-8")


@pytest.mark.parametrize(
    "record",
    [
        [],
        "text",
        {"findings": []},
        {"findings": {"f": "text"}},
        {"findings": {"f": None}},
        {"findings": {"f": {"id": "HP-SEC-\udcff"}}},
        {"findings": {"\udcff": {"id": "HP-SEC-0001"}}},
        {"findings": {"f": {"history": [{"note": "\ud800"}]}}},
    ],
)
def test_damaged_artifact_is_refused_by_name(tmp_path, record):
    _write_ledger(tmp_path, {"fixture": record})

    with pytest.raises(LedgerError, match="'fixture'") as raised:
        Ledger.open(tmp_path)

    message = str(raised.value)
    assert "\n" not in message
    message.encode("utf-8")


@pytest.mark.parametrize(
    "counters", [[1], {"SEC": "x"}, {"SEC": 1.5}, {"SEC": True}, {"SEC": None}, None, "text"]
)
def test_counters_of_the_wrong_kind_are_refused(tmp_path, counters):
    _write_ledger(tmp_path, {"fixture": {"counters": counters, "findings": {}}})

    with pytest.raises(LedgerError, match="'fixture'.*counters"):
        Ledger.open(tmp_path)


def test_evaluate_refuses_bad_counters_without_a_traceback(tmp_path, capsys):
    proof = tmp_path / "proof"
    proof.mkdir()
    _write_ledger(proof, {"fixture": {"counters": [1], "findings": {}}})
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    (artifact / "a.txt").write_text("x", encoding="utf-8")

    assert main(["evaluate", str(artifact), "--evidence-root", str(proof)]) == 2
    assert "counters" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("finding", "field"),
    [
        ({}, "id"),
        ({"id": 1}, "id"),
        ({"id": None}, "id"),
        ({"id": "a", "state": 1}, "state"),
        ({"id": "a", "severity": None}, "severity"),
        ({"id": "a", "adversary": []}, "adversary"),
        ({"id": "a", "first_seen_run": 1}, "first_seen_run"),
        ({"id": "a", "last_seen_run": {}}, "last_seen_run"),
        ({"id": "a", "first_seen_commit": False}, "first_seen_commit"),
        ({"id": "a", "history": {}}, "history"),
        ({"id": "a", "history": ["text"]}, "history"),
        ({"id": "a", "history": None}, "history"),
    ],
)
def test_finding_field_of_the_wrong_kind_is_refused(tmp_path, finding, field):
    _write_ledger(tmp_path, {"fixture": {"findings": {"ok": {"id": "b"}, "f": finding}}})

    with pytest.raises(LedgerError, match=f"'fixture'.*{field}"):
        Ledger.open(tmp_path)


@pytest.mark.parametrize("name", ["howlboard", "self"])
def test_committed_dogfood_ledger_still_loads(name):
    assert Ledger.open(ROOT / "dogfood" / name).entries()


def test_unencodable_artifact_name_is_refused_with_a_printable_message(tmp_path):
    _write_ledger(tmp_path, {"bad-\udcff": {"findings": {}}})

    with pytest.raises(LedgerError, match="bad-") as raised:
        Ledger.open(tmp_path)

    str(raised.value).encode("utf-8")


@pytest.mark.parametrize("extra", [{"note": "\udcff"}, {"\udcff": 1}, {"a": [{"b": "\ud800"}]}])
def test_unencodable_text_outside_the_artifacts_is_refused(tmp_path, extra):
    document = {"schema": LEDGER_SCHEMA, "artifacts": {}, **extra}
    (tmp_path / "ledger.json").write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(LedgerError, match="ledger holds text"):
        Ledger.open(tmp_path)


def test_too_deeply_nested_ledger_is_refused(tmp_path):
    (tmp_path / "ledger.json").write_text("[" * 200_000, encoding="utf-8")

    with pytest.raises(LedgerError, match="not readable JSON"):
        Ledger.open(tmp_path)


@pytest.mark.parametrize(
    "artifacts",
    [{}, {"x": {}}, {"x": {"counters": {}, "findings": {"f": {"id": "HP-SEC-0001 é"}}}}],
)
def test_valid_ledger_loads_unchanged(tmp_path, artifacts):
    _write_ledger(tmp_path, artifacts)

    assert Ledger.open(tmp_path).data["artifacts"] == artifacts


@pytest.mark.parametrize("name", ["howlboard", "self"])
def test_committed_ledger_loads_unchanged(name):
    root = ROOT / "dogfood" / name
    stored = json.loads((root / "ledger.json").read_text(encoding="utf-8"))

    assert Ledger.open(root).data == stored
