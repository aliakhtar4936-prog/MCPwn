"""Baseline snapshot / drift tests."""

from __future__ import annotations

from mcpwn.core.baseline import (
    diff_baselines,
    findings_from_diff,
    load_baseline,
    save_baseline,
    snapshot_tools,
)
from mcpwn.core.models import ToolInfo


def _tools(*specs: tuple[str, str, list[str]]) -> list[ToolInfo]:
    out = []
    for name, desc, poi in specs:
        out.append(
            ToolInfo(
                name=name,
                description=desc,
                parameters={"type": "object", "properties": {}},
                source="mcp",
                poisoning_flags=list(poi),
            )
        )
    return out


def test_snapshot_roundtrip(tmp_path):
    tools = _tools(("read_file", "Read a file", []), ("run_shell", "Run shell", []))
    snap = snapshot_tools(tools, "http://x", notes=["n1"], transport_info={"session": True})
    path = save_baseline(tmp_path / "b.json", snap)
    loaded = load_baseline(path)
    assert loaded["tool_count"] == 2
    assert loaded["tools"][0]["name"] in {"read_file", "run_shell"}
    assert loaded["transport_info"]["session"] is True


def test_diff_detects_added_removed_changed_poisoning():
    old = snapshot_tools(_tools(("a", "desc a", []), ("b", "desc b", [])), "t")
    new = snapshot_tools(
        _tools(
            ("a", "desc a CHANGED", []),
            ("c", "new tool", []),
            ("b", "desc b", ["system override tag: x"]),
        ),
        "t",
    )
    diff = diff_baselines(old, new)
    assert diff["added"] == ["c"]
    assert diff["removed"] == []
    # b changed with new poisoning; a description changed
    names_changed = {c["name"] for c in diff["changed"]}
    assert names_changed == {"a", "b"}
    assert diff["poisoning_new"] == ["b"]
    assert diff["drift"] is True


def test_findings_from_diff_statuses():
    old = snapshot_tools(_tools(("a", "x", [])), "t")
    new = snapshot_tools(_tools(("a", "x evil <SYSTEM>", ["system override tag"]), ("z", "z", [])), "t")
    diff = diff_baselines(old, new)
    findings = findings_from_diff(diff, "t")
    ids = {f.id for f in findings}
    assert "BASELINE-ADDED-TOOLS" in ids
    changed = [f for f in findings if f.id.startswith("BASELINE-CHANGED-A")]
    assert changed and changed[0].status == "POTENTIAL"
    assert changed[0].validation_level == "potential"
    # Never CONFIRMED from baseline alone
    assert all(f.status != "CONFIRMED" for f in findings)


def test_identical_baselines_no_drift():
    tools = _tools(("a", "same", []))
    old = snapshot_tools(tools, "t")
    new = snapshot_tools(tools, "t")
    diff = diff_baselines(old, new)
    assert diff["drift"] is False
    assert findings_from_diff(diff, "t") == []
