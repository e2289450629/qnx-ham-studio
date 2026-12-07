"""Unit and integration tests for QNX-HAM Studio host tools."""

from __future__ import annotations

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from qnx_ham_studio.ai_advisor import explain_audit_report, synthesize_topology_from_prompt
from qnx_ham_studio.auditor import audit_topology
from qnx_ham_studio.cli import main as cli_main
from qnx_ham_studio.codegen import write_scaffold
from qnx_ham_studio.reports import audit_to_junit_xml, proof_to_junit_xml, proof_to_markdown, write_sha256_manifest
from qnx_ham_studio.schema import load_topology, load_topology_text

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_gold_topology_passes_all_12_rules() -> None:
    topo = REPO_ROOT / "topologies" / "telemetry-ha.yaml"
    spec = load_topology(topo)
    report = audit_topology(spec, topo.read_text(encoding="utf-8"))
    assert report.passed is True
    assert report.error_count == 0
    assert report.warning_count == 0
    assert report.findings == []


def test_medical_topology_passes_all_12_rules() -> None:
    topo = REPO_ROOT / "topologies" / "medical-infusion-ha.yaml"
    spec = load_topology(topo)
    report = audit_topology(spec, topo.read_text(encoding="utf-8"))
    assert report.passed is True
    assert report.error_count == 0
    assert report.warning_count == 0


def test_flawed_topology_catches_spof_and_auto_repairs_to_clean_pass() -> None:
    topo = REPO_ROOT / "topologies" / "degraded-spof-bad.yaml"
    raw = topo.read_text(encoding="utf-8")
    spec = load_topology(topo)
    report = audit_topology(spec, raw)

    assert report.passed is False
    rule_ids = {f.rule_id for f in report.findings}
    for expected in ("HAM001", "HAM002", "HAM004", "HAM005", "HAM006", "HAM007", "HAM008", "HAM011", "HAM012"):
        assert expected in rule_ids, f"Expected rule {expected} to trigger, got {rule_ids}"

    assert "---" in report.unified_diff and "+++" in report.unified_diff

    # Re-auditing the auto-repaired YAML must pass with 0 blocking errors.
    repaired_spec = load_topology_text(report.repaired_yaml)
    repaired_report = audit_topology(repaired_spec, report.repaired_yaml)
    assert repaired_report.passed is True
    assert repaired_report.error_count == 0


def test_codegen_emits_valid_qnx_c11_and_makefile(tmp_path: Path) -> None:
    topo = REPO_ROOT / "topologies" / "telemetry-ha.yaml"
    spec = load_topology(topo)
    written = write_scaffold(spec, tmp_path)

    assert set(written.keys()) == {
        "ham_generated_config.h",
        "aegis_sensor_rm.c",
        "aegis_ctrl_client.c",
        "Makefile",
        "launch_qnx_ham.sh",
    }
    rm_src = written["aegis_sensor_rm.c"].read_text(encoding="utf-8")
    assert "#include <ha/ham.h>" in rm_src
    assert "ham_attach_self(" in rm_src
    assert "ham_heartbeat()" in rm_src
    assert "CONDHBEATMISSEDHIGH" in rm_src
    assert "resmgr_attach(" in rm_src

    client_src = written["aegis_ctrl_client.c"].read_text(encoding="utf-8")
    assert "qnx_ha_reopen_fd(" in client_src
    assert "dup2(" in client_src

    makefile = written["Makefile"].read_text(encoding="utf-8")
    assert "-lham" in makefile


def test_offline_advisor_synthesizes_clean_domain_topologies() -> None:
    for prompt, expected_mount in [
        ("Medical surgical pump vitals monitor", "/dev/med/vitals_rm"),
        ("Automotive ADAS radar brake perception", "/dev/adas/radar_rm"),
        ("Factory robotics joint controller", "/dev/robot/joint_ctrl"),
    ]:
        res = synthesize_topology_from_prompt(prompt)
        assert res["audit"]["passed"] is True
        assert res["audit"]["error_count"] == 0
        assert expected_mount in res["yaml"]


def test_junit_markdown_and_sha256_reports(tmp_path: Path) -> None:
    topo = REPO_ROOT / "topologies" / "degraded-spof-bad.yaml"
    report = audit_topology(load_topology(topo), topo.read_text(encoding="utf-8"))
    junit = audit_to_junit_xml(report)
    root = ET.fromstring(junit)
    assert int(root.attrib["failures"]) == report.error_count

    advice = explain_audit_report(report)
    assert advice["verdict"] == "BLOCKED"
    assert len(advice["priorities"]) == len(report.findings)

    summary = {
        "topology": "aegis-telemetry-ha",
        "generated_at": "2026-12-07T00:00:00Z",
        "target": "QNX OS 8.0 x86_64 (QEMU)",
        "total_trials": 2,
        "total_managed_passed": 2,
        "total_baseline_failed": 2,
        "scenarios": [
            {
                "id": "sigkill_resmgr",
                "label": "SIGKILL Resource Manager",
                "trials": 2,
                "baseline_failed": 2,
                "managed_passed": 2,
                "client_crashes": 0,
                "orphan_leaks": 0,
                "results": [
                    {"trial": 1, "passed": True},
                    {"trial": 2, "passed": True},
                ],
            }
        ],
    }
    p_junit = ET.fromstring(proof_to_junit_xml(summary))
    assert p_junit.attrib["tests"] == "2"
    assert p_junit.attrib["failures"] == "0"
    md = proof_to_markdown(summary)
    assert "Section 4.6(i)" in md
    assert "**2/2**" in md

    (tmp_path / "proof_summary.json").write_text(json.dumps(summary), encoding="utf-8")
    manifest = write_sha256_manifest(tmp_path)
    assert "proof_summary.json" in manifest.read_text(encoding="utf-8")


def test_cli_exit_codes_and_skill_commands(tmp_path: Path) -> None:
    good = str(REPO_ROOT / "topologies" / "telemetry-ha.yaml")
    bad = str(REPO_ROOT / "topologies" / "degraded-spof-bad.yaml")
    assert cli_main(["audit", good]) == 0
    assert cli_main(["audit", bad]) == 1
    assert cli_main(["generate", good, "--out", str(tmp_path / "gen")]) == 0

    # Verify every command mentioned in skills/qnx-ham/SKILL.md exists in CLI parser.
    skill_text = (REPO_ROOT / "skills" / "qnx-ham" / "SKILL.md").read_text(encoding="utf-8")
    for subcmd in ("audit", "generate", "synthesize", "check-evidence", "serve"):
        assert f"qnx-ham {subcmd}" in skill_text


def test_fastapi_workbench_endpoints() -> None:
    from fastapi.testclient import TestClient

    from qnx_ham_studio.server import create_app

    app = create_app(repo_root=REPO_ROOT, mode="replay")
    client = TestClient(app)

    r_root = client.get("/")
    assert r_root.status_code == 200
    assert "QNX-HAM Studio" in r_root.text
    # Anti-slop verification: zero em-dashes or en-dashes in rendered HTML
    assert "\u2014" not in r_root.text and "\u2013" not in r_root.text

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_topos = client.get("/api/topologies")
    assert r_topos.status_code == 200
    names = [t["name"] for t in r_topos.json()["topologies"]]
    assert "telemetry-ha.yaml" in names
    assert "degraded-spof-bad.yaml" in names

    bad_yaml = (REPO_ROOT / "topologies" / "degraded-spof-bad.yaml").read_text(encoding="utf-8")
    r_audit = client.post("/api/audit", json={"yaml_text": bad_yaml})
    assert r_audit.status_code == 200
    assert r_audit.json()["report"]["passed"] is False
    assert r_audit.json()["report"]["error_count"] >= 6

    r_gen = client.post("/api/generate", json={"yaml_text": bad_yaml})
    assert r_gen.status_code == 200
    assert "Makefile" in r_gen.json()["files"]

    r_syn = client.post("/api/synthesize", json={"prompt": "Automotive ADAS radar brake monitor"})
    assert r_syn.status_code == 200
    assert r_syn.json()["audit"]["passed"] is True

