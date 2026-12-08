"""Comprehensive functional, security hardening, SEO/GEO, A2A, and MCP tests for QNX-HAM Studio."""

from __future__ import annotations

import json
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from qnx_ham_studio.ai_advisor import (
    explain_audit_report,
    synthesize_topology_from_prompt,
    validate_llm_base_url,
)
from qnx_ham_studio.auditor import audit_topology
from qnx_ham_studio.cli import main as cli_main
from qnx_ham_studio.codegen import write_scaffold
from qnx_ham_studio.reports import (
    audit_to_junit_xml,
    proof_to_junit_xml,
    proof_to_markdown,
    verify_sha256_manifest,
    write_sha256_manifest,
)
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

    # Re-auditing the auto-repaired YAML must pass with 0 errors and 0 warnings.
    repaired_spec = load_topology_text(report.repaired_yaml)
    repaired_report = audit_topology(repaired_spec, report.repaired_yaml)
    assert repaired_report.passed is True
    assert repaired_report.error_count == 0
    assert repaired_report.warning_count == 0


def test_auditor_catches_empty_entities_duplicate_ids_and_missing_recovery() -> None:
    empty_yaml = """
apiVersion: qnx-ham-studio/v1
metadata:
  name: empty-topo
ham:
  binary: /system/bin/ham
  guardian: true
entities: []
clients: []
"""
    rep_empty = audit_topology(load_topology_text(empty_yaml), empty_yaml)
    assert rep_empty.passed is False
    assert any(f.rule_id == "HAM005" for f in rep_empty.findings)

    dup_and_no_rec_yaml = """
apiVersion: qnx-ham-studio/v1
metadata:
  name: dup-topo
ham:
  binary: /system/bin/ham
  guardian: true
entities:
  - id: sensor_rm
    name: sensor_rm
    kind: resource_manager
    mount_path: /dev/aegis/telemetry
    binary: /system/bin/aegis_sensor_rm
    heartbeat:
      enabled: true
      interval_ms: 1000
      low_missed: 1
      high_missed: 2
    recovery: {}
  - id: sensor_rm
    name: sensor_rm
    kind: resource_manager
    mount_path: /dev/aegis/telemetry2
    binary: /system/bin/aegis_sensor_rm
    heartbeat:
      enabled: true
      interval_ms: 1000
      low_missed: 1
      high_missed: 2
    recovery: {}
  - id: safe_fb
    name: safe_fb
    kind: fallback
    mount_path: /dev/aegis/telemetry
    binary: /system/bin/aegis_fallback_ctl
"""
    rep = audit_topology(load_topology_text(dup_and_no_rec_yaml), dup_and_no_rec_yaml)
    rule_ids = {f.rule_id for f in rep.findings}
    assert "HAM005" in rule_ids  # duplicate id
    assert "HAM007" in rule_ids  # missing on_abnormal_death
    # Auto-repaired YAML must have unique IDs and pass with 0 errors
    repaired_spec = load_topology_text(rep.repaired_yaml)
    assert len({e.id for e in repaired_spec.entities}) == len(repaired_spec.entities)
    repaired_rep = audit_topology(repaired_spec, rep.repaired_yaml)
    assert repaired_rep.passed is True

    # Regression: 64-char duplicate entity.id must truncate cleanly to stay <= 64 chars
    long_id = "a" * 64
    long_dup = f"""
apiVersion: qnx-ham-studio/v1
metadata:
  name: long-dup
ham:
  binary: /system/bin/ham
  guardian: true
entities:
  - id: {long_id}
    name: {long_id}
    kind: resource_manager
    mount_path: /dev/aegis/t1
    binary: /system/bin/aegis_sensor_rm
  - id: {long_id}
    name: {long_id}
    kind: resource_manager
    mount_path: /dev/aegis/t2
    binary: /system/bin/aegis_sensor_rm
"""
    long_rep = audit_topology(load_topology_text(long_dup), long_dup)
    repaired_long_spec = load_topology_text(long_rep.repaired_yaml)
    assert all(len(e.id) <= 64 for e in repaired_long_spec.entities)
    assert len({e.id for e in repaired_long_spec.entities}) == 2


def test_schema_blocks_path_traversal_injection_and_yaml_bombs() -> None:
    # Regression: normal comments/strings containing & and * must NOT false-positive as YAML anchors
    comment_yaml = """
# Protect &monitor *all /dev/* services
apiVersion: qnx-ham-studio/v1
metadata:
  name: comment-ok
  description: "Checks &monitors *all resource managers"
entities:
  - id: sensor_rm
    name: sensor_rm
    kind: resource_manager
    mount_path: /dev/aegis/telemetry
    binary: /system/bin/aegis_sensor_rm
"""
    assert load_topology_text(comment_yaml).metadata.name == "comment-ok"
    traversal_yaml = """
apiVersion: qnx-ham-studio/v1
metadata:
  name: evil-topo
entities:
  - id: "../../evil"
    name: evil
    kind: resource_manager
    mount_path: /dev/aegis/telemetry
    binary: /system/bin/aegis_sensor_rm
"""
    with pytest.raises(Exception):
        load_topology_text(traversal_yaml)

    shell_inj_yaml = """
apiVersion: qnx-ham-studio/v1
metadata:
  name: inj-topo
entities:
  - id: sensor_rm
    name: sensor_rm
    kind: resource_manager
    mount_path: /dev/aegis/telemetry
    binary: /system/bin/aegis_sensor_rm
    args: ["; rm -rf /"]
"""
    with pytest.raises(Exception):
        load_topology_text(shell_inj_yaml)

    alias_bomb_yaml = """
apiVersion: qnx-ham-studio/v1
metadata:
  name: &a bomb-topo
  description: *a
"""
    with pytest.raises(ValueError, match="anchors/aliases"):
        load_topology_text(alias_bomb_yaml)

    with pytest.raises(ValueError, match="maximum size"):
        load_topology_text("a: " + ("x" * 140_000))


def test_ssrf_llm_base_url_validation() -> None:
    assert validate_llm_base_url("https://api.openai.com/v1/chat/completions").startswith("https://")
    assert validate_llm_base_url("http://127.0.0.1:11434/v1/chat/completions").startswith("http://127.0.0.1")
    for bad in (
        "file:///etc/passwd",
        "http://example.com/v1/chat/completions",
        "https://169.254.169.254/latest/meta-data/",
        "ftp://evil.local/payload",
    ):
        with pytest.raises(ValueError):
            validate_llm_base_url(bad)


def test_codegen_emits_hardened_qnx_c11_and_makefile(tmp_path: Path) -> None:
    topo = REPO_ROOT / "topologies" / "telemetry-ha.yaml"
    spec = load_topology(topo)
    written = write_scaffold(spec, tmp_path)

    assert set(written.keys()) == {
        "ham_generated_config.h",
        "qnx_ha_client.h",
        "aegis_sensor_rm.c",
        "aegis_fallback_ctl.c",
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
    assert "MsgReply(" in rm_src
    assert "procmgr_ability(" in rm_src
    assert "CLOCK_MONOTONIC" in rm_src
    assert "RM_FALLBACK_BINARY" in rm_src
    assert "RM_MAX_RESTARTS" in rm_src

    fb_src = written["aegis_fallback_ctl.c"].read_text(encoding="utf-8")
    assert "SAFE_FALLBACK" in fb_src
    assert "procmgr_ability(" in fb_src

    client_src = written["aegis_ctrl_client.c"].read_text(encoding="utf-8")
    assert '#include "qnx_ha_client.h"' in client_src
    assert "qnx_ha_set_recovery_cb(" in client_src
    assert "qnx_ha_read(" in client_src

    makefile = written["Makefile"].read_text(encoding="utf-8")
    assert "-lham" in makefile
    assert "aegis_fallback_ctl:" in makefile
    assert "-fstack-protector-strong" in makefile
    assert "-Wl,-z,relro,-z,now" in makefile

    # Multi-entity ADAS topology emits all RMs, fallbacks, and HA clients cleanly
    multi_dir = tmp_path / "multi"
    multi_spec = load_topology(REPO_ROOT / "topologies" / "adas-multi-rm-ha.yaml")
    multi_written = write_scaffold(multi_spec, multi_dir)
    for expected in (
        "radar_sensor_rm.c",
        "brake_actuator_rm.c",
        "radar_safe_hold.c",
        "brake_safe_stop.c",
        "adas_fusion_planner.c",
        "brake_safety_monitor.c",
        "qnx_ha_client.h",
        "Makefile",
    ):
        assert expected in multi_written


def test_offline_advisor_synthesizes_custom_multi_domain_topologies() -> None:
    for prompt, expected_substr in [
        ("Medical surgical pump vitals monitor", "/dev/med/"),
        ("Automotive ADAS radar brake perception", "/dev/adas/radar"),
        ("UAV drone imu and gimbal with 3 restarts 20s window 250ms heartbeat", "/dev/aero/imu"),
    ]:
        res = synthesize_topology_from_prompt(prompt)
        assert res["audit"]["passed"] is True
        assert res["audit"]["error_count"] == 0
        assert expected_substr in res["yaml"]
        assert "--safe-mode" not in res["yaml"]
        assert "/system/bin/ham" in res["yaml"]

    # Verify custom parameter extraction & QNX 8.0 HAMHBEATMIN clamping
    uav = synthesize_topology_from_prompt("UAV imu and gimbal with 3 restarts 20s window 250ms heartbeat on rpi5")
    assert "imu_rm" in uav["yaml"] and "gimbal_rm" in uav["yaml"]
    assert "max_restarts: 3" in uav["yaml"]
    assert "window_sec: 20" in uav["yaml"]
    assert "interval_ms: 1000" in uav["yaml"]
    assert "aarch64le" in uav["yaml"]


def test_c_scanner_passes_target_suite_and_catches_flawed_driver(tmp_path: Path) -> None:
    from qnx_ham_studio.c_scanner import scan_c_path

    clean = scan_c_path(REPO_ROOT / "target" / "src")
    assert clean.passed is True
    assert clean.error_count == 0
    assert clean.warning_count == 0
    assert clean.files_scanned == 4

    flawed = scan_c_path(REPO_ROOT / "examples" / "flawed_lidar_driver.c")
    assert flawed.passed is False
    found_rules = {f.rule_id for f in flawed.findings}
    for expected in (
        "QNXC001", "QNXC002", "QNXC003", "QNXC005", "QNXC006",
        "QNXC008", "QNXC009", "QNXC010", "QNXC011", "QNXC012",
    ):
        assert expected in found_rules, f"Missing {expected} in {found_rules}"

    sarif_out = tmp_path / "scan.sarif"
    junit_out = tmp_path / "scan.xml"
    assert cli_main(["scan", str(REPO_ROOT / "target" / "src"), "--strict"]) == 0
    assert cli_main([
        "scan",
        str(REPO_ROOT / "examples" / "flawed_lidar_driver.c"),
        "--sarif", str(sarif_out),
        "--junit", str(junit_out),
    ]) == 1

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    sarif_rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert {"QNXC001", "QNXC009", "QNXC010", "QNXC011", "QNXC012"} <= sarif_rules
    junit_root = ET.fromstring(junit_out.read_text(encoding="utf-8"))
    assert int(junit_root.attrib["failures"]) == flawed.error_count


def test_codegen_blackbox_external_supervisor_and_image_checker(tmp_path: Path) -> None:
    from qnx_ham_studio.c_scanner import scan_c_path
    from qnx_ham_studio.image_checker import check_image_path

    bb_topo = REPO_ROOT / "topologies" / "blackbox-external-ha.yaml"
    bb_spec = load_topology(bb_topo)
    bb_audit = audit_topology(bb_spec, bb_topo.read_text(encoding="utf-8"))
    assert bb_audit.passed is True
    assert bb_audit.error_count == 0
    assert bb_audit.warning_count == 0

    bb_dir = tmp_path / "blackbox"
    written = write_scaffold(bb_spec, bb_dir)
    assert "vendor_imu_daemon_supervisor.c" in written
    sup_src = written["vendor_imu_daemon_supervisor.c"].read_text(encoding="utf-8")
    assert "ham_attach(" in sup_src
    assert "ham_entity(" in sup_src
    assert "CONDABNORMALDEATH" in sup_src
    assert "HENTITYKEEPONDEATH" in sup_src
    assert '"/opt/vendor/bin/vendor_imu_daemon", "-p", "/dev/vendor/imu0", NULL' in sup_src

    scan_bb = scan_c_path(bb_dir)
    assert scan_bb.passed is True
    assert scan_bb.error_count == 0
    assert scan_bb.warning_count == 0

    # QNX 8.0 image / IFS checker (QNXIMG001-QNXIMG006)
    valid_img = check_image_path(REPO_ROOT / "examples" / "valid_system_files.custom")
    assert valid_img.passed is True
    assert valid_img.error_count == 0
    assert valid_img.warning_count == 0
    assert cli_main(["check-image", str(REPO_ROOT / "examples" / "valid_system_files.custom"), "--strict"]) == 0

    flawed_img = check_image_path(REPO_ROOT / "examples" / "flawed_system_files.custom")
    assert flawed_img.passed is False
    img_rules = {f.rule_id for f in flawed_img.findings}
    assert {"QNXIMG001", "QNXIMG002", "QNXIMG003", "QNXIMG004", "QNXIMG005", "QNXIMG006"} <= img_rules

    img_sarif = tmp_path / "img.sarif"
    img_junit = tmp_path / "img.xml"
    assert cli_main([
        "check-image",
        str(REPO_ROOT / "examples" / "flawed_system_files.custom"),
        "--sarif", str(img_sarif),
        "--junit", str(img_junit),
    ]) == 1
    assert json.loads(img_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert int(ET.fromstring(img_junit.read_text(encoding="utf-8")).attrib["failures"]) == flawed_img.error_count


def test_ham_tree_reverse_discovery_exports_valid_yaml() -> None:
    from qnx_ham_studio.ham_inspector import ham_tree_to_topology_yaml

    sample_tree = {
        "ok": True,
        "proc_ham_mounted": True,
        "ham_pid": 413698,
        "guardian_pid": 421908,
        "entities": [
            {
                "name": "aegis_sensor_rm",
                "info": "HeartBeat Period: 1.000000000s\nHB Low Mark : 1\nHB High Mark : 2\n",
                "conditions": [
                    {"name": "on_death", "actions": ["log_restart", "restart_primary", "wait_primary_dev", "pulse_restarted", "fail_exec_fallback"]},
                    {"name": "on_hb_missed_high", "actions": ["log_hb_miss", "kill_frozen_rm", "pulse_hb_miss"]},
                ],
            }
        ],
        "entity_count": 1,
    }
    exported = ham_tree_to_topology_yaml(sample_tree, name="live-qnx8-capture")
    spec = load_topology_text(exported)
    rep = audit_topology(spec, exported)
    assert rep.passed is True
    assert rep.error_count == 0
    assert spec.ham.guardian is True


def test_junit_markdown_and_sha256_tamper_detection(tmp_path: Path) -> None:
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

    (tmp_path / "proof_summary.json").write_text(json.dumps(summary), encoding="utf-8", newline="\n")
    manifest = write_sha256_manifest(tmp_path)
    assert "proof_summary.json" in manifest.read_text(encoding="utf-8")

    ok, errs = verify_sha256_manifest(tmp_path)
    assert ok is True and errs == []
    assert cli_main(["check-evidence", str(tmp_path)]) == 0

    # Tamper with proof_summary.json and confirm check-evidence fails closed!
    (tmp_path / "proof_summary.json").write_text(json.dumps(summary) + " ", encoding="utf-8", newline="\n")
    ok2, errs2 = verify_sha256_manifest(tmp_path)
    assert ok2 is False and len(errs2) == 1
    assert cli_main(["check-evidence", str(tmp_path)]) == 1


def test_cli_exit_codes_nonloopback_guard_and_skill_commands(tmp_path: Path) -> None:
    good = str(REPO_ROOT / "topologies" / "telemetry-ha.yaml")
    bad = str(REPO_ROOT / "topologies" / "degraded-spof-bad.yaml")
    assert cli_main(["audit", good]) == 0
    assert cli_main(["audit", bad]) == 1
    assert cli_main(["generate", good, "--out", str(tmp_path / "gen")]) == 0

    # Refuses non-loopback bind without --api-token / QNX_HAM_API_TOKEN
    assert cli_main(["serve", "--host", "0.0.0.0", "--port", "8099"]) == 2

    # Verify every command mentioned in skills/qnx-ham/SKILL.md exists and has no stale -lha claims
    skill_text = (REPO_ROOT / "skills" / "qnx-ham" / "SKILL.md").read_text(encoding="utf-8")
    for subcmd in ("audit", "scan", "check-image", "inspect", "generate", "synthesize", "check-evidence", "serve", "mcp"):
        assert f"qnx-ham {subcmd}" in skill_text
    import re

    assert re.search(r"-lha\b", skill_text) is None
    assert re.search(r"\blibha\b", skill_text) is None
    assert "400ms" not in skill_text


def test_fastapi_workbench_security_seo_a2a_and_mcp_endpoints() -> None:
    from fastapi.testclient import TestClient

    from qnx_ham_studio.server import create_app

    app = create_app(repo_root=REPO_ROOT, mode="replay", api_token="test-secret-token")
    client = TestClient(app)

    # 1. Root page: SEO, OpenGraph, JSON-LD, anti-slop, security headers
    r_root = client.get("/")
    assert r_root.status_code == 200
    assert "QNX-HAM Studio" in r_root.text
    assert "\u2014" not in r_root.text and "\u2013" not in r_root.text
    assert 'name="description"' in r_root.text
    assert 'property="og:title"' in r_root.text
    assert 'property="og:image"' in r_root.text
    assert 'name="twitter:image"' in r_root.text
    assert 'application/ld+json' in r_root.text
    assert '"SoftwareApplication"' in r_root.text
    assert '"FAQPage"' in r_root.text
    assert r_root.headers["x-content-type-options"] == "nosniff"
    assert r_root.headers["x-frame-options"] == "DENY"
    csp = r_root.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "'unsafe-inline'" not in csp

    # Check app.js escapes quotes and contains zero inline style= attributes (strict CSP compliance)
    app_js = (REPO_ROOT / "web" / "app.js").read_text(encoding="utf-8")
    assert "&quot;" in app_js and "&#39;" in app_js
    assert 'style="' not in app_js
    assert 'style="' not in r_root.text

    # 2. Favicon, og-preview, robots.txt, llms.txt, A2A Agent Card
    r_fav = client.get("/favicon.ico")
    assert r_fav.status_code == 200 and "image/svg+xml" in r_fav.headers["content-type"]

    r_og = client.get("/og-preview.png")
    assert r_og.status_code == 200 and "image/png" in r_og.headers["content-type"]

    r_rob = client.get("/robots.txt")
    assert r_rob.status_code == 200 and "Allow: /" in r_rob.text

    r_llms = client.get("/llms.txt")
    assert r_llms.status_code == 200 and "QNX-HAM Studio" in r_llms.text and "POST /mcp" in r_llms.text

    for card_path in ("/.well-known/agent.json", "/.well-known/agent-card.json"):
        r_card = client.get(card_path)
        assert r_card.status_code == 200
        card = r_card.json()
        assert card["name"] == "QNX-HAM Studio"
        assert len(card["skills"]) >= 4
        assert card["interfaces"]["mcp"].endswith("/mcp")

    # 3. Core REST endpoints + empty entities 400 (not 500) + body limit 413 + live inject auth
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"
    assert r_health.json()["api_auth_enabled"] is True

    r_topos = client.get("/api/topologies")
    assert r_topos.status_code == 200
    names = [t["name"] for t in r_topos.json()["topologies"]]
    assert "telemetry-ha.yaml" in names and "degraded-spof-bad.yaml" in names

    bad_yaml = (REPO_ROOT / "topologies" / "degraded-spof-bad.yaml").read_text(encoding="utf-8")
    r_audit = client.post("/api/audit", json={"yaml_text": bad_yaml})
    assert r_audit.status_code == 200
    assert r_audit.json()["report"]["passed"] is False
    assert r_audit.json()["report"]["error_count"] >= 6

    r_gen = client.post("/api/generate", json={"yaml_text": bad_yaml})
    assert r_gen.status_code == 200
    assert "Makefile" in r_gen.json()["files"]

    empty_yaml = "apiVersion: qnx-ham-studio/v1\nmetadata:\n  name: empty\nentities: []\n"
    r_empty_gen = client.post("/api/generate", json={"yaml_text": empty_yaml})
    assert r_empty_gen.status_code == 400

    # Oversized body rejected with HTTP 413
    r_big = client.post("/api/audit", content=b"{" + b" " * 270_000 + b"}", headers={"Content-Type": "application/json"})
    assert r_big.status_code == 413

    # /api/live/status, /api/live/ham-tree, /api/live/inject, /api/synthesize, and /mcp require auth when api_token is set
    auth_headers = {"Authorization": "Bearer test-secret-token"}
    assert client.get("/api/live/status").status_code == 401
    assert client.get("/api/live/ham-tree").status_code == 401
    r_unauth = client.post("/api/live/inject", json={"action": "sigkill"})
    assert r_unauth.status_code == 401
    r_wrong = client.post("/api/live/inject", json={"action": "sigkill"}, headers={"X-API-Key": "wrong"})
    assert r_wrong.status_code == 401
    r_bad_act = client.post("/api/live/inject", json={"action": "unknown"}, headers=auth_headers)
    assert r_bad_act.status_code == 400
    # Trailing newline in entity_name must be rejected (\A...\Z)
    assert client.post("/api/live/kill-entity", json={"entity_name": "aegis_sensor_rm\n"}, headers=auth_headers).status_code == 400

    assert client.post("/api/synthesize", json={"prompt": "ADAS"}).status_code == 401
    r_syn = client.post("/api/synthesize", json={"prompt": "Automotive ADAS radar brake monitor"}, headers=auth_headers)
    assert r_syn.status_code == 200
    assert r_syn.json()["audit"]["passed"] is True

    # 4. MCP Streamable HTTP JSON-RPC 2.0 endpoint (/mcp)
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).status_code == 401

    r_init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}, headers=auth_headers)
    assert r_init.status_code == 200
    assert r_init.json()["result"]["serverInfo"]["name"] == "qnx-ham-studio"

    # Regression: all JSON-RPC notifications (including notifications/cancelled) return 202 with no body
    r_notif = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}},
        headers=auth_headers,
    )
    assert r_notif.status_code == 202

    r_tools = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, headers=auth_headers)
    tool_names = {t["name"] for t in r_tools.json()["result"]["tools"]}
    assert {"audit_topology", "generate_scaffold", "synthesize_topology", "scan_c_source", "check_qnx_image", "get_proof_evidence"} <= tool_names

    # C Scanner + Image Checker REST + MCP endpoints
    r_cex = client.get("/api/examples/c")
    assert r_cex.status_code == 200 and len(r_cex.json()["samples"]) >= 2
    flawed_c = (REPO_ROOT / "examples" / "flawed_lidar_driver.c").read_text(encoding="utf-8")
    r_cscan = client.post("/api/scan-c", json={"source_text": flawed_c, "filename": "flawed_lidar_driver.c"})
    assert r_cscan.status_code == 200 and r_cscan.json()["report"]["passed"] is False
    assert r_cscan.json()["sarif"]["version"] == "2.1.0"

    flawed_img_text = (REPO_ROOT / "examples" / "flawed_system_files.custom").read_text(encoding="utf-8")
    r_img = client.post("/api/check-image", json={"image_text": flawed_img_text, "filename": "flawed_system_files.custom"})
    assert r_img.status_code == 200 and r_img.json()["report"]["passed"] is False
    assert r_img.json()["sarif"]["version"] == "2.1.0"

    r_mcp_img = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 28,
            "method": "tools/call",
            "params": {"name": "check_qnx_image", "arguments": {"image_text": flawed_img_text}},
        },
        headers=auth_headers,
    )
    assert r_mcp_img.status_code == 200
    assert json.loads(r_mcp_img.json()["result"]["content"][0]["text"])["passed"] is False

    # /api/live/kill-entity auth & entity name validation
    assert client.post("/api/live/kill-entity", json={"entity_name": "aegis_sensor_rm"}).status_code == 401
    assert client.post("/api/live/kill-entity", json={"entity_name": "../etc"}, headers=auth_headers).status_code == 400

    r_mcp_scan = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 29,
            "method": "tools/call",
            "params": {"name": "scan_c_source", "arguments": {"source_text": flawed_c, "filename": "flawed_lidar_driver.c"}},
        },
        headers=auth_headers,
    )
    assert r_mcp_scan.status_code == 200
    assert json.loads(r_mcp_scan.json()["result"]["content"][0]["text"])["passed"] is False

    r_call = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "audit_topology", "arguments": {"yaml_text": bad_yaml}},
        },
        headers=auth_headers,
    )
    assert r_call.status_code == 200
    call_res = r_call.json()["result"]
    assert call_res["isError"] is False
    parsed_audit = json.loads(call_res["content"][0]["text"])
    assert parsed_audit["report"]["passed"] is False

    # Regression: non-dict arguments ([]) returns JSON-RPC -32602
    r_bad_args = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {"name": "audit_topology", "arguments": []}},
        headers=auth_headers,
    )
    assert r_bad_args.json()["error"]["code"] == -32602

    r_res_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {}}, headers=auth_headers)
    uris = {r["uri"] for r in r_res_list.json()["result"]["resources"]}
    assert "qnx-ham://llms.txt" in uris
    assert "qnx-ham://topologies/telemetry-ha.yaml" in uris

    r_res_trav = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": {"uri": "qnx-ham://topologies/../../GEMINI.md"}},
        headers=auth_headers,
    )
    assert "error" in r_res_trav.json()


def test_live_status_propagates_agent_unauthorized_as_http_401() -> None:
    import socket
    import threading
    from fastapi.testclient import TestClient

    from qnx_ham_studio.server import create_app

    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    port = srv_sock.getsockname()[1]
    srv_sock.listen(2)

    def _serve_once() -> None:
        try:
            conn, _ = srv_sock.accept()
            with conn:
                conn.recv(256)
                conn.sendall(b'{"ok":false,"error":"unauthorized"}\n')
        finally:
            srv_sock.close()

    t = threading.Thread(target=_serve_once, daemon=True)
    t.start()

    app = create_app(repo_root=REPO_ROOT, mode="live", qemu_host="127.0.0.1", qemu_port=port)
    client = TestClient(app)
    r = client.get("/api/live/status")
    t.join(timeout=2)
    assert r.status_code == 401
    assert "unauthorized" in r.json()["detail"]


def test_mcp_stdio_server_roundtrip() -> None:
    req_lines = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "synthesize_topology", "arguments": {"prompt": "Medical infusion pump"}}}),
        ]
    ) + "\n"
    proc = subprocess.run(
        [sys.executable, "-m", "qnx_ham_studio.cli", "mcp", "--repo-root", str(REPO_ROOT)],
        input=req_lines,
        text=True,
        capture_output=True,
        timeout=15,
        check=True,
    )
    responses = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
    assert len(responses) == 2
    assert responses[0]["id"] == 1 and responses[0]["result"]["serverInfo"]["name"] == "qnx-ham-studio"
    assert responses[1]["id"] == 2 and responses[1]["result"]["isError"] is False
    synth = json.loads(responses[1]["result"]["content"][0]["text"])
    assert synth["audit"]["passed"] is True


def test_security_audit_regressions_dos_redos_scanner_image_inspector_mcp() -> None:
    import time
    from fastapi.testclient import TestClient

    from qnx_ham_studio.c_scanner import scan_c_text
    from qnx_ham_studio.ham_inspector import ham_tree_to_topology_yaml
    from qnx_ham_studio.image_checker import check_image_text
    from qnx_ham_studio.mcp_server import handle_mcp_request
    from qnx_ham_studio.server import create_app

    # C1: Exponentiation bomb in ham_attach_self() must NOT hang or execute pow()
    t0 = time.monotonic()
    bomb_c = '#include <ha/ham.h>\nint f(void) { ham_attach_self("x", 9**9**9, 1, 2, 0); return 0; }\n'
    rep_bomb = scan_c_text(bomb_c, filename="bomb.c")
    assert time.monotonic() - t0 < 1.0
    assert rep_bomb.files_scanned == 1

    # C2: ReDoS path input must fail quickly, and trailing newline in POSIX path must be rejected
    t0 = time.monotonic()
    redos_yaml = (
        "apiVersion: qnx-ham-studio/v1\n"
        "metadata:\n  name: redos\n"
        "entities:\n  - id: rm1\n    name: rm1\n    kind: resource_manager\n"
        f"    mount_path: /{'a' * 36}!\n"
        "    binary: /system/bin/rm1\n"
    )
    with pytest.raises(Exception):
        load_topology_text(redos_yaml)
    assert time.monotonic() - t0 < 0.5

    nl_yaml = (
        "apiVersion: qnx-ham-studio/v1\n"
        "metadata:\n  name: nl-test\n"
        "entities:\n  - id: rm1\n    name: rm1\n    kind: resource_manager\n"
        '    mount_path: "/dev/aegis/ok\\n"\n'
        "    binary: /system/bin/rm1\n"
    )
    with pytest.raises(Exception):
        load_topology_text(nl_yaml)

    # H12: C scanner precision - static buffer is NOT stack-allocated (QNXC009),
    # procmgr_ability checks each comma arg regardless of OR order (QNXC010), nested parens in QNXC012
    precision_c = """
#include <ha/ham.h>
#include <sys/procmgr.h>
void good_fn(void) {
    static char big_static[8192];
    (void)big_static;
    procmgr_ability(0, PROCMGR_AOP_DENY | PROCMGR_AID_CLOCKSET, PROCMGR_AOP_ALLOW | PROCMGR_AID_SPAWN, PROCMGR_AID_EOL);
    ham_action_restart(NULL, "r", "/bin/x", (HREARMAFTERRESTART | (HACTIONKEEPONDEATH)));
}
"""
    rep_prec = scan_c_text(precision_c, filename="precision.c")
    prec_rules = {f.rule_id for f in rep_prec.findings}
    assert "QNXC009" not in prec_rules
    assert "QNXC010" not in prec_rules
    assert "QNXC012" not in prec_rules

    bad_priv_c = """
#include <ha/ham.h>
#include <sys/procmgr.h>
void bad_fn(void) {
    procmgr_ability(0, PROCMGR_AID_SPAWN | PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY, PROCMGR_AID_EOL);
    ham_action_restart(NULL, "r", "/bin/x", HREARMAFTERRESTART);
}
"""
    rep_priv = scan_c_text(bad_priv_c, filename="bad_priv.c")
    assert "QNXC010" in {f.rule_id for f in rep_priv.findings}

    # H13: Image checker strips inline # comments and enforces waitfor ordering
    commented_img = """
# [type=link] /usr/lib/libham.so.2=/lib/libham.so.2
/system/bin/ham=/system/bin/ham # fake comment
[+script] startup-script = {
    /system/bin/aegis_sensor_rm &
    /system/bin/ham -v &
    waitfor /proc/ham 5
}
"""
    img_rep = check_image_text(commented_img, filename="commented.custom")
    img_rules = {f.rule_id for f in img_rep.findings}
    assert "QNXIMG001" in img_rules
    assert "QNXIMG004" in img_rules

    # H14: HAM inspector truncates >64-char entity names, deduplicates collisions, and clamps HB values
    long_tree = {
        "ok": True,
        "proc_ham_mounted": True,
        "ham_pid": 100,
        "guardian_pid": 101,
        "entities": [
            {
                "name": "very_long_entity_name_" + ("x" * 70) + "_1",
                "info": "Entity type : ATTACHEDSELF\nHeartBeat Period : 999.000000000s\nHB Low Mark : 99\nHB High Mark : 99\n",
                "conditions": [{"name": "on_death", "actions": ["restart", "fail_exec_fallback"]}],
            },
            {
                "name": "very_long_entity_name_" + ("x" * 70) + "_2",
                "info": "Entity type : ATTACHED\n",
                "conditions": [{"name": "on_death", "actions": ["restart"]}],
            },
        ],
    }
    long_yaml = ham_tree_to_topology_yaml(long_tree)
    long_spec = load_topology_text(long_yaml)
    assert len(long_spec.entities) == 3  # 2 RMs + 1 fallback
    assert all(len(e.id) <= 64 and len(e.name) <= 64 for e in long_spec.entities)
    assert len({e.id for e in long_spec.entities}) == 3
    assert long_spec.entities[0].self_attach is True
    assert long_spec.entities[0].heartbeat.interval_ms == 60000
    assert long_spec.entities[0].heartbeat.high_missed == 50
    assert long_spec.entities[1].self_attach is False

    # M7: Duplicate entity.name and self_attach:false + heartbeat.enabled:true caught & auto-repaired
    m7_yaml = """
apiVersion: qnx-ham-studio/v1
metadata:
  name: m7-check
ham:
  binary: /system/bin/ham
  guardian: true
entities:
  - id: rm_a
    name: shared_ham_name
    kind: resource_manager
    self_attach: false
    mount_path: /dev/aegis/a
    binary: /system/bin/rm_a
    heartbeat:
      enabled: true
      interval_ms: 1000
      low_missed: 1
      high_missed: 2
    recovery:
      on_abnormal_death:
        action: restart
        max_restarts: 2
        window_sec: 30
        escalate_to: fb_a
  - id: rm_b
    name: shared_ham_name
    kind: resource_manager
    mount_path: /dev/aegis/b
    binary: /system/bin/rm_b
    heartbeat:
      enabled: true
      interval_ms: 1000
      low_missed: 1
      high_missed: 2
    recovery:
      on_abnormal_death:
        action: restart
        max_restarts: 2
        window_sec: 30
        escalate_to: fb_a
  - id: fb_a
    name: fb_a
    kind: fallback
    mount_path: /dev/aegis/a
    binary: /system/bin/fb_a
"""
    m7_rep = audit_topology(load_topology_text(m7_yaml), m7_yaml)
    assert m7_rep.passed is False
    assert "HAM005" in {f.rule_id for f in m7_rep.findings}
    assert "HAM002" in {f.rule_id for f in m7_rep.findings}
    m7_fixed_spec = load_topology_text(m7_rep.repaired_yaml)
    assert len({e.name for e in m7_fixed_spec.entities}) == len(m7_fixed_spec.entities)
    assert m7_fixed_spec.entities[0].heartbeat.enabled is False

    # M8: MCP rejects non-string arguments and unknown extra keys with isError=True, and returns None for notifications
    r_non_str = handle_mcp_request(
        REPO_ROOT,
        {"jsonrpc": "2.0", "id": 91, "method": "tools/call", "params": {"name": "audit_topology", "arguments": {"yaml_text": 12345}}},
    )
    assert r_non_str is not None and r_non_str["result"]["isError"] is True

    r_extra_key = handle_mcp_request(
        REPO_ROOT,
        {"jsonrpc": "2.0", "id": 92, "method": "tools/call", "params": {"name": "get_proof_evidence", "arguments": {"evil": 1}}},
    )
    assert r_extra_key is not None and r_extra_key["result"]["isError"] is True

    assert handle_mcp_request(REPO_ROOT, {"jsonrpc": "2.0", "method": "tools/list", "params": {}}) is None

    # H10 + M6: Filename sanitization in /api/scan-c
    app = create_app(repo_root=REPO_ROOT, mode="replay")
    tc = TestClient(app)
    r_san = tc.post("/api/scan-c", json={"source_text": "int main(void){return 0;}\n", "filename": "../../../etc/passwd\n"})
    assert r_san.status_code == 200
    assert ".." not in r_san.json()["report"]["target"]
    assert "\n" not in r_san.json()["report"]["target"]


def test_static_demo_export_image_examples_action_and_security_policy(tmp_path: Path) -> None:
    import yaml
    from fastapi.testclient import TestClient

    from qnx_ham_studio.server import create_app

    # 1. /api/examples/images endpoint returns flawed + valid QNX 8.0 IFS samples
    app = create_app(repo_root=REPO_ROOT, mode="replay")
    tc = TestClient(app)
    r_imgs = tc.get("/api/examples/images")
    assert r_imgs.status_code == 200
    img_names = [s["name"] for s in r_imgs.json()["samples"]]
    assert "examples/flawed_system_files.custom" in img_names
    assert "examples/valid_system_files.custom" in img_names

    # 2. Zero-backend static demo bundle export (GitHub Pages ready)
    out_dir = tmp_path / "demo"
    assert cli_main(["export-demo", "--repo-root", str(REPO_ROOT), "--out", str(out_dir)]) == 0
    html = (out_dir / "index.html").read_text(encoding="utf-8")
    assert 'data-static-demo="true"' in html
    assert 'href="./styles.css"' in html
    assert 'src="./app.js"' in html
    assert 'style="' not in html
    assert "\u2014" not in html and "\u2013" not in html

    bundle = json.loads((out_dir / "demo-data.json").read_text(encoding="utf-8"))
    assert bundle["static_demo"] is True
    assert len(bundle["topologies"]) >= 5
    bad_topo = next(t for t in bundle["topologies"] if t["name"] == "degraded-spof-bad.yaml")
    assert bad_topo["report"]["passed"] is False
    assert bad_topo["repaired"] is not None
    assert bad_topo["repaired"]["report"]["passed"] is True
    assert len(bundle["c_samples"]) >= 3
    assert len(bundle["image_samples"]) >= 2
    assert bundle["evidence"]["multi_rm_proof"]["passed"] is True
    assert "Section 4.6(i)" in bundle["evidence"]["report_md"]
    assert "<testsuite" in bundle["evidence"]["junit_xml"]

    # 3. Reusable GitHub Action (action.yml) and SECURITY.md exist and parse cleanly
    action_data = yaml.safe_load((REPO_ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action_data["runs"]["using"] == "composite"
    assert {"topology", "c-path", "image-file", "strict", "sarif-dir"} <= set(action_data["inputs"].keys())

    sec_md = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "procmgr_ability" in sec_md and "127.0.0.1" in sec_md


def test_final_dual_audit_regressions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import time
    from fastapi.testclient import TestClient

    from qnx_ham_studio import __version__
    from qnx_ham_studio.c_scanner import scan_c_path, scan_c_text
    from qnx_ham_studio.codegen import generate_all_scaffold_files
    from qnx_ham_studio.image_checker import check_image_text
    from qnx_ham_studio.schema import load_topology_text
    from qnx_ham_studio.server import create_app

    # 1. Packaging parity: canonical qnx_ha_client.h bundled byte-for-byte & pyproject.toml valid
    canon_h = (REPO_ROOT / "target" / "include" / "qnx_ha_client.h").read_bytes()
    pkg_h = (REPO_ROOT / "host" / "qnx_ham_studio" / "data" / "qnx_ha_client.h").read_bytes()
    assert pkg_h == canon_h
    pyproject_txt = (REPO_ROOT / "host" / "pyproject.toml").read_text(encoding="utf-8")
    assert "../README.md" not in pyproject_txt
    assert f'version = "{__version__}"' in pyproject_txt

    # 2. LICENSE canonical Apache-2.0 text intact
    lic = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    lic_norm = " ".join(lic.split())
    assert "under no legal theory" in lic_norm
    assert "legal Space" not in lic_norm
    assert "construed as modifying the License." in lic_norm
    assert "construed as construed as" not in lic_norm

    # 3. IFS checker catches dangling libham.so -> libham.so.2 symlink when libham.so.2 binary is missing
    dangling_ifs = (
        "[type=link] lib/libham.so=libham.so.2\n"
        "bin/ham=usr/sbin/ham\n"
        "bin/hamctrl=usr/sbin/hamctrl\n"
    )
    rep_dang = check_image_text(dangling_ifs, "dangling.custom")
    assert rep_dang.passed is False
    assert "QNXIMG001" in {f.rule_id for f in rep_dang.findings}

    # External script & display_msg must not false-positive
    ext_script_ifs = (
        "[+script] .script = /opt/qnx/startup.sh\n"
        "lib/libham.so.2=usr/lib/libham.so.2\n"
        "[type=link] lib/libham.so=libham.so.2\n"
        "bin/ham=usr/sbin/ham\n"
        "bin/hamctrl=usr/sbin/hamctrl\n"
    )
    rep_ext = check_image_text(ext_script_ifs, "ext.build")
    assert rep_ext.passed is True and rep_ext.warning_count == 0

    disp_ifs = (
        "[+script] .script = {\n"
        "  display_msg \"Starting ham services\"\n"
        "  /system/bin/ham -vv &\n"
        "  waitfor /proc/ham 5\n"
        "  /system/bin/aegis_sensor_rm &\n"
        "}\n"
        "lib/libham.so.2=usr/lib/libham.so.2\n"
        "[type=link] lib/libham.so=libham.so.2\n"
        "bin/ham=usr/sbin/ham\n"
        "bin/hamctrl=usr/sbin/hamctrl\n"
    )
    rep_disp = check_image_text(disp_ifs, "disp.build")
    assert rep_disp.passed is True and rep_disp.warning_count == 0

    # 4. Codegen honors notify_only & emits per-ARCH build/$(ARCH) Makefile
    gold_yaml = (REPO_ROOT / "topologies" / "telemetry-ha.yaml").read_text(encoding="utf-8")
    notify_yaml = gold_yaml.replace("action: restart", "action: notify_only", 1)
    files_restart = generate_all_scaffold_files(load_topology_text(gold_yaml))
    files_notify = generate_all_scaffold_files(load_topology_text(notify_yaml))
    assert "ham_action_restart" in files_restart["aegis_sensor_rm.c"]
    assert "log_notify_only" in files_notify["aegis_sensor_rm.c"]
    assert "ham_action_restart" not in files_notify["aegis_sensor_rm.c"]
    assert "OUT_DIR ?= build/$(ARCH)" in files_restart["Makefile"]
    assert ".PHONY: all clean" in files_restart["Makefile"]

    # 5. C scanner linear performance (QNXC009 ReDoS & QNXC010 O(F^2)) + false-positive fixes + ancestor build/ dir
    t0 = time.monotonic()
    redos_src = "int io_read(resmgr_context_t *ctp) {\n;" + (" " * 12000) + "x();\nreturn 0;\n}\n"
    scan_c_text(redos_src, "redos.c")
    assert (time.monotonic() - t0) < 0.8

    t1 = time.monotonic()
    many_fns = "".join(f"static void f{i}(void) {{ }}\n" for i in range(600))
    scan_c_text(many_fns, "many.c")
    assert (time.monotonic() - t1) < 1.5

    no_hb = 'void f(void) { ham_attach_self("svc", 0, 0, 0, 0); printf("migrated from ha_open()"); }\n'
    rep_no_hb = scan_c_text(no_hb, "no_hb.c")
    assert "QNXC003" not in {f.rule_id for f in rep_no_hb.findings}
    assert "QNXC008" not in {f.rule_id for f in rep_no_hb.findings}

    priv_only = '#include <ha/ham.h>\nvoid f(void) { ChannelCreate(_NTO_CHF_PRIVATE); }\n'
    rep_priv = scan_c_text(priv_only, "priv.c")
    assert rep_priv.passed is True  # WARNING, not ERROR without pulse API context

    nested_build = tmp_path / "build" / "driver_src"
    nested_build.mkdir(parents=True)
    (nested_build / "bad.c").write_text('#include <ha/ha.h>\nint x(void){return 0;}\n', encoding="utf-8")
    rep_nested = scan_c_path(nested_build)
    assert rep_nested.files_scanned == 1 and rep_nested.passed is False

    # 6. Server hardening: non-ASCII token -> 401 (not 500), /mcp Origin & Content-Type, /api/generate collision -> 400
    from starlette.requests import Request as StarletteRequest
    from fastapi import HTTPException
    from qnx_ham_studio.server import _verify_api_token

    raw_req = StarletteRequest({"type": "http", "headers": [(b"x-api-key", b"caf\xe9")]})
    with pytest.raises(HTTPException) as exc_info:
        _verify_api_token(raw_req, "secret-tok")
    assert exc_info.value.status_code == 401

    app = create_app(repo_root=REPO_ROOT, mode="replay", api_token="secret-tok")
    tc = TestClient(app)
    assert (
        tc.post(
            "/mcp",
            content='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
            headers={"Content-Type": "text/plain", "X-API-Key": "secret-tok"},
        ).status_code
        == 415
    )
    assert (
        tc.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"Origin": "https://evil.example", "X-API-Key": "secret-tok"},
        ).status_code
        == 403
    )
    reserved_yaml = gold_yaml.replace("id: aegis_sensor_rm", "id: clean", 1)
    assert tc.post("/api/generate", json={"yaml_text": reserved_yaml}).status_code == 400

    # 7. check-evidence --skip-sha256 prints SKIPPED (never OK) and rejects failed security_checks
    ev_dir = tmp_path / "ev"
    ev_dir.mkdir()
    bad_summary = {
        "total_trials": 10,
        "total_managed_passed": 10,
        "total_baseline_failed": 10,
        "total_client_crashes": 0,
        "total_orphan_leaks": 0,
        "security_checks": {"pulse_wakeup_verified": False},
    }
    (ev_dir / "proof_summary.json").write_text(json.dumps(bad_summary), encoding="utf-8")
    rc_ev = cli_main(["check-evidence", str(ev_dir), "--skip-sha256"])
    out_ev = capsys.readouterr().out
    assert rc_ev == 1
    assert "sha256=SKIPPED" in out_ev
    assert "sha256=OK" not in out_ev

    # 8. Static demo exports real MD/XML files, ham_tree_bundle, and absolute og:image
    demo_out = tmp_path / "demo_subpath"
    assert cli_main(["export-demo", "--repo-root", str(REPO_ROOT), "--out", str(demo_out)]) == 0
    demo_html = (demo_out / "index.html").read_text(encoding="utf-8")
    assert 'href="./qnx-ham-verification-report.md"' in demo_html
    assert 'href="./qnx-ham-proof-junit.xml"' in demo_html
    assert "/api/evidence/" not in demo_html
    assert 'content="https://e2289450629.github.io/qnx-ham-studio/og-preview.png"' in demo_html
    assert (demo_out / "qnx-ham-verification-report.md").is_file()
    assert (demo_out / "qnx-ham-proof-junit.xml").is_file()
    demo_json = json.loads((demo_out / "demo-data.json").read_text(encoding="utf-8"))
    assert demo_json["ham_tree_bundle"] is not None
    assert demo_json["ham_tree_bundle"]["report"]["passed"] is True


def test_post_audit_round2_hardening_regressions(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from fastapi.testclient import TestClient

    from qnx_ham_studio.auditor import audit_topology
    from qnx_ham_studio.c_scanner import scan_c_text
    from qnx_ham_studio.codegen import generate_all_scaffold_files
    from qnx_ham_studio.schema import load_topology_text
    from qnx_ham_studio.server import create_app

    gold_yaml = (REPO_ROOT / "topologies" / "telemetry-ha.yaml").read_text(encoding="utf-8")
    ext_yaml = (REPO_ROOT / "topologies" / "blackbox-external-ha.yaml").read_text(encoding="utf-8")

    # 1. Reserved entity & fallback IDs auto-repair without breaking client.target_entity or escalate_to
    bad_rm = gold_yaml.replace("id: aegis_sensor_rm", "id: clean").replace("target_entity: aegis_sensor_rm", "target_entity: clean")
    rep_rm = audit_topology(load_topology_text(bad_rm), bad_rm)
    assert rep_rm.passed is False
    rep_rm_after = audit_topology(load_topology_text(rep_rm.repaired_yaml), rep_rm.repaired_yaml)
    assert rep_rm_after.passed is True and rep_rm_after.warning_count == 0

    bad_fb = gold_yaml.replace("id: aegis_fallback_ctl", "id: all").replace("escalate_to: aegis_fallback_ctl", "escalate_to: all")
    rep_fb = audit_topology(load_topology_text(bad_fb), bad_fb)
    assert rep_fb.passed is False
    rep_fb_after = audit_topology(load_topology_text(rep_fb.repaired_yaml), rep_fb.repaired_yaml)
    assert rep_fb_after.passed is True and rep_fb_after.warning_count == 0

    # Entity colliding with generated external <id>_supervisor is caught by auditor and repaired cleanly
    coll_ext = ext_yaml.replace("id: vendor_imu_safe_hold", "id: vendor_imu_daemon_supervisor").replace(
        "escalate_to: vendor_imu_safe_hold", "escalate_to: vendor_imu_daemon_supervisor"
    )
    rep_ext = audit_topology(load_topology_text(coll_ext), coll_ext)
    assert rep_ext.passed is False and "HAM005" in {f.rule_id for f in rep_ext.findings}
    rep_ext_after = audit_topology(load_topology_text(rep_ext.repaired_yaml), rep_ext.repaired_yaml)
    assert rep_ext_after.passed is True
    assert generate_all_scaffold_files(load_topology_text(rep_ext.repaired_yaml))

    # 2. CLI generate catches ValueError cleanly instead of crashing with traceback
    bad_path = tmp_path / "reserved.yaml"
    bad_path.write_text(bad_rm, encoding="utf-8")
    rc_gen = cli_main(["generate", str(bad_path), "--out", str(tmp_path / "out")])
    assert rc_gen == 1
    assert "collides" in capsys.readouterr().err

    # 3. QNXC010 catches helper-dropped PROCMGR_AID_SPAWN before direct ham_action_restart()
    c_helper_deny = """
#include <ha/ham.h>
#include <sys/procmgr.h>
static void drop_privs(void) {
    procmgr_ability(0, PROCMGR_ADN_ROOT | PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN, PROCMGR_AID_EOL);
}
int main(void) {
    drop_privs();
    ham_condition_t *c = ham_condition(ehdl, CONDDEATH, "on_death", 0);
    ham_action_restart(c, "restart", "/system/bin/rm", 0);
    return 0;
}
"""
    rep_c10 = scan_c_text(c_helper_deny, "helper_deny.c")
    assert "QNXC010" in {f.rule_id for f in rep_c10.findings}

    # 4. Server DNS-rebinding Host/Origin defense + /api/synthesize Origin enforcement
    app_no_tok = create_app(repo_root=REPO_ROOT, mode="replay", api_token="")
    tc = TestClient(app_no_tok)
    assert (
        tc.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"Host": "rebind.attacker.example:8080", "Origin": "http://rebind.attacker.example:8080"},
        ).status_code
        == 403
    )
    assert (
        tc.get(
            "/api/live/status",
            headers={"Host": "rebind.attacker.example:8080"},
        ).status_code
        == 403
    )
    assert (
        tc.post(
            "/api/synthesize",
            json={"prompt": "automotive radar"},
            headers={"Origin": "https://evil.example"},
        ).status_code
        == 403
    )
    assert (
        tc.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            headers={"Host": "127.0.0.1:8080", "Origin": "http://127.0.0.1:8080"},
        ).status_code
        == 200
    )

    # 5. Generated scaffolds match target/src hardening (NONROOT|LOCK, per-OCB snapshot, pthread_sigmask)
    files_gold = generate_all_scaffold_files(load_topology_text(gold_yaml))
    assert "PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK" in files_gold["aegis_sensor_rm.c"]
    assert "PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK" in files_gold["aegis_fallback_ctl.c"]
    assert "pthread_sigmask" in files_gold["aegis_sensor_rm.c"]
    assert "rm_ocb_calloc" in files_gold["aegis_sensor_rm.c"]
    assert "fb_ocb_calloc" in files_gold["aegis_fallback_ctl.c"]

    # 6. action.yml Bash 3.2 set -u safety & SKILL.md command parity
    act_yml = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert '${STRICT_ARGS[@]+"${STRICT_ARGS[@]}"}' in act_yml
    skill_md = (REPO_ROOT / "skills" / "qnx-ham" / "SKILL.md").read_text(encoding="utf-8")
    assert "qnx-ham run-proof" in skill_md and "qnx-ham export-demo" in skill_md



