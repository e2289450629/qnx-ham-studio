"""Static zero-backend GitHub Pages demo exporter for QNX-HAM Studio Workbench."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .ai_advisor import synthesize_topology_from_prompt
from .auditor import audit_topology
from .c_scanner import scan_c_text
from .codegen import generate_all_scaffold_files
from .image_checker import check_image_text
from .reports import (
    audit_to_sarif,
    c_scan_to_sarif,
    image_check_to_sarif,
    proof_to_junit_xml,
    proof_to_markdown,
    verify_sha256_manifest,
)
from .schema import load_topology_text
from .server import FAVICON_SVG


def _load_json_safe(path: Path, default: Any) -> Any:
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    return default


def build_static_demo_payload(repo_root: Path) -> dict[str, Any]:
    """Precompute all audits, C/IFS scans, C11 scaffolds, and recorded QNX 8.0 evidence for offline static hosting."""
    root = repo_root.resolve()
    topo_dir = root / "topologies"
    evidence_dir = root / "evidence" / "qnx800-x86_64-qemu"

    topologies_out: list[dict[str, Any]] = []
    if topo_dir.is_dir():
        for p in sorted(topo_dir.glob("*.yaml")):
            raw = p.read_text(encoding="utf-8")
            spec = load_topology_text(raw)
            rep = audit_topology(spec, raw)
            gen_files = generate_all_scaffold_files(spec) if spec.entities else {}

            repaired_bundle: dict[str, Any] | None = None
            if rep.repaired_yaml and (rep.error_count > 0 or rep.warning_count > 0):
                rep_spec = load_topology_text(rep.repaired_yaml)
                rep_audit = audit_topology(rep_spec, rep.repaired_yaml)
                repaired_bundle = {
                    "yaml_text": rep.repaired_yaml,
                    "report": rep_audit.to_dict(),
                    "spec": rep_spec.model_dump(),
                    "sarif": json.loads(audit_to_sarif(rep_audit)),
                    "files": generate_all_scaffold_files(rep_spec) if rep_spec.entities else {},
                }

            topologies_out.append(
                {
                    "name": p.name,
                    "yaml_text": raw,
                    "report": rep.to_dict(),
                    "spec": spec.model_dump(),
                    "sarif": json.loads(audit_to_sarif(rep)),
                    "files": gen_files,
                    "repaired": repaired_bundle,
                }
            )

    c_samples_out: list[dict[str, Any]] = []
    c_candidates = [
        ("examples/flawed_lidar_driver.c", root / "examples" / "flawed_lidar_driver.c"),
        ("target/src/aegis_sensor_rm.c", root / "target" / "src" / "aegis_sensor_rm.c"),
        ("target/src/aegis_ctrl_client.c", root / "target" / "src" / "aegis_ctrl_client.c"),
    ]
    for label, fpath in c_candidates:
        if fpath.is_file():
            src = fpath.read_text(encoding="utf-8", errors="replace")
            rep = scan_c_text(src, filename=label)
            c_samples_out.append(
                {
                    "name": label,
                    "source_text": src,
                    "report": rep.to_dict(),
                    "sarif": json.loads(c_scan_to_sarif(rep)),
                }
            )

    image_samples_out: list[dict[str, Any]] = []
    img_candidates = [
        ("examples/flawed_system_files.custom", root / "examples" / "flawed_system_files.custom"),
        ("examples/valid_system_files.custom", root / "examples" / "valid_system_files.custom"),
    ]
    for label, fpath in img_candidates:
        if fpath.is_file():
            src = fpath.read_text(encoding="utf-8", errors="replace")
            rep = check_image_text(src, filename=label)
            image_samples_out.append(
                {
                    "name": label,
                    "image_text": src,
                    "report": rep.to_dict(),
                    "sarif": json.loads(image_check_to_sarif(rep)),
                }
            )

    synth_presets: dict[str, dict[str, Any]] = {}
    preset_prompts = {
        "uav": "UAV imu and gimbal with 3 restarts 20s window",
        "medical": "Medical surgical infusion pump vitals monitor",
        "adas": "Automotive ADAS radar and brake perception controller",
        "robotics": "Industrial robotics arm joint actuator controller",
    }
    for key, prompt in preset_prompts.items():
        syn = synthesize_topology_from_prompt(prompt)
        syn_yaml = syn["yaml"]
        syn_spec = load_topology_text(syn_yaml)
        syn_rep = audit_topology(syn_spec, syn_yaml)
        synth_presets[key] = {
            "prompt": prompt,
            "summary": syn["summary"],
            "yaml": syn_yaml,
            "report": syn_rep.to_dict(),
            "spec": syn_spec.model_dump(),
            "files": generate_all_scaffold_files(syn_spec),
        }

    summary = _load_json_safe(evidence_dir / "proof_summary.json", None)
    timeline = _load_json_safe(evidence_dir / "recorded_timeline.json", [])
    ham_log = (
        (evidence_dir / "ham_daemon_excerpt.log").read_text(encoding="utf-8", errors="replace")
        if (evidence_dir / "ham_daemon_excerpt.log").is_file()
        else ""
    )
    manifest = (
        (evidence_dir / "SHA256SUMS.txt").read_text(encoding="utf-8", errors="replace")
        if (evidence_dir / "SHA256SUMS.txt").is_file()
        else ""
    )
    ham_tree = _load_json_safe(evidence_dir / "ham_tree.json", None)
    multi_rm_proof = _load_json_safe(evidence_dir / "multi_rm_proof.json", None)
    sha_ok, sha_errors = verify_sha256_manifest(evidence_dir)

    ham_tree_bundle: dict[str, Any] | None = None
    if isinstance(ham_tree, dict) and ham_tree.get("exported_yaml"):
        ht_yaml = str(ham_tree["exported_yaml"])
        try:
            ht_spec = load_topology_text(ht_yaml)
            ht_rep = audit_topology(ht_spec, ht_yaml)
            ham_tree_bundle = {
                "yaml_text": ht_yaml,
                "report": ht_rep.to_dict(),
                "spec": ht_spec.model_dump(),
                "files": generate_all_scaffold_files(ht_spec) if ht_spec.entities else {},
            }
        except Exception:
            ham_tree_bundle = None

    return {
        "static_demo": True,
        "topologies": topologies_out,
        "c_samples": c_samples_out,
        "image_samples": image_samples_out,
        "synth_presets": synth_presets,
        "ham_tree_bundle": ham_tree_bundle,
        "evidence": {
            "summary": summary,
            "timeline": timeline,
            "ham_log": ham_log,
            "ham_tree": ham_tree,
            "multi_rm_proof": multi_rm_proof,
            "sha256_manifest": manifest,
            "sha256_verified": sha_ok,
            "sha256_errors": sha_errors,
            "report_md": proof_to_markdown(summary) if summary else "",
            "junit_xml": proof_to_junit_xml(summary) if summary else "",
        },
    }


def export_static_demo(
    repo_root: Path,
    out_dir: Path,
    public_url: str = "https://e2289450629.github.io/qnx-ham-studio",
) -> list[Path]:
    """Export a zero-backend GitHub Pages static bundle of QNX-HAM Studio Workbench."""
    root = repo_root.resolve()
    web_dir = root / "web"
    out = out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    pub = public_url.rstrip("/")

    written: list[Path] = []
    payload = build_static_demo_payload(root)

    # 1. Rewritten index.html with data-static-demo="true", relative asset/report links, and absolute og:image
    raw_html = (web_dir / "index.html").read_text(encoding="utf-8")
    static_html = (
        raw_html.replace('<html lang="en">', '<html lang="en" data-static-demo="true">', 1)
        .replace('href="/static/styles.css"', 'href="./styles.css"')
        .replace('src="/static/app.js"', 'src="./app.js"')
        .replace('href="/favicon.ico"', 'href="./favicon.svg"')
        .replace('content="/og-preview.png"', f'content="{pub}/og-preview.png"')
        .replace(
            '<meta property="og:type" content="website" />',
            f'<meta property="og:type" content="website" />\n  <meta property="og:url" content="{pub}/" />',
            1,
        )
        .replace('href="/llms.txt"', 'href="./llms.txt"')
        .replace('href="/api/evidence/report.md"', 'href="./qnx-ham-verification-report.md"')
        .replace('href="/api/evidence/junit.xml"', 'href="./qnx-ham-proof-junit.xml"')
    )
    index_path = out / "index.html"
    index_path.write_text(static_html, encoding="utf-8", newline="\n")
    written.append(index_path)

    # 2. Static JS, CSS, favicon, preview image, llms.txt, downloadable reports, and .nojekyll
    for fname in ("styles.css", "app.js"):
        dst = out / fname
        shutil.copy2(web_dir / fname, dst)
        written.append(dst)

    fav_path = out / "favicon.svg"
    fav_path.write_text(FAVICON_SVG, encoding="utf-8", newline="\n")
    written.append(fav_path)

    og_src = root / "docs" / "assets" / "devpost-cover.png"
    if og_src.is_file():
        og_dst = out / "og-preview.png"
        shutil.copy2(og_src, og_dst)
        written.append(og_dst)

    llms_src = root / "llms.txt"
    if llms_src.is_file():
        llms_dst = out / "llms.txt"
        shutil.copy2(llms_src, llms_dst)
        written.append(llms_dst)

    report_md = (payload.get("evidence") or {}).get("report_md") or ""
    if report_md:
        md_dst = out / "qnx-ham-verification-report.md"
        md_dst.write_text(report_md, encoding="utf-8", newline="\n")
        written.append(md_dst)

    junit_xml = (payload.get("evidence") or {}).get("junit_xml") or ""
    if junit_xml:
        xml_dst = out / "qnx-ham-proof-junit.xml"
        xml_dst.write_text(junit_xml, encoding="utf-8", newline="\n")
        written.append(xml_dst)

    nojekyll = out / ".nojekyll"
    nojekyll.write_text("", encoding="utf-8")
    written.append(nojekyll)

    # 3. Precomputed zero-backend demo-data.json
    data_path = out / "demo-data.json"
    data_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    written.append(data_path)

    return written
