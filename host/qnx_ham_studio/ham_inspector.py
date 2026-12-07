"""Live QNX OS 8.0 `/proc/ham` tree parser and reverse `ha-topology.yaml` exporter."""

from __future__ import annotations

import re
from typing import Any

import yaml


def _safe_ident(raw: str, fallback: str = "qnx_entity", max_len: int = 52) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", (raw or "").strip()).strip("_-")
    if not cleaned:
        return fallback[:max_len]
    if not cleaned[0].isalnum():
        cleaned = f"ent_{cleaned}"
    return cleaned[:max_len]


def _parse_info_kv(info_text: str) -> dict[str, str]:
    kv: dict[str, str] = {}
    for line in (info_text or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kv[k.strip().lower()] = v.strip()
        elif "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip().lower()] = v.strip()
    return kv


def ham_tree_to_topology_yaml(tree: dict[str, Any], name: str = "discovered-qnx8-ham") -> str:
    """Reverse-engineer a valid `qnx-ham-studio/v1` YAML topology from a live `/proc/ham` snapshot."""
    ham_pid = int(tree.get("ham_pid", 0) or 0)
    guardian_pid = int(tree.get("guardian_pid", 0) or 0)
    raw_entities = tree.get("entities") or []

    entities: list[dict[str, Any]] = []
    fallbacks: list[dict[str, Any]] = []
    seen_eids: set[str] = set()
    seen_fb: set[str] = set()

    for idx, ent in enumerate(raw_entities):
        ename = str(ent.get("name") or f"entity_{idx}")
        base_eid = _safe_ident(ename, f"entity_{idx}", max_len=50)
        eid = base_eid
        dup_n = 2
        while eid in seen_eids:
            eid = f"{base_eid[:46]}_{dup_n}"
            dup_n += 1
        seen_eids.add(eid)
        info_kv = _parse_info_kv(str(ent.get("info") or ""))
        conditions = ent.get("conditions") or []

        cond_names = {str(c.get("name", "")).lower(): c for c in conditions}
        has_death = any("death" in k for k in cond_names)
        has_hb = any("hb" in k or "heart" in k for k in cond_names)
        death_actions = []
        for k, c in cond_names.items():
            if "death" in k:
                death_actions.extend(str(a) for a in (c.get("actions") or []))
        has_pulse = any("pulse" in a.lower() for a in death_actions)
        has_fallback = any("fallback" in a.lower() or "escalat" in a.lower() for a in death_actions)
        ent_type = info_kv.get("entity type", "ATTACHEDSELF").strip().upper()
        is_self_attach = (ent_type == "ATTACHEDSELF")

        mount_path = f"/dev/aegis/{eid}" if eid != "aegis_sensor_rm" else "/dev/aegis/telemetry"
        fb_id = f"{eid}_fallback"[:64] if eid != "aegis_sensor_rm" else "aegis_fallback_ctl"

        # Parse heartbeat period & marks from /proc/ham/<entity>/.info (e.g., "1.000000000s")
        hb_ms = 1000
        for key in ("heartbeat period", "hbeat period", "hp", "period"):
            if key in info_kv:
                raw_val = info_kv[key].strip().lower()
                m_sec = re.match(r"^(\d+(?:\.\d+)?)\s*s\b", raw_val)
                if m_sec:
                    hb_ms = int(round(float(m_sec.group(1)) * 1000.0))
                    break
                m_int = re.search(r"(\d+)", raw_val)
                if m_int:
                    val = int(m_int.group(1))
                    hb_ms = val // 1_000_000 if val >= 1_000_000 else val
                    break
        hb_ms = max(10, min(60000, hb_ms))
        m_low = re.search(r"(\d+)", info_kv.get("hb low mark", "1"))
        m_high = re.search(r"(\d+)", info_kv.get("hb high mark", "2"))
        hb_low = max(0, min(50, int(m_low.group(1)) if m_low else 1))
        hb_high = max(0, min(50, int(m_high.group(1)) if m_high else 2))

        recovery: dict[str, Any] = {}
        if has_death:
            recovery["on_abnormal_death"] = {
                "action": "restart",
                "max_restarts": 2,
                "window_sec": 30,
                "notify_pulse": has_pulse,
                "escalate_to": fb_id if has_fallback else None,
            }
        if has_hb and is_self_attach:
            recovery["on_heartbeat_missed"] = {
                "action": "restart",
                "max_restarts": 2,
                "window_sec": 30,
                "notify_pulse": has_pulse,
                "escalate_to": fb_id if has_fallback else None,
            }

        entities.append(
            {
                "id": eid,
                "name": eid,
                "kind": "resource_manager",
                "mount_path": mount_path,
                "binary": f"/system/bin/{eid}",
                "args": ["-p", mount_path],
                "self_attach": is_self_attach,
                "heartbeat": {
                    "enabled": bool(has_hb and is_self_attach),
                    "interval_ms": hb_ms,
                    "low_missed": hb_low,
                    "high_missed": hb_high,
                },
                "recovery": recovery,
            }
        )
        if has_fallback and fb_id not in seen_fb:
            seen_fb.add(fb_id)
            fallbacks.append(
                {
                    "id": fb_id,
                    "name": fb_id,
                    "kind": "fallback",
                    "mount_path": mount_path,
                    "binary": f"/system/bin/{fb_id}",
                    "args": ["-p", mount_path],
                    "self_attach": False,
                    "heartbeat": {"enabled": False},
                    "recovery": {},
                }
            )

    doc: dict[str, Any] = {
        "apiVersion": "qnx-ham-studio/v1",
        "metadata": {
            "name": _safe_ident(name, "discovered-qnx8-ham"),
            "target": "qnx800-x86_64-qemu",
            "description": (
                f"Draft topology reverse-discovered from live QNX OS 8.0 /proc/ham "
                f"(HAM PID {ham_pid}, Guardian PID {guardian_pid}). "
                "Observed from /proc/ham: entity names, PIDs, heartbeat period/marks, conditions, actions. "
                "Inferred defaults to verify before deploying: mount_path, binary args, restart window, client specs."
            ),
        },
        "ham": {
            "binary": "/system/bin/ham",
            "guardian": guardian_pid > 0,
            "verbosity": 2,
        },
        "entities": entities + fallbacks,
        "clients": [
            {
                "id": "aegis_ctrl_client" if ent["id"] == "aegis_sensor_rm" else f"{ent['id']}_client",
                "binary": "/system/bin/aegis_ctrl_client" if ent["id"] == "aegis_sensor_rm" else f"/system/bin/{ent['id']}_client",
                "target_entity": ent["id"],
                "target_path": ent["mount_path"],
                "use_ha_reopen": True,
                "recovery_retries": 10,
                "retry_backoff_ms": 250,
                "poll_interval_ms": 200,
            }
            for ent in entities
        ],
    }
    header = (
        "# Draft ha-topology.yaml reverse-discovered from live QNX OS 8.0 /proc/ham\n"
        "# Observed from kernel /proc/ham: entity names, PIDs, heartbeat period/marks, conditions, actions.\n"
        "# Inferred defaults (review before deploying): mount_path, window_sec, fallback binary, clients.\n"
    )
    return header + yaml.safe_dump(doc, sort_keys=False)
