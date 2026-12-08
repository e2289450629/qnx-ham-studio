"""Deterministic 12-rule SPOF and QNX 8.0 HAM/HA correctness static auditor."""

from __future__ import annotations

import copy
import difflib
from dataclasses import dataclass, field
from typing import Any, Literal

import yaml

from .schema import TopologySpec

Severity = Literal["ERROR", "WARNING"]
QNX8_HAMHBEATMIN_MS = 1000  # <ha/ham.h>: #define HAMHBEATMIN 1000000000UL


@dataclass
class AuditFinding:
    rule_id: str
    severity: Severity
    path: str
    title: str
    detail: str
    qnx_api_ref: str
    suggested_fix: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "title": self.title,
            "detail": self.detail,
            "qnx_api_ref": self.qnx_api_ref,
            "suggested_fix": self.suggested_fix,
        }


@dataclass
class AuditReport:
    topology_name: str
    passed: bool
    error_count: int
    warning_count: int
    findings: list[AuditFinding] = field(default_factory=list)
    repaired_yaml: str = ""
    unified_diff: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "topology_name": self.topology_name,
            "passed": self.passed,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
            "repaired_yaml": self.repaired_yaml,
            "unified_diff": self.unified_diff,
        }


def audit_topology(spec: TopologySpec, original_yaml: str | None = None) -> AuditReport:
    """Run all 12 QNX OS 8.0 HAM & HA-reopen static resilience rules and compute a repair diff."""
    findings: list[AuditFinding] = []
    entities = spec.entity_map()
    repaired = copy.deepcopy(spec.model_dump())

    # Index repaired entities by list index (never overwrite duplicates) + first-occurrence map by id
    rep_entity_list: list[dict[str, Any]] = repaired["entities"]
    rep_entities_by_id: dict[str, dict[str, Any]] = {}
    for rep_e in rep_entity_list:
        rep_entities_by_id.setdefault(rep_e["id"], rep_e)

    # HAM001: HAM Guardian protection
    if not spec.ham.guardian:
        findings.append(
            AuditFinding(
                rule_id="HAM001",
                severity="ERROR",
                path="ham.guardian",
                title="HAM Guardian self-resurrection is disabled",
                detail=(
                    "Without HAM Guardian mirroring (DCMD_HAM_GUARDATTACH), terminating /system/bin/ham "
                    "turns the High Availability Manager itself into a single point of failure."
                ),
                qnx_api_ref="ham + DCMD_HAM_GUARDATTACH / _GUARDIANPROCHAMDEATHPULSECODE",
                suggested_fix="Set ham.guardian: true",
            )
        )
        repaired["ham"]["guardian"] = True

    # HAM005: Must declare at least one managed entity
    if not spec.entities:
        findings.append(
            AuditFinding(
                rule_id="HAM005",
                severity="ERROR",
                path="entities",
                title="Topology declares zero HAM-managed entities",
                detail="At least one resource_manager or service entity must be declared for HAM supervision.",
                qnx_api_ref="ham_attach() / ham_attach_self()",
                suggested_fix="Declare at least one resource_manager entity under entities[].",
            )
        )

    reserved_ids = {"all", "clean", "Makefile", "ham_generated_config", "qnx_ha_client", "launch_qnx_ham"}
    external_supervisor_ids = {
        f"{e.id}_supervisor" for e in spec.entities if e.kind != "fallback" and not e.self_attach
    }
    all_orig_client_ids = {c.id for c in spec.clients}
    all_orig_names = {e.name for e in spec.entities}

    fallback_candidates = [e.id for e in spec.entities if e.kind == "fallback"]
    claimed_fallbacks: set[str] = set()
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    used_repaired_ids: set[str] = set()
    used_repaired_names: set[str] = set()
    id_renames: dict[str, str] = {}

    def _pick_unique_entity_id(base_id: str, suffix_seed: str) -> str:
        forbidden = used_repaired_ids | set(entities) | reserved_ids | external_supervisor_ids | all_orig_client_ids
        cand = f"{base_id[: max(1, 64 - len(suffix_seed))]}{suffix_seed}"
        counter = 1
        while cand in forbidden:
            counter += 1
            ext = f"{suffix_seed}_{counter}"
            cand = f"{base_id[: max(1, 64 - len(ext))]}{ext}"
        return cand

    def _pick_fallback(desired_mount: str | None) -> str | None:
        if not fallback_candidates:
            return None
        if desired_mount:
            for fb_id in fallback_candidates:
                if rep_entities_by_id[fb_id].get("mount_path") == desired_mount:
                    return fb_id
        for fb_id in fallback_candidates:
            if fb_id not in claimed_fallbacks:
                return fb_id
        return fallback_candidates[0]

    for idx, ent in enumerate(spec.entities):
        epath = f"entities[{idx}] ({ent.id})"
        rep_ent = rep_entity_list[idx]

        if ent.id in seen_ids:
            new_id = _pick_unique_entity_id(ent.id, f"_{idx}")
            findings.append(
                AuditFinding(
                    rule_id="HAM005",
                    severity="ERROR",
                    path=f"{epath}.id",
                    title="Duplicate HAM entity identifier",
                    detail=f"Entity id '{ent.id}' appears more than once in the topology.",
                    qnx_api_ref="ham_attach() / ham_attach_self()",
                    suggested_fix=f"Rename duplicate entity id to unique identifier '{new_id}'.",
                )
            )
            rep_ent["id"] = new_id
            if rep_ent.get("name") == ent.id:
                rep_ent["name"] = new_id
        elif ent.id in reserved_ids or ent.id in external_supervisor_ids:
            new_id = _pick_unique_entity_id(ent.id, "_svc")
            reason = (
                "collides with reserved Makefile or generated header targets"
                if ent.id in reserved_ids
                else "collides with a generated external supervisor binary (<entity>_supervisor)"
            )
            findings.append(
                AuditFinding(
                    rule_id="HAM005",
                    severity="ERROR",
                    path=f"{epath}.id",
                    title="Entity id collides with a reserved build or supervisor identifier",
                    detail=f"Entity id '{ent.id}' {reason}.",
                    qnx_api_ref="qnx-ham generate Makefile",
                    suggested_fix=f"Rename entity id to '{new_id}'.",
                )
            )
            rep_ent["id"] = new_id
            id_renames[ent.id] = new_id
        seen_ids.add(ent.id)
        used_repaired_ids.add(rep_ent["id"])

        if (ent.name in seen_names or rep_ent["name"] in used_repaired_names):
            counter = 0
            suffix = f"_{idx}"
            new_name = f"{ent.name[: max(1, 64 - len(suffix))]}{suffix}"
            while new_name in used_repaired_names or new_name in all_orig_names:
                counter += 1
                suffix = f"_{idx}_{counter}"
                new_name = f"{ent.name[: max(1, 64 - len(suffix))]}{suffix}"
            findings.append(
                AuditFinding(
                    rule_id="HAM005",
                    severity="ERROR",
                    path=f"{epath}.name",
                    title="Duplicate HAM entity name in /proc/ham namespace",
                    detail=f"HAM indexes entities by name; duplicate entity name '{ent.name}' causes EEXIST collisions.",
                    qnx_api_ref="ham_attach() / ham_attach_self()",
                    suggested_fix=f"Rename duplicate entity name to '{new_name}'.",
                )
            )
            rep_ent["name"] = new_name
        seen_names.add(ent.name)
        used_repaired_names.add(rep_ent["name"])

        if not ent.self_attach and ent.heartbeat.enabled:
            findings.append(
                AuditFinding(
                    rule_id="HAM002",
                    severity="ERROR",
                    path=f"{epath}.heartbeat.enabled",
                    title="External black-box entity (self_attach: false) cannot emit ham_heartbeat()",
                    detail=(
                        f"Entity '{ent.id}' sets self_attach: false with heartbeat.enabled: true. "
                        "On QNX OS 8.0, ham_heartbeat() requires the process itself to call ham_attach_self()."
                    ),
                    qnx_api_ref="ham_attach() vs ham_attach_self() / ham_heartbeat()",
                    suggested_fix="Set heartbeat.enabled: false for external black-box binaries, or set self_attach: true.",
                )
            )
            rep_ent["heartbeat"]["enabled"] = False

        # HAM005: Resource Manager mount_path validation
        if ent.kind == "resource_manager":
            if not ent.mount_path or not ent.mount_path.startswith("/dev/"):
                fixed_mount = f"/dev/aegis/{rep_ent['id']}"
                findings.append(
                    AuditFinding(
                        rule_id="HAM005",
                        severity="ERROR",
                        path=f"{epath}.mount_path",
                        title="Resource Manager mount_path must live under /dev/",
                        detail=(
                            f"Entity '{ent.id}' uses mount_path='{ent.mount_path}'. "
                            "QNX Resource Managers should attach under /dev/* so HA clients "
                            "can deterministically waitfor() and reopen the namespace."
                        ),
                        qnx_api_ref="resmgr_attach() / ham_action_waitfor()",
                        suggested_fix=f"Set mount_path: {fixed_mount}",
                    )
                )
                rep_ent["mount_path"] = fixed_mount

        # HAM010: Critical self-attaching resource manager missing heartbeat
        if ent.kind == "resource_manager" and ent.self_attach and not ent.heartbeat.enabled:
            findings.append(
                AuditFinding(
                    rule_id="HAM010",
                    severity="WARNING",
                    path=f"{epath}.heartbeat.enabled",
                    title="Resource Manager has no liveness heartbeat",
                    detail=(
                        f"Entity '{ent.id}' relies only on process death detection. A deadlocked or "
                        "frozen process stays alive in /proc and will never trigger CONDDEATH."
                    ),
                    qnx_api_ref="ham_heartbeat() / CONDHBEATMISSEDHIGH",
                    suggested_fix="Enable heartbeat with interval_ms: 1000, low_missed: 1, high_missed: 2",
                )
            )
            rep_ent["heartbeat"]["enabled"] = True
            rep_ent["heartbeat"]["interval_ms"] = QNX8_HAMHBEATMIN_MS
            rep_ent["heartbeat"]["low_missed"] = 1
            rep_ent["heartbeat"]["high_missed"] = 2

        # HAM002 / HAM003 / HAM004: Real QNX 8.0 <ha/ham.h> HAMHBEATMIN & miss threshold rules
        if ent.heartbeat.enabled:
            hb = ent.heartbeat
            if hb.interval_ms < QNX8_HAMHBEATMIN_MS:
                findings.append(
                    AuditFinding(
                        rule_id="HAM002",
                        severity="ERROR",
                        path=f"{epath}.heartbeat.interval_ms",
                        title=f"Heartbeat interval violates QNX 8.0 HAMHBEATMIN ({QNX8_HAMHBEATMIN_MS} ms)",
                        detail=(
                            f"interval_ms={hb.interval_ms} is below QNX OS 8.0 <ha/ham.h> "
                            f"HAMHBEATMIN (1000000000UL ns = {QNX8_HAMHBEATMIN_MS} ms). "
                            "ham_attach_self() rejects sub-second heartbeat periods with EINVAL."
                        ),
                        qnx_api_ref="<ha/ham.h> HAMHBEATMIN / ham_attach_self()",
                        suggested_fix=f"Set interval_ms: {QNX8_HAMHBEATMIN_MS}",
                    )
                )
                rep_ent["heartbeat"]["interval_ms"] = QNX8_HAMHBEATMIN_MS

            if hb.low_missed >= hb.high_missed or hb.high_missed < 1:
                fixed_low = 1
                fixed_high = max(2, hb.low_missed + 1 if hb.low_missed < 5 else 2)
                findings.append(
                    AuditFinding(
                        rule_id="HAM004",
                        severity="ERROR",
                        path=f"{epath}.heartbeat.low_missed",
                        title="Heartbeat low_missed (hpdl) >= high_missed (hpdh)",
                        detail=(
                            f"low_missed ({hb.low_missed}) must be strictly smaller than "
                            f"high_missed ({hb.high_missed}) so CONDHBEATMISSEDLOW fires "
                            "before CONDHBEATMISSEDHIGH escalates to restart."
                        ),
                        qnx_api_ref="ham_attach_self(ename, hp, hpdl, hpdh, flags)",
                        suggested_fix=f"Set low_missed: {fixed_low}, high_missed: {fixed_high}",
                    )
                )
                rep_ent["heartbeat"]["low_missed"] = fixed_low
                rep_ent["heartbeat"]["high_missed"] = fixed_high
            elif hb.high_missed < 2:
                findings.append(
                    AuditFinding(
                        rule_id="HAM003",
                        severity="WARNING",
                        path=f"{epath}.heartbeat.high_missed",
                        title="Heartbeat high_missed tolerance below 2 beats",
                        detail=(
                            f"high_missed={hb.high_missed} leaves no single-beat jitter margin under "
                            "transient CPU contention or QEMU emulation."
                        ),
                        qnx_api_ref="CONDHBEATMISSEDHIGH",
                        suggested_fix="Set low_missed: 1, high_missed: 2",
                    )
                )
                rep_ent["heartbeat"]["low_missed"] = 1
                rep_ent["heartbeat"]["high_missed"] = 2

        # HAM007: Resource Manager must define on_abnormal_death recovery
        if ent.kind == "resource_manager" and ent.recovery.on_abnormal_death is None:
            fixed_fb = _pick_fallback(rep_ent.get("mount_path"))
            findings.append(
                AuditFinding(
                    rule_id="HAM007",
                    severity="ERROR",
                    path=f"{epath}.recovery.on_abnormal_death",
                    title="Resource Manager lacks CONDDEATH recovery policy",
                    detail=(
                        f"Entity '{ent.id}' defines no on_abnormal_death recovery action. "
                        "A SIGKILL or SIGSEGV crash will leave /dev/* permanently unmounted."
                    ),
                    qnx_api_ref="ham_condition(CONDDEATH) / ham_action_restart()",
                    suggested_fix="Configure on_abnormal_death with action: restart, max_restarts: 2, and a fallback target.",
                )
            )
            rep_ent["recovery"]["on_abnormal_death"] = {
                "action": "restart",
                "max_restarts": 2,
                "window_sec": 30,
                "notify_pulse": True,
                "escalate_to": fixed_fb,
            }
            if fixed_fb and rep_ent.get("mount_path") and fixed_fb not in claimed_fallbacks:
                rep_entities_by_id[fixed_fb]["mount_path"] = rep_ent["mount_path"]
                claimed_fallbacks.add(fixed_fb)

        # HAM007 / HAM008 / HAM009: Bounded recovery and escalation validation
        for cond_key in ("on_abnormal_death", "on_heartbeat_missed"):
            rec = getattr(ent.recovery, cond_key)
            if rec is None:
                continue
            rpath = f"{epath}.recovery.{cond_key}"
            rep_rec = rep_ent["recovery"][cond_key]

            if rec.action == "restart" and (rec.max_restarts <= 0 or rec.max_restarts > 10):
                findings.append(
                    AuditFinding(
                        rule_id="HAM007",
                        severity="ERROR",
                        path=f"{rpath}.max_restarts",
                        title="Restart budget is disabled (0) or unbounded (>10)",
                        detail=(
                            f"{cond_key}.max_restarts={rec.max_restarts} either prevents automated "
                            "restart or risks an infinite crash-loop instead of escalating to fallback."
                        ),
                        qnx_api_ref="ham_action_restart() / ham_action_execute()",
                        suggested_fix="Set max_restarts between 1 and 5 (recommended: 2) with a fallback target.",
                    )
                )
                rep_rec["max_restarts"] = 2

            if rec.action == "restart" and not rec.escalate_to and fallback_candidates:
                fixed_fb = _pick_fallback(rep_ent.get("mount_path"))
                findings.append(
                    AuditFinding(
                        rule_id="HAM008",
                        severity="WARNING",
                        path=f"{rpath}.escalate_to",
                        title="Restart policy has no safe-fallback escalation target",
                        detail=(
                            f"{cond_key} restarts '{ent.id}' without naming a fallback entity "
                            "when the restart budget is exhausted."
                        ),
                        qnx_api_ref="ham_action_execute() / ham_action_fail_execute()",
                        suggested_fix=f"Set escalate_to: {fixed_fb}",
                    )
                )
                rep_rec["escalate_to"] = fixed_fb
                if fixed_fb and rep_ent.get("mount_path") and fixed_fb not in claimed_fallbacks:
                    rep_entities_by_id[fixed_fb]["mount_path"] = rep_ent["mount_path"]
                    claimed_fallbacks.add(fixed_fb)
            elif rec.escalate_to:
                target_fb = entities.get(rec.escalate_to)
                if target_fb is None or target_fb.kind != "fallback":
                    fixed_fb = _pick_fallback(rep_ent.get("mount_path"))
                    findings.append(
                        AuditFinding(
                            rule_id="HAM008",
                            severity="ERROR",
                            path=f"{rpath}.escalate_to",
                            title="Escalation target missing or not a fallback entity",
                            detail=(
                                f"escalate_to='{rec.escalate_to}' does not reference a valid "
                                "entity with kind: fallback."
                            ),
                            qnx_api_ref="ham_action_execute() / ham_action_fail_execute()",
                            suggested_fix=(
                                f"Set escalate_to: {fixed_fb}"
                                if fixed_fb
                                else "Declare a fallback entity and point escalate_to to it."
                            ),
                        )
                    )
                    rep_rec["escalate_to"] = fixed_fb
                    if fixed_fb and rep_ent.get("mount_path") and fixed_fb not in claimed_fallbacks:
                        rep_entities_by_id[fixed_fb]["mount_path"] = rep_ent["mount_path"]
                        claimed_fallbacks.add(fixed_fb)
                else:
                    desired_mount = rep_ent.get("mount_path")
                    fb_rep = rep_entities_by_id[target_fb.id]
                    if desired_mount and fb_rep.get("mount_path") != desired_mount:
                        findings.append(
                            AuditFinding(
                                rule_id="HAM009",
                                severity="WARNING",
                                path=f"entities ({target_fb.id}).mount_path",
                                title="Fallback mount_path differs from primary Resource Manager",
                                detail=(
                                    f"Fallback '{target_fb.id}' mounts '{target_fb.mount_path}' while "
                                    f"primary '{ent.id}' mounts '{desired_mount}'. Clients reopening "
                                    "the primary path cannot transparently fail over."
                                ),
                                qnx_api_ref="resmgr_attach() / qnx_ha_reopen()",
                                suggested_fix=f"Align {target_fb.id}.mount_path to {desired_mount}",
                            )
                        )
                        if target_fb.id not in claimed_fallbacks:
                            fb_rep["mount_path"] = desired_mount
                            claimed_fallbacks.add(target_fb.id)
                    elif desired_mount:
                        claimed_fallbacks.add(target_fb.id)

    # Propagate renamed entity IDs into escalate_to links so repaired_yaml remains referentially intact
    if id_renames:
        for rep_e in rep_entity_list:
            rec_map = rep_e.get("recovery") or {}
            for cond_key in ("on_abnormal_death", "on_heartbeat_missed"):
                cond_obj = rec_map.get(cond_key)
                if isinstance(cond_obj, dict) and cond_obj.get("escalate_to") in id_renames:
                    cond_obj["escalate_to"] = id_renames[cond_obj["escalate_to"]]

    # Client rules: HAM005 (id collision) / HAM006 / HAM011 / HAM012
    taken_target_ids = {e["id"] for e in rep_entity_list} | {
        f"{e['id']}_supervisor" for e in rep_entity_list if e.get("kind") != "fallback" and not e.get("self_attach", True)
    }
    seen_client_ids: set[str] = set()
    for idx, client in enumerate(spec.clients):
        cpath = f"clients[{idx}] ({client.id})"
        rep_client = repaired["clients"][idx]
        if client.id in reserved_ids or client.id in taken_target_ids or client.id in seen_client_ids:
            suffix = f"_cli_{idx}"
            fixed_cid = f"{client.id[: max(1, 64 - len(suffix))]}{suffix}"
            counter = 1
            while fixed_cid in reserved_ids or fixed_cid in taken_target_ids or fixed_cid in seen_client_ids or fixed_cid in all_orig_client_ids:
                counter += 1
                suffix = f"_cli_{idx}_{counter}"
                fixed_cid = f"{client.id[: max(1, 64 - len(suffix))]}{suffix}"
            findings.append(
                AuditFinding(
                    rule_id="HAM005",
                    severity="ERROR",
                    path=f"{cpath}.id",
                    title="Client id collides with an entity, another client, or reserved build target",
                    detail=(
                        f"Client id '{client.id}' collides with an existing entity/client or reserved "
                        "Makefile target, which would overwrite generated C11 source files."
                    ),
                    qnx_api_ref="qnx-ham generate scaffold namespace",
                    suggested_fix=f"Rename client id to unique identifier '{fixed_cid}'.",
                )
            )
            rep_client["id"] = fixed_cid
        seen_client_ids.add(client.id)
        taken_target_ids.add(rep_client["id"])
        target_ent = entities.get(client.target_entity)
        if rep_client.get("target_entity") in id_renames:
            rep_client["target_entity"] = id_renames[rep_client["target_entity"]]

        if target_ent is None:
            findings.append(
                AuditFinding(
                    rule_id="HAM011",
                    severity="ERROR",
                    path=f"{cpath}.target_entity",
                    title="Client targets an undefined HAM entity",
                    detail=f"Client '{client.id}' references unknown entity '{client.target_entity}'.",
                    qnx_api_ref="qnx_ha_open() / dup2()",
                    suggested_fix="Set target_entity to a declared entity id.",
                )
            )
        else:
            expected_mount = rep_entities_by_id[target_ent.id]["mount_path"]
            if expected_mount and client.target_path != expected_mount:
                findings.append(
                    AuditFinding(
                        rule_id="HAM011",
                        severity="ERROR",
                        path=f"{cpath}.target_path",
                        title="Client target_path does not match Resource Manager mount_path",
                        detail=(
                            f"Client '{client.id}' opens '{client.target_path}', but "
                            f"'{target_ent.id}' attaches '{expected_mount}'."
                        ),
                        qnx_api_ref="resmgr_attach() / open()",
                        suggested_fix=f"Set target_path: {expected_mount}",
                    )
                )
                rep_client["target_path"] = expected_mount

            if target_ent.kind == "resource_manager" and not client.use_ha_reopen:
                findings.append(
                    AuditFinding(
                        rule_id="HAM006",
                        severity="ERROR",
                        path=f"{cpath}.use_ha_reopen",
                        title="Client lacks HA FD-preserving transparent recovery",
                        detail=(
                            f"Client '{client.id}' communicates with Resource Manager '{target_ent.id}' "
                            "with use_ha_reopen: false. When HAM restarts the server, plain file "
                            "descriptors return EBADF/ESRCH and the client fails."
                        ),
                        qnx_api_ref="qnx_ha_reopen() (dup2) + ham_action_notify_pulse()",
                        suggested_fix="Set use_ha_reopen: true and recovery_retries >= 6",
                    )
                )
                rep_client["use_ha_reopen"] = True

        if client.use_ha_reopen or rep_client["use_ha_reopen"]:
            if client.recovery_retries < 2:
                findings.append(
                    AuditFinding(
                        rule_id="HAM012",
                        severity="WARNING",
                        path=f"{cpath}.recovery_retries",
                        title="Client recovery_retries is too low for HAM restart handoff",
                        detail=(
                            f"recovery_retries={client.recovery_retries} risks failing if reopen "
                            "runs before the restarted Resource Manager completes resmgr_attach()."
                        ),
                        qnx_api_ref="ham_action_waitfor() / qnx_ha_reopen()",
                        suggested_fix="Set recovery_retries: 8 and retry_backoff_ms: 250",
                    )
                )
                rep_client["recovery_retries"] = 8
                rep_client["retry_backoff_ms"] = max(client.retry_backoff_ms, 250)

    error_count = sum(1 for f in findings if f.severity == "ERROR")
    warning_count = sum(1 for f in findings if f.severity == "WARNING")

    src_yaml = (
        original_yaml
        if original_yaml is not None
        else yaml.safe_dump(spec.model_dump(), sort_keys=False)
    )
    repaired_yaml = yaml.safe_dump(repaired, sort_keys=False)
    diff_lines = list(
        difflib.unified_diff(
            src_yaml.splitlines(),
            repaired_yaml.splitlines(),
            fromfile=f"{spec.metadata.name}.yaml (current)",
            tofile=f"{spec.metadata.name}.yaml (repaired)",
            lineterm="",
        )
    )

    return AuditReport(
        topology_name=spec.metadata.name,
        passed=(error_count == 0),
        error_count=error_count,
        warning_count=warning_count,
        findings=findings,
        repaired_yaml=repaired_yaml,
        unified_diff="\n".join(diff_lines),
    )
