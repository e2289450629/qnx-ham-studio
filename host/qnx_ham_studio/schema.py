"""Pydantic schema and YAML loader for QNX-HAM Studio declarative topologies."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import AliasChoices, BaseModel, Field


class MetadataConfig(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    target: str = Field(default="qnx800-x86_64-qemu")
    description: str = Field(default="")


class HamDaemonConfig(BaseModel):
    binary: str = Field(default="/usr/sbin/ham")
    guardian: bool = Field(default=True)
    verbosity: int = Field(default=2, ge=0, le=5)


class HeartbeatConfig(BaseModel):
    """Maps directly to QNX 8.0 <ha/ham.h> ham_attach_self(ename, hp, hpdl, hpdh, flags)."""

    enabled: bool = Field(default=False)
    interval_ms: int = Field(default=1000, ge=10, le=60000)
    low_missed: int = Field(default=1, ge=0, le=50)
    high_missed: int = Field(default=2, ge=0, le=50)


class RecoveryActionConfig(BaseModel):
    action: Literal["restart", "execute", "notify_only"] = Field(default="restart")
    max_restarts: int = Field(default=2, ge=0, le=100)
    window_sec: int = Field(default=30, ge=1, le=3600)
    notify_pulse: bool = Field(default=True)
    escalate_to: str | None = Field(default=None)


class EntityRecoveryConfig(BaseModel):
    on_abnormal_death: RecoveryActionConfig | None = Field(default=None)
    on_heartbeat_missed: RecoveryActionConfig | None = Field(default=None)


class EntityConfig(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=64)
    kind: Literal["resource_manager", "service", "fallback"] = Field(default="resource_manager")
    mount_path: str | None = Field(default=None)
    binary: str = Field(..., min_length=1)
    args: list[str] = Field(default_factory=list)
    self_attach: bool = Field(default=True)
    heartbeat: HeartbeatConfig = Field(default_factory=HeartbeatConfig)
    recovery: EntityRecoveryConfig = Field(default_factory=EntityRecoveryConfig)


class ClientConfig(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    binary: str = Field(..., min_length=1)
    target_entity: str = Field(..., min_length=1)
    target_path: str = Field(..., min_length=1)
    use_ha_reopen: bool = Field(
        default=True,
        validation_alias=AliasChoices("use_ha_reopen", "use_libha"),
    )
    recovery_retries: int = Field(default=8, ge=0, le=50)
    retry_backoff_ms: int = Field(default=250, ge=10, le=10000)
    poll_interval_ms: int = Field(default=300, ge=20, le=10000)


class VerificationConfig(BaseModel):
    trials_per_scenario: int = Field(default=10, ge=1, le=100)
    scenarios: list[str] = Field(
        default_factory=lambda: [
            "sigkill_resmgr",
            "sigsegv_resmgr",
            "heartbeat_deadlock",
            "crash_loop_escalation",
            "kill_ham_guardian",
            "procfs_hygiene_audit",
        ]
    )


class TopologySpec(BaseModel):
    apiVersion: Literal["qnx-ham-studio/v1"] = Field(default="qnx-ham-studio/v1")
    metadata: MetadataConfig
    ham: HamDaemonConfig = Field(default_factory=HamDaemonConfig)
    entities: list[EntityConfig] = Field(default_factory=list)
    clients: list[ClientConfig] = Field(default_factory=list)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)

    def entity_map(self) -> dict[str, EntityConfig]:
        return {entity.id: entity for entity in self.entities}


def load_topology(path: str | Path) -> TopologySpec:
    """Parse and validate a QNX-HAM Studio YAML topology file."""
    raw_text = Path(path).read_text(encoding="utf-8")
    return load_topology_text(raw_text)


def load_topology_text(raw_text: str) -> TopologySpec:
    """Parse and validate a YAML topology string."""
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Topology YAML must deserialize to a mapping object.")
    return TopologySpec.model_validate(data)
