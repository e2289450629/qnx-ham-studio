"""Pydantic schema and hardened YAML loader for QNX-HAM Studio declarative topologies."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import AliasChoices, BaseModel, Field, field_validator

MAX_TOPOLOGY_BYTES = 131_072  # 128 KiB guard against YAML memory/DoS payloads
_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_-]{0,63}\Z")
_POSIX_PATH_RE = re.compile(r"\A/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+-]+)*\Z")
_SAFE_ARG_RE = re.compile(r"\A[A-Za-z0-9._/@:=,+-]{1,128}\Z")


def _validate_posix_path(value: str, field_name: str) -> str:
    if ".." in value.split("/") or not _POSIX_PATH_RE.match(value):
        raise ValueError(
            f"{field_name} must be a normalized absolute POSIX path without '..' or shell metacharacters: {value!r}"
        )
    return value


class MetadataConfig(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    target: str = Field(default="qnx800-x86_64-qemu", max_length=64)
    description: str = Field(default="", max_length=512)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        if not _NAME_RE.match(v):
            raise ValueError(
                f"metadata.name must match {_NAME_RE.pattern} (no slashes, spaces, or quotes): {v!r}"
            )
        return v


class HamDaemonConfig(BaseModel):
    binary: str = Field(default="/system/bin/ham")
    guardian: bool = Field(default=True)
    verbosity: int = Field(default=2, ge=0, le=5)

    @field_validator("binary")
    @classmethod
    def validate_binary(cls, v: str) -> str:
        return _validate_posix_path(v, "ham.binary")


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

    @field_validator("escalate_to")
    @classmethod
    def validate_escalate_to(cls, v: str | None) -> str | None:
        if v is not None and not _IDENT_RE.match(v):
            raise ValueError(f"recovery.escalate_to must match {_IDENT_RE.pattern}: {v!r}")
        return v


class EntityRecoveryConfig(BaseModel):
    on_abnormal_death: RecoveryActionConfig | None = Field(default=None)
    on_heartbeat_missed: RecoveryActionConfig | None = Field(default=None)


class EntityConfig(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., min_length=1, max_length=64)
    kind: Literal["resource_manager", "service", "fallback"] = Field(default="resource_manager")
    mount_path: str | None = Field(default=None)
    binary: str = Field(..., min_length=1)
    args: list[str] = Field(default_factory=list, max_length=32)
    self_attach: bool = Field(default=True)
    heartbeat: HeartbeatConfig = Field(default_factory=HeartbeatConfig)
    recovery: EntityRecoveryConfig = Field(default_factory=EntityRecoveryConfig)

    @field_validator("id", "name")
    @classmethod
    def validate_ident(cls, v: str) -> str:
        if not _IDENT_RE.match(v):
            raise ValueError(
                f"Entity identifier must match {_IDENT_RE.pattern} (safe C/filename identifier): {v!r}"
            )
        return v

    @field_validator("binary")
    @classmethod
    def validate_binary(cls, v: str) -> str:
        return _validate_posix_path(v, "entity.binary")

    @field_validator("mount_path")
    @classmethod
    def validate_mount_path(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_posix_path(v, "entity.mount_path")

    @field_validator("args")
    @classmethod
    def validate_args(cls, v: list[str]) -> list[str]:
        for arg in v:
            if not _SAFE_ARG_RE.match(arg):
                raise ValueError(
                    f"Entity arg contains disallowed characters or whitespace: {arg!r}"
                )
        return v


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

    @field_validator("id", "target_entity")
    @classmethod
    def validate_ident(cls, v: str) -> str:
        if not _IDENT_RE.match(v):
            raise ValueError(f"Client identifier must match {_IDENT_RE.pattern}: {v!r}")
        return v

    @field_validator("binary")
    @classmethod
    def validate_binary(cls, v: str) -> str:
        return _validate_posix_path(v, "client.binary")

    @field_validator("target_path")
    @classmethod
    def validate_target_path(cls, v: str) -> str:
        return _validate_posix_path(v, "client.target_path")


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
    entities: list[EntityConfig] = Field(default_factory=list, max_length=64)
    clients: list[ClientConfig] = Field(default_factory=list, max_length=64)
    verification: VerificationConfig = Field(default_factory=VerificationConfig)

    def entity_map(self) -> dict[str, EntityConfig]:
        out: dict[str, EntityConfig] = {}
        for entity in self.entities:
            out.setdefault(entity.id, entity)
        return out


def load_topology(path: str | Path) -> TopologySpec:
    """Parse and validate a QNX-HAM Studio YAML topology file."""
    raw_bytes = Path(path).read_bytes()
    if len(raw_bytes) > MAX_TOPOLOGY_BYTES:
        raise ValueError(f"Topology YAML exceeds maximum size ({MAX_TOPOLOGY_BYTES} bytes).")
    return load_topology_text(raw_bytes.decode("utf-8"))


def load_topology_text(raw_text: str) -> TopologySpec:
    """Parse and validate a YAML topology string safely (bounded size, no YAML alias bombs)."""
    if len(raw_text.encode("utf-8")) > MAX_TOPOLOGY_BYTES:
        raise ValueError(f"Topology YAML exceeds maximum size ({MAX_TOPOLOGY_BYTES} bytes).")
    # Use PyYAML's lexer without expanding aliases: zero false positives on comments/strings
    for token in yaml.scan(raw_text):
        if isinstance(token, (yaml.AnchorToken, yaml.AliasToken)):
            raise ValueError("YAML anchors/aliases are disallowed in declarative HA topologies.")
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError("Topology YAML must deserialize to a mapping object.")
    return TopologySpec.model_validate(data)
