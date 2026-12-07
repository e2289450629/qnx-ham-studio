"""Live QEMU + QNX OS 8.0 TCP/Serial bridge for QNX-HAM Studio."""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def default_qemu_binary() -> str:
    found = shutil.which("qemu-system-x86_64")
    if found:
        return found
    pf = os.environ.get("ProgramFiles")
    if pf:
        win_default = Path(pf) / "qemu" / "qemu-system-x86_64.exe"
        if win_default.exists():
            return str(win_default)
    return "qemu-system-x86_64"


def default_vm_dir() -> str:
    return str(Path.home() / "qnx-vm" / "qnx800-ham-qemu")


def default_agent_token() -> str:
    return os.environ.get("QNX_HAM_AGENT_TOKEN", "").strip()


@dataclass
class QemuConfig:
    qemu_binary: str = field(default_factory=default_qemu_binary)
    vm_dir: str = field(default_factory=default_vm_dir)
    serial_port: int = 4444
    agent_port: int = 5555
    ssh_port: int = 2222
    memory: str = "2G"
    smp: int = 2
    cpu: str = "max"
    agent_token: str = field(default_factory=default_agent_token)


class QnxQemuSession:
    """Manages a live QNX OS 8.0 x86_64 guest inside QEMU and communicates via serial + authenticated TCP agent."""

    def __init__(self, cfg: QemuConfig | None = None) -> None:
        self.cfg = cfg or QemuConfig()
        if not self.cfg.agent_token:
            # Auto-generate an ephemeral 128-bit session token for authenticated TCP chaos commands
            self.cfg.agent_token = secrets.token_hex(16)
        self.proc: subprocess.Popen[bytes] | None = None
        self.serial_sock: socket.socket | None = None
        self.console_log: list[str] = []

    def start(self, boot_timeout: float = 60.0) -> None:
        vm = Path(self.cfg.vm_dir)
        ifs = vm / "output" / "ifs.bin"
        disk = vm / "output" / "disk-qemu"
        if not ifs.exists() or not disk.exists():
            raise FileNotFoundError(
                f"QNX QEMU image artifacts missing in {vm / 'output'}. Run mkqnximage first."
            )

        cmd = [
            self.cfg.qemu_binary,
            "-m", self.cfg.memory,
            "-smp", str(self.cfg.smp),
            "-cpu", self.cfg.cpu,
            "-kernel", str(ifs),
            "-drive", f"file={disk},format=raw,if=ide",
            "-netdev",
            f"user,id=net0,hostfwd=tcp:127.0.0.1:{self.cfg.agent_port}-:5555,"
            f"hostfwd=tcp:127.0.0.1:{self.cfg.ssh_port}-:22",
            "-device", "virtio-net-pci,netdev=net0",
            "-nographic",
            "-serial", f"tcp:127.0.0.1:{self.cfg.serial_port},server,nowait",
            "-monitor", "none",
        ]
        # Redirect stdio to DEVNULL to prevent OS pipe-buffer deadlocks during long runs
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        sock: socket.socket | None = None
        for _ in range(60):
            try:
                sock = socket.create_connection(("127.0.0.1", self.cfg.serial_port), timeout=2.0)
                break
            except OSError:
                time.sleep(0.2)
        if sock is None:
            self.stop()
            raise RuntimeError(f"Failed to connect to QEMU serial TCP :{self.cfg.serial_port}")
        sock.settimeout(0.3)
        self.serial_sock = sock

        deadline = time.time() + boot_timeout
        buf = ""
        while time.time() < deadline:
            buf += self._drain(0.3)
            if "Startup complete" in buf:
                self._drain(1.2)
                return
        self.stop()
        raise TimeoutError("Timed out waiting for QNX OS 8.0 'Startup complete' on serial console.")

    def _drain(self, sec: float = 0.4) -> str:
        if self.serial_sock is None:
            return ""
        end = time.time() + sec
        out = ""
        while time.time() < end:
            try:
                chunk = self.serial_sock.recv(4096)
                if not chunk:
                    break
                text = chunk.decode("utf-8", errors="replace")
                out += text
                self.console_log.append(text)
            except socket.timeout:
                pass
        return out

    def sh(self, command: str, timeout: float = 12.0) -> str:
        if self.serial_sock is None:
            raise RuntimeError("QEMU serial socket is not connected.")
        ts_id = int(time.time() * 100000)
        marker = f"__QNX_DONE_{ts_id}__"
        # Split the echoed marker literal in shell quotes so ksh command-line echo never triggers early return
        self.serial_sock.sendall((f'{command}; echo "__QNX_""DONE_{ts_id}__"\n').encode("utf-8"))
        out = ""
        end = time.time() + timeout
        while time.time() < end:
            out += self._drain(0.15)
            if marker in out:
                break
        return out

    def raw_agent_cmd(self, wire_line: str) -> dict[str, Any]:
        """Send an exact single-line command to the target TCP agent without adding AUTH prefix."""
        with socket.create_connection(("127.0.0.1", self.cfg.agent_port), timeout=5.0) as s:
            s.sendall((wire_line.strip() + "\n").encode("utf-8"))
            chunks: list[bytes] = []
            while True:
                part = s.recv(4096)
                if not part:
                    break
                chunks.append(part)
            raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
            if not raw:
                raise RuntimeError("Empty response from QNX target agent.")
            return json.loads(raw)

    def agent_cmd(self, command: str, retries: int = 6) -> dict[str, Any]:
        wire = f"AUTH {self.cfg.agent_token} {command.strip()}" if self.cfg.agent_token else command.strip()
        last_err: Exception | None = None
        for _ in range(retries):
            try:
                return self.raw_agent_cmd(wire)
            except Exception as exc:
                last_err = exc
                time.sleep(0.25)
        raise RuntimeError(f"QNX target agent command '{command}' failed: {last_err}")

    def sh_clean(self, command: str, timeout: float = 12.0) -> str:
        """Run a command over serial and strip prompt/echo/done markers."""
        raw = self.sh(command, timeout=timeout)
        lines: list[str] = []
        for line in raw.replace("\r", "").splitlines():
            s = line.strip()
            if not s or "__QNX_DONE_" in s:
                continue
            if s.startswith("# ") and command[:20] in s:
                continue
            if s == "#":
                continue
            lines.append(line)
        return "\n".join(lines).strip()

    def bootstrap_stack(self, managed: bool = True, max_restarts: int = 2) -> dict[str, Any]:
        """Reset all demo processes cleanly (using hamctrl -stop first) and boot managed or unguarded stack."""
        self.sh(
            "/system/bin/hamctrl -stop 2>/dev/null; sleep 0.4; "
            "slay -f aegis_ctrl_client aegis_sensor_rm aegis_fallback_ctl ham_studio_agent ham 2>/dev/null; "
            "rm -f /tmp/aegis_restart_state.txt /tmp/aegis_events.jsonl /tmp/aegis_client_status.json /tmp/aegis_pulse_sub.txt /tmp/ham.log"
        )
        time.sleep(0.6)
        if managed:
            self.sh("/system/bin/ham -vv -f /tmp/ham.log >/dev/null 2>&1 & sleep 1")
            self.sh(
                f"/system/bin/aegis_sensor_rm -F -p /dev/aegis/telemetry -i 1000 -l 1 -h 2 "
                f"-m {max_restarts} -f /system/bin/aegis_fallback_ctl >/tmp/rm.log 2>&1 & sleep 1"
            )
            self.sh(
                "/system/bin/aegis_ctrl_client -p /dev/aegis/telemetry -r 25 -b 250 -t 200 >/tmp/client.log 2>&1 & sleep 0.8"
            )
        else:
            self.sh(
                "/system/bin/aegis_sensor_rm -U -F -p /dev/aegis/telemetry -i 1000 >/tmp/rm.log 2>&1 & sleep 1"
            )
            self.sh(
                "/system/bin/aegis_ctrl_client -U -p /dev/aegis/telemetry -r 1 -b 100 -t 200 >/tmp/client.log 2>&1 & sleep 0.8"
            )
        tok_env = f"QNX_HAM_AGENT_TOKEN={shlex.quote(self.cfg.agent_token)} " if self.cfg.agent_token else ""
        self.sh(f"{tok_env}/system/bin/ham_studio_agent -p 5555 >/tmp/agent.log 2>&1 & sleep 0.8")
        return self.agent_cmd("STATUS")

    def reset_unguarded_pair(self) -> dict[str, Any]:
        """Fast reset of only the unguarded RM + client while keeping the authenticated agent running."""
        self.sh(
            "slay -f aegis_ctrl_client aegis_sensor_rm aegis_fallback_ctl 2>/dev/null; "
            "rm -f /tmp/aegis_restart_state.txt /tmp/aegis_client_status.json; "
            "/system/bin/aegis_sensor_rm -U -F -p /dev/aegis/telemetry -i 1000 >/tmp/rm.log 2>&1 & sleep 0.6; "
            "/system/bin/aegis_ctrl_client -U -p /dev/aegis/telemetry -r 1 -b 100 -t 200 >/tmp/client.log 2>&1 & sleep 0.5"
        )
        return self.agent_cmd("STATUS")

    def read_events(self) -> list[dict[str, Any]]:
        raw = self.sh("cat /tmp/aegis_events.jsonl 2>/dev/null")
        events: list[dict[str, Any]] = []
        for line in raw.splitlines():
            s = line.strip()
            if s.startswith("{") and s.endswith("}"):
                try:
                    events.append(json.loads(s))
                except json.JSONDecodeError:
                    pass
        return events

    def stop(self) -> None:
        if self.serial_sock is not None:
            try:
                self.serial_sock.close()
            except OSError:
                pass
            self.serial_sock = None
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None

    def full_console_text(self) -> str:
        # Redact ephemeral session token (including ksh job-control truncated prefixes) before writing logs
        text = "".join(self.console_log)
        if self.cfg.agent_token:
            text = text.replace(self.cfg.agent_token, "<REDACTED_SESSION_TOKEN>")
        return re.sub(r"QNX_HAM_AGENT_TOKEN=[A-Za-z0-9._-]+", "QNX_HAM_AGENT_TOKEN=<REDACTED_SESSION_TOKEN>", text)
