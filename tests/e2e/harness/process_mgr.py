"""Isolated MASSPORTAL cluster lifecycle manager with guaranteed PID-targeted cleanup."""

from __future__ import annotations

import atexit
import ctypes
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import weakref
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .certs import PkiBundle, generate_test_pki
from .node_mtls_client import NodeMtlsClient
from .portal_client import MassPortalClient
from .ports import FORBIDDEN_PORTS, allocate_distinct_ports

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BIN_DIR = REPO_ROOT / "backend" / "build" / "Release"

_ATEXIT_CLUSTERS: list[weakref.ref[MassCluster]] = []
_ATEXIT_REGISTERED = False


def _cleanup_registered_clusters() -> None:
    for ref in list(_ATEXIT_CLUSTERS):
        cluster = ref()
        if cluster is not None:
            try:
                cluster.cleanup()
            except Exception:
                pass


def is_pid_alive(pid: int | None) -> bool:
    """Return True if the OS process with ``pid`` is currently alive."""
    if pid is None or pid <= 0:
        return False
    if sys.platform == "win32":
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def kill_pid_tree(pid: int) -> None:
    """Terminate a process tree strictly by PID (never by image name)."""
    if pid <= 0:
        return
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=10,
        )
    else:
        import signal

        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _terminate_proc(proc: subprocess.Popen[Any] | None, timeout: float = 3.0) -> None:
    if proc is None:
        return
    pid = proc.pid
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=timeout)
        return
    except subprocess.TimeoutExpired:
        pass

    kill_pid_tree(pid)
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        pass


def _remove_tree_with_retry(path: Path, retries: int = 25, delay: float = 0.1) -> None:
    if not path.exists():
        return
    last_exc: Exception | None = None
    for _ in range(retries):
        try:
            shutil.rmtree(path)
            return
        except (PermissionError, OSError) as exc:
            last_exc = exc
            time.sleep(delay)
    if path.exists() and last_exc is not None:
        raise last_exc


def _tcp_can_connect(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclass
class ClusterConfig:
    """Configuration for an isolated E2E MASSPORTAL cluster."""

    bin_dir: Path | None = None
    base_url: str | None = None
    node_url: str | None = None
    start_node: bool = True
    node_id: str = "e2e-node-01"
    node_role: str = "workstation"
    startup_timeout: float = 20.0
    max_nodes: int = 16
    keep_temp_on_failure: bool = False

    def resolve_bin_dir(self) -> Path:
        if self.bin_dir is not None:
            return Path(self.bin_dir)
        env_bin = os.environ.get("MASS_E2E_BIN_DIR")
        if env_bin:
            return Path(env_bin)
        return DEFAULT_BIN_DIR

    def resolve_base_url(self) -> str | None:
        if self.base_url:
            return self.base_url.rstrip("/")
        env_url = os.environ.get("MASS_E2E_BASE_URL")
        return env_url.rstrip("/") if env_url else None

    def resolve_node_url(self) -> str | None:
        if self.node_url:
            return self.node_url.rstrip("/")
        env_url = os.environ.get("MASS_E2E_NODE_URL")
        return env_url.rstrip("/") if env_url else None


class MassCluster:
    """Context manager managing an isolated mass_master + mass_node cluster."""

    def __init__(self, config: ClusterConfig | None = None) -> None:
        global _ATEXIT_REGISTERED
        self.config = config or ClusterConfig()
        self.bin_dir = self.config.resolve_bin_dir()

        self._external_base_url = self.config.resolve_base_url()
        self._external_node_url = self.config.resolve_node_url()

        self.temp_dir: Path = Path(tempfile.mkdtemp(prefix="mass_e2e_"))
        self.certs_dir: Path = self.temp_dir / "certs"
        self.sandbox_dir: Path = self.temp_dir / "sandbox"
        self.certs_dir.mkdir(parents=True, exist_ok=True)
        self.sandbox_dir.mkdir(parents=True, exist_ok=True)

        self.db_path: Path = self.temp_dir / "mass_state.db"
        self.license_path: Path = self.temp_dir / "license.mass"
        self.vendor_priv_path: Path = self.temp_dir / "vendor_priv.pem"
        self.vendor_pub_path: Path = self.temp_dir / "vendor_pub.pem"
        self.master_log_path: Path = self.temp_dir / "master.log"
        self.node_log_path: Path = self.temp_dir / "node.log"

        self.pki: PkiBundle | None = None
        self.portal_port: int | None = None
        self.node_mtls_port: int | None = None
        self.node_ctrl_port: int | None = None

        self.portal_url: str = ""
        self.node_url: str | None = None

        self.master_proc: subprocess.Popen[Any] | None = None
        self.node_proc: subprocess.Popen[Any] | None = None
        self._master_log_fh: Any | None = None
        self._node_log_fh: Any | None = None
        self._paired_client_key: Any | None = None
        self._started = False
        self._cleaned_up = False
        self._had_exception = False

        if not _ATEXIT_REGISTERED:
            atexit.register(_cleanup_registered_clusters)
            _ATEXIT_REGISTERED = True
        _ATEXIT_CLUSTERS.append(weakref.ref(self))
        self._finalizer = weakref.finalize(self, self._finalize_cleanup, self)

    @staticmethod
    def _finalize_cleanup(cluster: MassCluster) -> None:
        cluster.cleanup()

    def _exe(self, name: str) -> Path:
        exe_name = f"{name}.exe" if sys.platform == "win32" and not name.endswith(".exe") else name
        path = self.bin_dir / exe_name
        if not path.is_file():
            raise FileNotFoundError(
                f"Required MASSPORTAL binary not found: {path}. "
                f"Build backend Release binaries or pass --bin-dir / MASS_E2E_BIN_DIR."
            )
        return path

    def _child_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env.setdefault("MASS_LLAMA_CPP_AUTOSTART", "0")
        bin_str = str(self.bin_dir)
        current_path = env.get("PATH", "")
        if bin_str not in current_path.split(os.pathsep):
            env["PATH"] = f"{bin_str}{os.pathsep}{current_path}"
        return env

    def _read_log_tail(self, path: Path, max_chars: int = 4000) -> str:
        if not path.exists():
            return "<log file not created>"
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            if len(text) > max_chars:
                return f"...[truncated]...\n{text[-max_chars:]}"
            return text
        except OSError as exc:
            return f"<failed to read log: {exc}>"

    def _generate_license(self) -> None:
        # Deprecated no-op: Mast Operation Mesh is free & open source with no license key or device limit.
        return

    def _wait_for_master_ready(self) -> None:
        assert self.portal_port is not None and self.node_mtls_port is not None
        assert self.pki is not None
        probe_client = MassPortalClient(self.portal_url, ca_cert_path=self.pki.ca_cert)
        deadline = time.monotonic() + self.config.startup_timeout
        last_err = ""

        while time.monotonic() < deadline:
            if self.master_proc is not None and self.master_proc.poll() is not None:
                raise RuntimeError(
                    f"mass_master exited prematurely with code {self.master_proc.returncode}.\n"
                    f"--- master.log ---\n{self._read_log_tail(self.master_log_path)}"
                )
            if _tcp_can_connect("127.0.0.1", self.node_mtls_port, timeout=0.3):
                try:
                    nonce = probe_client.get_challenge(timeout=2.0)
                    if nonce:
                        return
                except Exception as exc:
                    last_err = str(exc)
            else:
                last_err = f"node mTLS port {self.node_mtls_port} not listening yet"
            time.sleep(0.15)

        raise TimeoutError(
            f"mass_master did not become ready within {self.config.startup_timeout}s "
            f"(last error: {last_err}).\n"
            f"--- master.log ---\n{self._read_log_tail(self.master_log_path)}"
        )

    def _wait_for_node_listener(self) -> None:
        assert self.node_ctrl_port is not None
        deadline = time.monotonic() + self.config.startup_timeout
        while time.monotonic() < deadline:
            if self.node_proc is not None and self.node_proc.poll() is not None:
                raise RuntimeError(
                    f"mass_node exited prematurely with code {self.node_proc.returncode}.\n"
                    f"--- node.log ---\n{self._read_log_tail(self.node_log_path)}"
                )
            if _tcp_can_connect("127.0.0.1", self.node_ctrl_port, timeout=0.3):
                return
            time.sleep(0.15)
        raise TimeoutError(
            f"mass_node listener did not become ready within {self.config.startup_timeout}s.\n"
            f"--- node.log ---\n{self._read_log_tail(self.node_log_path)}"
        )

    def start(self) -> MassCluster:
        if self._started:
            return self
        self._cleaned_up = False

        try:
            self.pki = generate_test_pki(self.certs_dir, node_cn=self.config.node_id)

            if self._external_base_url:
                self.portal_url = self._external_base_url
                self.node_url = self._external_node_url if self._external_node_url else None
                self._started = True
                return self

            ports = allocate_distinct_ports(3)
            self.portal_port, self.node_mtls_port, self.node_ctrl_port = ports
            for port in ports:
                assert port not in FORBIDDEN_PORTS, f"Allocated forbidden port {port}"

            self.portal_url = f"https://127.0.0.1:{self.portal_port}"
            if self.config.start_node:
                self.node_url = f"https://127.0.0.1:{self.node_ctrl_port}"
            elif self._external_node_url:
                self.node_url = self._external_node_url
            else:
                self.node_url = None

            master_exe = self._exe("mass_master")
            self._master_log_fh = open(self.master_log_path, "w", encoding="utf-8", errors="replace")
            master_cmd = [
                str(master_exe),
                "--port",
                str(self.portal_port),
                "--node-port",
                str(self.node_mtls_port),
                "--db",
                str(self.db_path),
                "--cert",
                str(self.pki.master_cert),
                "--key",
                str(self.pki.master_key),
                "--ca",
                str(self.pki.ca_cert),
            ]
            self.master_proc = subprocess.Popen(
                master_cmd,
                cwd=str(self.temp_dir),
                env=self._child_env(),
                stdout=self._master_log_fh,
                stderr=subprocess.STDOUT,
            )
            self._wait_for_master_ready()

            if self.config.start_node:
                node_exe = self._exe("mass_node")
                self._node_log_fh = open(self.node_log_path, "w", encoding="utf-8", errors="replace")
                node_cmd = [
                    str(node_exe),
                    "--node-id",
                    self.config.node_id,
                    "--role",
                    self.config.node_role,
                    "--master-host",
                    "127.0.0.1",
                    "--master-port",
                    str(self.node_mtls_port),
                    "--port",
                    str(self.node_ctrl_port),
                    "--ip",
                    "127.0.0.1",
                    "--cert",
                    str(self.pki.node_cert),
                    "--key",
                    str(self.pki.node_key),
                    "--ca",
                    str(self.pki.ca_cert),
                    "--allowed-controllers",
                    "mass-master,mass-e2e-client",
                ]
                self.node_proc = subprocess.Popen(
                    node_cmd,
                    cwd=str(self.temp_dir),
                    env=self._child_env(),
                    stdout=self._node_log_fh,
                    stderr=subprocess.STDOUT,
                )
                self._wait_for_node_listener()

            self._started = True
            return self
        except Exception:
            self._had_exception = True
            self.cleanup()
            raise

    def __enter__(self) -> MassCluster:
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if exc_type is not None:
            self._had_exception = True
        self.cleanup()

    @property
    def pids(self) -> dict[str, int | None]:
        return {
            "master": self.master_proc.pid if self.master_proc else None,
            "node": self.node_proc.pid if self.node_proc else None,
        }

    def is_running(self) -> dict[str, bool]:
        return {
            "master": self.master_proc is not None and self.master_proc.poll() is None,
            "node": self.node_proc is not None and self.node_proc.poll() is None,
        }

    def generate_pair_code(self) -> str:
        """Invoke mass-cli device pair-code against this cluster's isolated SQLite DB."""
        cli_exe = self._exe("mass-cli")
        res = subprocess.run(
            [str(cli_exe), "--db", str(self.db_path), "device", "pair-code"],
            cwd=str(self.temp_dir),
            env=self._child_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        combined = f"{res.stdout}\n{res.stderr}"
        if res.returncode != 0:
            raise RuntimeError(f"mass-cli device pair-code failed (rc={res.returncode}): {combined}")
        match = re.search(r"\b(\d{6})\b", combined)
        if not match:
            raise RuntimeError(f"Could not extract 6-digit pair code from mass-cli output: {combined!r}")
        return match.group(1)

    def revoke_device(self) -> None:
        """Invoke mass-cli device revoke against this cluster's isolated SQLite DB."""
        cli_exe = self._exe("mass-cli")
        res = subprocess.run(
            [str(cli_exe), "--db", str(self.db_path), "device", "revoke"],
            cwd=str(self.temp_dir),
            env=self._child_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"mass-cli device revoke failed (rc={res.returncode}): {res.stdout}\n{res.stderr}"
            )

    def create_portal_client(self) -> MassPortalClient:
        """Create an unpaired MassPortalClient configured for this cluster's CA."""
        if self._external_base_url:
            return MassPortalClient(self.portal_url, insecure_skip_verify=True)
        assert self.pki is not None
        return MassPortalClient(self.portal_url, ca_cert_path=self.pki.ca_cert)

    def create_paired_client(self, pair_code: str | None = None) -> MassPortalClient:
        """Create and pair a fresh MassPortalClient via mass-cli + POST /v1/device/pair."""
        if self._external_base_url and not pair_code:
            raise RuntimeError(
                "mass-cli against isolated temp_dir/mass_state.db cannot pair an external "
                "--base-url cluster. Pass pair_code explicitly to create_paired_client(pair_code=...) "
                "or use create_portal_client()."
            )
        client = self.create_portal_client()
        code = pair_code if pair_code else self.generate_pair_code()
        resp = client.pair(code)
        if resp.status != 200:
            raise RuntimeError(
                f"Failed to pair client with code {code}: HTTP {resp.status} {resp.text}"
            )
        self._paired_client_key = client.private_key
        return client

    def create_node_client(self) -> NodeMtlsClient:
        """Create a strict mTLS NodeMtlsClient targeting the cluster's node listener."""
        if not self.node_url:
            raise RuntimeError("node_url is not configured on this cluster")
        assert self.pki is not None
        return NodeMtlsClient(
            self.node_url,
            ca_cert_path=self.pki.ca_cert,
            client_cert_path=self.pki.client_cert,
            client_key_path=self.pki.client_key,
            node_id=self.config.node_id,
            signer_key=self._paired_client_key,
        )

    def wait_for_node_online(
        self,
        client: MassPortalClient,
        node_id: str | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        """Poll GET /v1/nodes until ``node_id`` reports ``status == 'online'``."""
        target_id = node_id or self.config.node_id
        deadline = time.monotonic() + timeout
        last_payload: Any = None

        while time.monotonic() < deadline:
            resp = client.nodes(timeout=5.0)
            if resp.status == 200 and isinstance(resp.json_data, dict):
                last_payload = resp.json_data
                for item in resp.json_data.get("nodes", []):
                    if item.get("node_id") == target_id and item.get("status") == "online":
                        return item
            else:
                last_payload = f"HTTP {resp.status}: {resp.text}"
            time.sleep(0.25)

        raise TimeoutError(
            f"Node {target_id!r} did not come online within {timeout}s. "
            f"Last /v1/nodes response: {last_payload!r}\n"
            f"--- node.log ---\n{self._read_log_tail(self.node_log_path)}"
        )

    def cleanup(self) -> None:
        """Terminate spawned processes (node then master) and remove temp_dir."""
        if self._cleaned_up:
            return
        self._cleaned_up = True

        try:
            _terminate_proc(self.node_proc, timeout=3.0)
        finally:
            self.node_proc = None

        try:
            _terminate_proc(self.master_proc, timeout=3.0)
        finally:
            self.master_proc = None

        for fh_attr in ("_node_log_fh", "_master_log_fh"):
            fh = getattr(self, fh_attr, None)
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
                setattr(self, fh_attr, None)

        if self.config.keep_temp_on_failure and self._had_exception:
            return

        _remove_tree_with_retry(self.temp_dir)
