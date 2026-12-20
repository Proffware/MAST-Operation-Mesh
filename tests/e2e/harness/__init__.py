"""Shared E2E test harness for MASSPORTAL (ports, PKI, isolated cluster, clients, tools)."""

from __future__ import annotations

import sys


def ensure_supported_interpreter() -> None:
    """Verify Python >= 3.11 and ``cryptography`` are available."""
    if sys.version_info < (3, 11):
        raise RuntimeError(
            f"MASSPORTAL E2E suite requires Python >= 3.11, but got {sys.version.split()[0]} "
            f"({sys.executable}). Run with `python` or `py -3.12`."
        )
    try:
        import cryptography  # noqa: F401
    except ImportError as exc:
        raise RuntimeError(
            f"MASSPORTAL E2E suite requires the `cryptography` package, which is not installed "
            f"in {sys.executable}. Run with `python` or `py -3.12` (where cryptography is pre-installed)."
        ) from exc


ensure_supported_interpreter()

from .certs import PkiBundle, generate_test_pki  # noqa: E402
from .node_mtls_client import NodeMtlsClient  # noqa: E402
from .portal_client import ApiResponse, MassPortalClient  # noqa: E402
from .ports import FORBIDDEN_PORTS, allocate_distinct_ports, allocate_free_port  # noqa: E402
from .process_mgr import ClusterConfig, MassCluster, is_pid_alive, kill_pid_tree  # noqa: E402
from .tools import (  # noqa: E402
    DEFAULT_JBR_DIR,
    UnicodeSandbox,
    WindowFixture,
    check_vs18_cmake_cache,
    create_unicode_sandbox,
    discover_ctest,
    inspect_android_contracts,
    inspect_linux_contracts,
    list_android_sources,
    pick_ollama_model,
    probe_ollama,
    run_ctest,
    run_gradle_assemble_debug,
    run_gradle_version,
)

__all__ = [
    "ApiResponse",
    "ClusterConfig",
    "DEFAULT_JBR_DIR",
    "FORBIDDEN_PORTS",
    "MassCluster",
    "MassPortalClient",
    "NodeMtlsClient",
    "PkiBundle",
    "UnicodeSandbox",
    "WindowFixture",
    "allocate_distinct_ports",
    "allocate_free_port",
    "check_vs18_cmake_cache",
    "create_unicode_sandbox",
    "discover_ctest",
    "ensure_supported_interpreter",
    "generate_test_pki",
    "inspect_android_contracts",
    "inspect_linux_contracts",
    "is_pid_alive",
    "kill_pid_tree",
    "list_android_sources",
    "pick_ollama_model",
    "probe_ollama",
    "run_ctest",
    "run_gradle_assemble_debug",
    "run_gradle_version",
]
