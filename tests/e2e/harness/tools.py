"""Tooling probes, CTest/Gradle runners, contract inspectors, and E2E fixtures."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_BACKEND_DIR = REPO_ROOT / "backend"
DEFAULT_BUILD_DIR = DEFAULT_BACKEND_DIR / "build"
DEFAULT_ANDROID_DIR = REPO_ROOT / "android"
def _detect_java_home() -> Path:
    exe = "java.exe" if sys.platform == "win32" else "java"
    candidates = [Path(r"C:\Program Files\Android\Android Studio\jbr")]
    for env_key in ("JAVA_HOME_21_X64", "JAVA_HOME_17_X64", "JAVA_HOME"):
        val = os.environ.get(env_key)
        if val:
            candidates.append(Path(val))
    for cand in candidates:
        if (cand / "bin" / exe).is_file():
            return cand
    return Path(r"C:\Program Files\Android\Android Studio\jbr")


DEFAULT_JBR_DIR = _detect_java_home()

def _http_get_json(url: str, timeout: float = 5.0) -> Any:
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))

def probe_ollama(
    base_url: str = "http://127.0.0.1:11434",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Probe local Ollama HTTP service (/api/version, /api/tags, /api/ps)."""
    base = base_url.rstrip("/")
    result: dict[str, Any] = {
        "reachable": False,
        "base_url": base,
        "version": None,
        "models": [],
        "loaded_models": [],
        "error": None,
    }
    try:
        ver = _http_get_json(f"{base}/api/version", timeout=timeout)
        result["version"] = ver.get("version")
        tags = _http_get_json(f"{base}/api/tags", timeout=timeout)
        result["models"] = [m.get("name") for m in tags.get("models", []) if m.get("name")]
        ps = _http_get_json(f"{base}/api/ps", timeout=timeout)
        result["loaded_models"] = [m.get("name") for m in ps.get("models", []) if m.get("name")]
        result["reachable"] = True
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result

def pick_ollama_model(
    preferred: tuple[str, ...] = ("gemma4:12b", "qwen2.5:7b-instruct", "qwen2.5-coder:7b"),
    base_url: str = "http://127.0.0.1:11434",
    timeout: float = 5.0,
) -> str:
    """Select an available Ollama model from ``preferred`` or installed tags."""
    info = probe_ollama(base_url=base_url, timeout=timeout)
    if not info["reachable"]:
        raise RuntimeError(f"Ollama is not reachable at {base_url}: {info['error']}")
    installed: list[str] = info["models"]
    if not installed:
        raise RuntimeError(f"Ollama at {base_url} has 0 installed models")
    for candidate in preferred:
        if candidate in installed:
            return candidate
    return installed[0]

def check_vs18_cmake_cache(build_dir: Path | str | None = None) -> dict[str, Any]:
    """Inspect CMakeCache.txt for Visual Studio 18 generator & vcpkg toolchain."""
    bdir = Path(build_dir) if build_dir else DEFAULT_BUILD_DIR
    cache_path = bdir / "CMakeCache.txt"
    if not cache_path.is_file():
        return {
            "exists": False,
            "cache_path": str(cache_path),
            "generator": None,
            "toolchain_file": None,
            "vcpkg_triplet": None,
            "is_vs18": False,
            "has_vcpkg": False,
        }
    text = cache_path.read_text(encoding="utf-8", errors="replace")

    def _extract(key: str) -> str | None:
        m = re.search(rf"^{re.escape(key)}:[^=]*=(.*)$", text, re.MULTILINE)
        return m.group(1).strip() if m else None

    generator = _extract("CMAKE_GENERATOR")
    toolchain = _extract("CMAKE_TOOLCHAIN_FILE")
    triplet = _extract("VCPKG_TARGET_TRIPLET")
    return {
        "exists": True,
        "cache_path": str(cache_path),
        "generator": generator,
        "toolchain_file": toolchain,
        "vcpkg_triplet": triplet,
        "is_vs18": bool(generator and "Visual Studio 18" in generator),
        "has_vcpkg": bool(toolchain and "vcpkg.cmake" in toolchain.lower()),
    }

def discover_ctest(
    build_dir: Path | str | None = None,
    config: str = "Release",
    timeout: float = 30.0,
) -> list[str]:
    """Run ``ctest -N`` and return discovered CTest test names."""
    bdir = Path(build_dir) if build_dir else DEFAULT_BUILD_DIR
    res = subprocess.run(
        ["ctest", "--test-dir", str(bdir), "-C", config, "-N"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"ctest -N failed (rc={res.returncode}): {res.stdout}\n{res.stderr}"
        )
    return re.findall(r"Test\s+#\d+:\s+(.+)", res.stdout)

def run_ctest(
    build_dir: Path | str | None = None,
    config: str = "Release",
    test_regex: str | None = None,
    timeout: float = 180.0,
) -> dict[str, Any]:
    """Execute ``ctest --output-on-failure`` and return structured results."""
    bdir = Path(build_dir) if build_dir else DEFAULT_BUILD_DIR
    cmd = ["ctest", "--test-dir", str(bdir), "-C", config, "--output-on-failure"]
    if test_regex:
        cmd.extend(["-R", test_regex])

    t0 = time.monotonic()
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    duration = round(time.monotonic() - t0, 3)
    return {
        "command": cmd,
        "returncode": res.returncode,
        "passed": res.returncode == 0,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "duration_sec": duration,
    }

def _android_gradle_env(jbr_dir: Path) -> dict[str, str]:
    jbr = Path(jbr_dir)
    java_exe = jbr / "bin" / ("java.exe" if sys.platform == "win32" else "java")
    if not java_exe.is_file():
        raise FileNotFoundError(f"JBR java executable not found: {java_exe}")
    env = os.environ.copy()
    env["JAVA_HOME"] = str(jbr)
    env["PATH"] = f"{jbr / 'bin'}{os.pathsep}{env.get('PATH', '')}"
    return env

def _gradle_cmd(android_dir: Path, *tasks: str) -> list[str]:
    if sys.platform == "win32":
        wrapper = android_dir / "gradlew.bat"
        if not wrapper.is_file():
            raise FileNotFoundError(f"gradlew.bat not found in {android_dir}")
        return ["cmd.exe", "/c", str(wrapper), *tasks]
    wrapper = android_dir / "gradlew"
    if not wrapper.is_file():
        raise FileNotFoundError(f"gradlew not found in {android_dir}")
    return [str(wrapper), *tasks]

def run_gradle_version(
    android_dir: Path | str | None = None,
    jbr_dir: Path | str = DEFAULT_JBR_DIR,
    timeout: float = 120.0,
) -> dict[str, Any]:
    adir = Path(android_dir) if android_dir else DEFAULT_ANDROID_DIR
    env = _android_gradle_env(Path(jbr_dir))
    cmd = _gradle_cmd(adir, "--version")
    t0 = time.monotonic()
    res = subprocess.run(
        cmd,
        cwd=str(adir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return {
        "command": cmd,
        "returncode": res.returncode,
        "passed": res.returncode == 0,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "duration_sec": round(time.monotonic() - t0, 3),
    }

def run_gradle_assemble_debug(
    android_dir: Path | str | None = None,
    jbr_dir: Path | str = DEFAULT_JBR_DIR,
    timeout: float = 600.0,
) -> dict[str, Any]:
    """Run ``gradlew.bat assembleDebug`` with JBR JAVA_HOME configured."""
    adir = Path(android_dir) if android_dir else DEFAULT_ANDROID_DIR
    env = _android_gradle_env(Path(jbr_dir))
    cmd = _gradle_cmd(adir, "assembleDebug")
    t0 = time.monotonic()
    res = subprocess.run(
        cmd,
        cwd=str(adir),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    apk_path = adir / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
    return {
        "command": cmd,
        "returncode": res.returncode,
        "passed": res.returncode == 0 and apk_path.is_file(),
        "apk_path": str(apk_path),
        "apk_exists": apk_path.is_file(),
        "stdout": res.stdout,
        "stderr": res.stderr,
        "duration_sec": round(time.monotonic() - t0, 3),
    }

def list_android_sources(android_dir: Path | str | None = None) -> list[Path]:
    adir = Path(android_dir) if android_dir else DEFAULT_ANDROID_DIR
    src_root = adir / "app" / "src" / "main" / "java"
    if not src_root.is_dir():
        return []
    return sorted(src_root.rglob("*.kt"))

def inspect_android_contracts(android_dir: Path | str | None = None) -> dict[str, Any]:
    """Inspect Kotlin sources for endpoint paths, ECDSA signing, settings, and SSA approval contracts."""
    adir = Path(android_dir) if android_dir else DEFAULT_ANDROID_DIR
    files = list_android_sources(adir)
    contents: dict[str, str] = {}
    for p in files:
        rel = str(p.relative_to(adir)).replace("\\", "/")
        contents[rel] = p.read_text(encoding="utf-8", errors="replace")

    joined = "\n".join(contents.values())
    endpoints = sorted(set(re.findall(r"/v1/[a-zA-Z0-9_/{}-]+", joined)))

    return {
        "file_count": len(files),
        "files": list(contents.keys()),
        "contents": contents,
        "endpoints": endpoints,
        "has_sha256_ecdsa": "SHA256withECDSA" in joined,
        "has_x_mass_nonce": "X-MASS-Nonce" in joined,
        "has_x_mass_signature": "X-MASS-Signature" in joined,
        "strips_query_before_sign": 'substringBefore("?")' in joined,
        "has_settings_endpoint": "/v1/settings" in joined,
        "has_ssa_approvals_endpoint": "/v1/ssa/approvals" in joined,
        "has_ssa_approve_endpoint": "/v1/ssa/approve" in joined,
        "has_ssa_reject_endpoint": "/v1/ssa/reject" in joined,
        "has_full_access_token": "full_access" in joined,
        "has_pending_actions_token": "pending_actions" in joined,
        "has_executed_actions_token": "executed_actions" in joined,
        "has_tam_erisim_label": ("Tam Erişim" in joined) or ("Tam Erisim" in joined),
    }

def inspect_linux_contracts(backend_dir: Path | str | None = None) -> dict[str, Any]:
    """Inspect backend headers and node sources for Linux cross-platform implementations."""
    bdir = Path(backend_dir) if backend_dir else DEFAULT_BACKEND_DIR
    include_dir = bdir / "include" / "mass"
    node_dir = bdir / "src" / "node"
    tests_dir = bdir / "tests"

    candidate_files: list[Path] = []
    for folder in (include_dir, node_dir, tests_dir):
        if folder.is_dir():
            candidate_files.extend(sorted(folder.glob("*.hpp")))
            candidate_files.extend(sorted(folder.glob("*.cpp")))

    contents: dict[str, str] = {}
    for p in candidate_files:
        rel = str(p.relative_to(bdir)).replace("\\", "/")
        contents[rel] = p.read_text(encoding="utf-8", errors="replace")

    pc_hpp = contents.get("include/mass/pc_control.hpp", "")
    pc_cpp = contents.get("src/node/pc_control.cpp", "")
    pc_control_src = f"{pc_hpp}\n{pc_cpp}"

    return {
        "files": list(contents.keys()),
        "pc_control_hpp_exists": "include/mass/pc_control.hpp" in contents,
        "pc_control_cpp_exists": "src/node/pc_control.cpp" in contents,
        "pc_control_hpp": pc_hpp,
        "pc_control_cpp": pc_cpp,
        "contents": contents,
        "has_linux_ifdef": (
            ("__linux__" in pc_control_src)
            or ("!defined(_WIN32)" in pc_control_src)
            or ("#ifndef _WIN32" in pc_control_src)
            or ("#ifdef _WIN32" in pc_control_src and "#else" in pc_control_src)
        ),
        "has_wmctrl_or_x11": any(tok in pc_control_src for tok in ("wmctrl", "xdotool", "X11", "xprop")),
        "has_wayland_wm": any(tok in pc_control_src for tok in ("hyprctl", "swaymsg", "WAYLAND_DISPLAY")),
        "has_std_filesystem": "std::filesystem" in pc_control_src,
        "has_posix_proc": any(
            tok in pc_control_src for tok in ("/proc", "fork", "exec", "kill(", "SIGKILL", "SIGTERM")
        ),
        "pc_control_has_linux_parsers": all(
            tok in pc_control_src
            for tok in (
                "parse_wmctrl_list",
                "parse_hyprctl_clients",
                "parse_sway_tree",
                "parse_xrandr_work_area",
                "build_linux_window_action_cmds",
            )
        ),
        "pc_control_has_posix_shell": all(
            tok in pc_cpp for tok in ("execute_timed_shell", "/bin/bash", "poll(")
        ),
    }

# Unicode / Turkish & Special-Character Sandbox Fixture

@dataclass
class UnicodeSandbox:
    """Isolated directory tree with Turkish UTF-8, spaces, and quote filenames."""

    root: Path
    turkish_dir: Path
    space_dir: Path
    quote_dir: Path
    sample_file: Path
    _owns_root: bool

    def cleanup(self) -> None:
        if not self._owns_root or not self.root.exists():
            return
        for _ in range(10):
            try:
                shutil.rmtree(self.root)
                return
            except (PermissionError, OSError):
                time.sleep(0.05)

    def __enter__(self) -> UnicodeSandbox:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.cleanup()

def create_unicode_sandbox(base_dir: Path | str | None = None) -> UnicodeSandbox:
    """Create a sandbox with Turkish UTF-8, space-containing, and quote-containing paths."""
    if base_dir is not None:
        root = Path(base_dir) / f"unicode_sandbox_{uuid.uuid4().hex[:8]}"
        root.mkdir(parents=True, exist_ok=True)
        owns = True
    else:
        root = Path(tempfile.mkdtemp(prefix="mass_unicode_"))
        owns = True

    turkish_dir = root / "Masaüstü_öüğşıçÖÜĞŞİÇ"
    space_dir = turkish_dir / "test folder"
    quote_dir = space_dir / "quote'name"
    quote_dir.mkdir(parents=True, exist_ok=True)

    sample_file = quote_dir / "örnek_veri.txt"
    sample_file.write_text("Merhaba MASSPORTAL: öüğşıç ÖÜĞŞİÇ\n", encoding="utf-8")

    return UnicodeSandbox(
        root=root,
        turkish_dir=turkish_dir,
        space_dir=space_dir,
        quote_dir=quote_dir,
        sample_file=sample_file,
        _owns_root=owns,
    )

# Safe Visible Window Fixture (F1 Window Management)

def _win32_find_visible_hwnds_by_title(
    title_substring: str,
    *,
    owner_pid: int | None = None,
) -> list[int]:
    if sys.platform != "win32":
        return []
    import ctypes

    user32 = ctypes.windll.user32
    matched: list[int] = []

    EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)

    def callback(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        if owner_pid is not None:
            pid = ctypes.c_ulong(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if int(pid.value) != int(owner_pid):
                return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        if title_substring in buf.value:
            matched.append(int(hwnd))
        return True

    user32.EnumWindows(EnumWindowsProc(callback), 0)
    return matched

class WindowFixture:
    """Context manager that launches a safe, visible temporary GUI window tracked strictly by PID."""

    def __init__(
        self,
        title: str | None = None,
        *,
        geometry: str = "360x220+80+80",
        startup_timeout: float = 10.0,
    ) -> None:
        self.title = title or f"MASS_E2E_WINDOW_{uuid.uuid4().hex[:8]}"
        self.geometry = geometry
        self.startup_timeout = startup_timeout
        self.proc: subprocess.Popen[Any] | None = None
        self.hwnds: list[int] = []

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc else None

    def __enter__(self) -> WindowFixture:
        script = (
            "import sys, tkinter as tk\n"
            "root = tk.Tk()\n"
            "root.title(sys.argv[1])\n"
            "root.geometry(sys.argv[2])\n"
            "tk.Label(root, text=sys.argv[1], padx=20, pady=20).pack()\n"
            "root.update()\n"
            "root.mainloop()\n"
        )
        self.proc = subprocess.Popen(
            [sys.executable, "-c", script, self.title, self.geometry],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"WindowFixture process exited early with code {self.proc.returncode}"
                )
            if sys.platform == "win32":
                hwnds = _win32_find_visible_hwnds_by_title(self.title, owner_pid=self.proc.pid)
                if hwnds:
                    self.hwnds = hwnds
                    return self
            else:
                time.sleep(0.3)
                return self
            time.sleep(0.1)

        self.cleanup()
        raise TimeoutError(
            f"WindowFixture with title {self.title!r} did not appear within {self.startup_timeout}s"
        )

    def cleanup(self) -> None:
        proc = self.proc
        self.proc = None
        if proc is None:
            return
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                if sys.platform == "win32":
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        check=False,
                        timeout=5,
                    )
                else:
                    proc.kill()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.cleanup()
