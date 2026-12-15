#!/usr/bin/env python3
"""Mast Operation Mesh V7.0.0 — Cross-Platform Linux GUI Installer & Auto-Updater (Warm Obsidian & Cream)."""
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import tarfile
import tempfile
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import urllib.request
import webbrowser

TARGET_VERSION = "7.0.0"
GITHUB_REPO = "Proffware/MAST-Operation-Mesh"

BG = "#0B0A08"
SURFACE = "#131210"
SURFACE2 = "#1B1916"
BORDER = "#2E2B25"
CREAM = "#F3EBDA"
ON_CREAM = "#0B0A08"
TEXT2 = "#CFC6B2"
TEXT3 = "#9A9282"
WARN = "#E0A83A"


def _parse_ver_key(raw: str):
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-_.]?(?:rc|beta|alpha)[-_.]?(\d+))?", raw or "", re.I)
    if not m:
        return (0, 0, 0, 0, 0)
    maj = int(m.group(1))
    min_ = int(m.group(2))
    pat = int(m.group(3) or 0)
    is_pre = bool(re.search(r"(rc|alpha|beta|pre)", raw or "", re.I))
    pre_num = int(m.group(4) or 0)
    return (maj, min_, pat, 0 if is_pre else 1, pre_num)


def _linux_asset_name():
    arch = platform.machine().lower()
    if arch in ("aarch64", "arm64"):
        return "mass-backend-linux-arm64.tar.gz"
    return "mass-backend-linux-x64.tar.gz"


def resolve_latest_release():
    asset_name = _linux_asset_name()
    req = urllib.request.Request(
        f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=15",
        headers={
            "User-Agent": f"MastOperationMesh-LinuxInstaller/{TARGET_VERSION}",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        releases = json.loads(resp.read().decode("utf-8"))

    best = None
    best_key = None
    for rel in releases:
        if rel.get("draft"):
            continue
        tag = (rel.get("tag_name") or "").strip()
        assets = {a.get("name"): a.get("browser_download_url") for a in rel.get("assets", [])}
        if asset_name not in assets or "SHA256SUMS.txt" not in assets:
            continue
        pub_at = (rel.get("published_at") or "").strip()
        v = _parse_ver_key(tag)
        key = (v[0], v[1], v[2], pub_at, v[3], v[4])
        if best is None or key > best_key:
            m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", tag)
            norm_ver = f"{m.group(1)}.{m.group(2)}.{m.group(3) or '0'}" if m else TARGET_VERSION
            best = {
                "tag": tag,
                "version": norm_ver,
                "asset": asset_name,
                "tar_url": assets[asset_name],
                "sums_url": assets["SHA256SUMS.txt"],
            }
            best_key = key
    return best


def download_and_extract_release(rel, install_dir, log_cb):
    os.makedirs(install_dir, exist_ok=True)
    tmp_dir = tempfile.mkdtemp(prefix="mast_inst_")
    try:
        sums_path = os.path.join(tmp_dir, "SHA256SUMS.txt")
        tar_path = os.path.join(tmp_dir, rel["asset"])
        log_cb(f"[*] Downloading SHA256SUMS.txt ({rel['tag']})...\n")
        urllib.request.urlretrieve(rel["sums_url"], sums_path)
        expected_sha = None
        with open(sums_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                m = re.match(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$", line)
                if m and m.group(2).strip() == rel["asset"]:
                    expected_sha = m.group(1).lower()
                    break
        if not expected_sha:
            raise RuntimeError(f"Asset {rel['asset']} not found in SHA256SUMS.txt")

        log_cb(f"[*] Downloading {rel['asset']} ({rel['tag']})...\n")
        urllib.request.urlretrieve(rel["tar_url"], tar_path)

        h = hashlib.sha256()
        with open(tar_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        got_sha = h.hexdigest().lower()
        if got_sha != expected_sha:
            raise RuntimeError(f"SHA-256 mismatch! expected={expected_sha} got={got_sha}")
        log_cb(f"[OK] SHA-256 verified: {got_sha}\n")

        preserve_exact = {
            "mass_state.db", "mass_state.db-wal", "mass_state.db-shm",
            "webui_token.txt", ".mass_config.env",
        }
        preserve_prefixes = ("certs/", ".eus_backups/", "logs/", "si_memory/")
        abs_root = os.path.realpath(install_dir)
        with tarfile.open(tar_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                rel_name = member.name.lstrip("./").lstrip("/")
                if ".." in rel_name.split("/"):
                    continue
                low = rel_name.lower()
                if low in preserve_exact or low.startswith(preserve_prefixes) or low.endswith((".key", ".keystore")):
                    continue
                dst = os.path.realpath(os.path.join(abs_root, rel_name))
                if not dst.startswith(abs_root + os.sep):
                    continue
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f is not None:
                    with src_f, open(dst, "wb") as out_f:
                        shutil.copyfileobj(src_f, out_f)
                    os.chmod(dst, member.mode & 0o777)

        with open(os.path.join(install_dir, "VERSION"), "w", encoding="utf-8") as f:
            f.write(rel["version"] + "\n")
        with open(os.path.join(install_dir, "RELEASE_TAG"), "w", encoding="utf-8") as f:
            f.write(rel["tag"] + "\n")
        log_cb(f"[OK] Installed {rel['tag']} (v{rel['version']}) into {install_dir}\n")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


class MastLinuxInstaller(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"Mast Operation Mesh V{TARGET_VERSION} — Linux Setup & Fleet Manager")
        self.geometry("780x640")
        self.minsize(720, 580)
        self.configure(bg=BG)

        self.mode_var = tk.StringVar(value="node")
        self.dir_var = tk.StringVar(value=os.path.expanduser("~/mast-operation-mesh/backend"))
        self.name_var = tk.StringVar(value=socket.gethostname() or "mast-node-01")
        self.role_var = tk.StringVar(value="workstation")
        self.join_var = tk.StringVar(value="")
        self.latest_rel = None

        self._build_ui()
        threading.Thread(target=self._check_latest_bg, daemon=True).start()

    def _build_ui(self):
        hdr = tk.Frame(self, bg=BG, padx=22, pady=16)
        hdr.pack(fill="x")
        top_row = tk.Frame(hdr, bg=BG)
        top_row.pack(fill="x")
        tk.Label(top_row, text=f"MAST OPERATION MESH  V{TARGET_VERSION}", bg=BG, fg=CREAM, font=("DejaVu Sans", 15, "bold")).pack(side="left")
        self.latest_lbl = tk.Label(top_row, text="Checking GitHub...", bg=SURFACE2, fg=TEXT2, padx=8, pady=2, font=("DejaVu Sans", 9, "bold"))
        self.latest_lbl.pack(side="right")
        tk.Label(
            hdr,
            text="Free, Open Source (AGPLv3) — 1-Click Master Setup, Auto-Updater & mTLS Node Enrollment (Linux / ARM64)",
            bg=BG, fg=TEXT3, font=("DejaVu Sans", 9.5),
        ).pack(anchor="w", pady=(3, 0))

        card = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=18, pady=16)
        card.pack(fill="x", padx=22)

        mode_row = tk.Frame(card, bg=SURFACE)
        mode_row.pack(fill="x", pady=(0, 12))
        for val, lbl in [("master", "Main Server (Master + WebUI)"), ("node", "Join as Worker Node (1-Click Join Token)")]:
            rb = tk.Radiobutton(
                mode_row, text=lbl, variable=self.mode_var, value=val, command=self._toggle_fields,
                bg=SURFACE, fg=CREAM, selectcolor=SURFACE2, activebackground=SURFACE, activeforeground=CREAM,
                font=("DejaVu Sans", 10, "bold"),
            )
            rb.pack(side="left", padx=(0, 20))

        self.join_frame = tk.Frame(card, bg=SURFACE)
        self.join_frame.pack(fill="x", pady=(0, 10))
        tk.Label(self.join_frame, text="JOIN TOKEN (mass-join://...)", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        tk.Entry(
            self.join_frame, textvariable=self.join_var, bg=SURFACE2, fg=CREAM, insertbackground=CREAM,
            relief="flat", highlightbackground=BORDER, highlightthickness=1, font=("DejaVu Sans Mono", 10),
        ).pack(fill="x", ipady=5, pady=(3, 0))

        row_id = tk.Frame(card, bg=SURFACE)
        row_id.pack(fill="x", pady=(0, 10))
        c1 = tk.Frame(row_id, bg=SURFACE)
        c1.pack(side="left", fill="x", expand=True, padx=(0, 10))
        tk.Label(c1, text="DEVICE NAME (NODE ID)", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        tk.Entry(
            c1, textvariable=self.name_var, bg=SURFACE2, fg=CREAM, insertbackground=CREAM,
            relief="flat", highlightbackground=BORDER, highlightthickness=1, font=("DejaVu Sans", 10),
        ).pack(fill="x", ipady=5, pady=(3, 0))

        c2 = tk.Frame(row_id, bg=SURFACE)
        c2.pack(side="left", fill="x")
        tk.Label(c2, text="ROLE", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        ttk.Combobox(c2, textvariable=self.role_var, values=["workstation", "server", "rack", "nas", "pc"], state="readonly", width=16).pack(pady=(3, 0))

        row_dir = tk.Frame(card, bg=SURFACE)
        row_dir.pack(fill="x", pady=(0, 14))
        tk.Label(row_dir, text="INSTALL DIRECTORY", bg=SURFACE, fg=TEXT3, font=("DejaVu Sans", 9, "bold")).pack(anchor="w")
        dbar = tk.Frame(row_dir, bg=SURFACE)
        dbar.pack(fill="x", pady=(3, 0))
        tk.Entry(
            dbar, textvariable=self.dir_var, bg=SURFACE2, fg=CREAM, insertbackground=CREAM,
            relief="flat", highlightbackground=BORDER, highlightthickness=1, font=("DejaVu Sans", 10),
        ).pack(side="left", fill="x", expand=True, ipady=5)
        tk.Button(
            dbar, text="...", command=self._browse, bg=SURFACE2, fg=CREAM, relief="flat",
            padx=12, pady=5, cursor="hand2",
        ).pack(side="left", padx=(8, 0))

        btns = tk.Frame(card, bg=SURFACE)
        btns.pack(fill="x")
        self.run_btn = tk.Button(
            btns, text="Install & Connect", command=self._run_action,
            bg=CREAM, fg=ON_CREAM, relief="flat", font=("DejaVu Sans", 10, "bold"),
            padx=18, pady=8, cursor="hand2",
        )
        self.run_btn.pack(side="left")
        self.update_btn = tk.Button(
            btns, text="Check & Update Latest", command=self._run_update_only,
            bg=SURFACE2, fg=CREAM, relief="flat", font=("DejaVu Sans", 10, "bold"),
            padx=14, pady=8, cursor="hand2",
        )
        self.update_btn.pack(side="left", padx=(10, 0))
        tk.Button(
            btns, text="Open Master WebUI (:6280)", command=lambda: webbrowser.open("http://127.0.0.1:6280"),
            bg=SURFACE2, fg=CREAM, relief="flat", font=("DejaVu Sans", 10),
            padx=14, pady=8, cursor="hand2",
        ).pack(side="left", padx=(10, 0))

        log_wrap = tk.Frame(self, bg=SURFACE, highlightbackground=BORDER, highlightthickness=1, padx=12, pady=10)
        log_wrap.pack(fill="both", expand=True, padx=22, pady=14)
        self.log = scrolledtext.ScrolledText(log_wrap, bg=BG, fg=TEXT2, relief="flat", font=("DejaVu Sans Mono", 9))
        self.log.pack(fill="both", expand=True)
        self._toggle_fields()

    def _check_latest_bg(self):
        try:
            rel = resolve_latest_release()
            self.latest_rel = rel
            if rel:
                self.after(0, lambda: self.latest_lbl.config(text=f"Latest: {rel['tag']}"))
            else:
                self.after(0, lambda: self.latest_lbl.config(text="GitHub: no Linux asset yet"))
        except Exception:
            self.after(0, lambda: self.latest_lbl.config(text="GitHub: offline"))

    def _toggle_fields(self):
        if self.mode_var.get() == "node":
            self.join_frame.pack(fill="x", pady=(0, 10))
            self.run_btn.config(text="Install & Connect Node")
        else:
            self.join_frame.pack_forget()
            self.run_btn.config(text="Install / Upgrade Master")

    def _browse(self):
        d = filedialog.askdirectory(initialdir=self.dir_var.get())
        if d:
            self.dir_var.set(d)

    def _append_log(self, line):
        self.after(0, lambda: (self.log.insert("end", line), self.log.see("end")))

    def _run_update_only(self):
        install_dir = self.dir_var.get().strip()
        self.run_btn.config(state="disabled")
        self.update_btn.config(state="disabled")

        def worker():
            try:
                rel = resolve_latest_release()
                if not rel:
                    self._append_log("[ERROR] No matching Linux release found on GitHub Releases.\n")
                    return
                download_and_extract_release(rel, install_dir, self._append_log)
            except Exception as exc:
                self._append_log(f"[ERROR] {exc}\n")
            finally:
                self.after(0, lambda: (self.run_btn.config(state="normal"), self.update_btn.config(state="normal")))

        threading.Thread(target=worker, daemon=True).start()

    def _run_action(self):
        mode = self.mode_var.get()
        install_dir = self.dir_var.get().strip()
        node_id = re.sub(r"[^A-Za-z0-9._-]", "", self.name_var.get().strip()) or "mast-node-01"
        role = self.role_var.get().strip() or "workstation"
        join_uri = self.join_var.get().strip()

        if mode == "node" and not join_uri.startswith("mass-join://"):
            messagebox.showwarning("Mast Operation Mesh", "Paste a valid 'mass-join://...' Join Token from Master WebUI (+ Add Node).")
            return

        self.run_btn.config(state="disabled")
        self.update_btn.config(state="disabled")

        def worker():
            try:
                if not os.path.isfile(os.path.join(install_dir, "start_mass_v3.bash")):
                    rel = resolve_latest_release()
                    if rel:
                        download_and_extract_release(rel, install_dir, self._append_log)
                work_dir = install_dir if os.path.isdir(install_dir) else os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "backend"))
                if mode == "master":
                    cmd = ["bash", os.path.join(work_dir, "start_mass_v3.bash"), "--auto"]
                else:
                    cmd = [
                        "bash", os.path.join(work_dir, "setup_mass_node_v3.bash"),
                        "--node-id", node_id, "--role", role, "--join", join_uri, "--auto",
                    ]
                self._append_log("$ " + " ".join(cmd) + "\n")
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=work_dir)
                for line in proc.stdout:
                    self._append_log(line)
                rc = proc.wait()
                self._append_log(f"\n[Exit code: {rc}]\n")
            except Exception as exc:
                self._append_log(f"[ERROR] {exc}\n")
            finally:
                self.after(0, lambda: (self.run_btn.config(state="normal"), self.update_btn.config(state="normal")))

        threading.Thread(target=worker, daemon=True).start()


if __name__ == "__main__":
    MastLinuxInstaller().mainloop()
