# security_portal_launcher.py
# One-click launcher that starts the Streamlit server and opens a browser tab.
# Works both in-source and when frozen with PyInstaller.
#
# Persistence fix:
# - In PyInstaller onefile, resources extract into a TEMP folder that gets deleted on exit.
# - If the app writes "vault.json" or notes attachments relative to CWD, they'd go into TEMP and "disappear".
# - We therefore set the working directory to a persistent DATA folder (next to the exe if possible, else %APPDATA%).
#
# Extras:
# - Writes logs to %APPDATA%\SecurityPortal\logs\
# - Keeps console open on error
# - Disables Streamlit dev mode via env var and local config

from __future__ import annotations

import os
import sys
import threading
import webbrowser
import traceback
from datetime import datetime
from pathlib import Path
import socket
import shutil


def resource_path(rel: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent)).resolve()
    return (base / rel).resolve()


def appdata_root() -> Path:
    root = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
    d = Path(root) / "SecurityPortal"
    d.mkdir(parents=True, exist_ok=True)
    return d


def log_path() -> Path:
    d = appdata_root() / "logs"
    d.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return d / f"security_portal_{ts}.log"


def port_free(host: str, port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.2)
            return s.connect_ex((host, port)) != 0
    except Exception:
        return True


def _is_writable_dir(d: Path) -> bool:
    try:
        d.mkdir(parents=True, exist_ok=True)
        test = d / ".__write_test__"
        test.write_text("ok", encoding="utf-8")
        test.unlink(missing_ok=True)
        return True
    except Exception:
        return False


def data_dir() -> Path:
    # User override
    env = os.environ.get("SECURITY_PORTAL_DATA_DIR")
    if env:
        p = Path(env).expanduser().resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    # Prefer "SecurityPortalData" next to the exe (portable on USB / same folder copy)
    try:
        if getattr(sys, "frozen", False):
            exe_dir = Path(sys.executable).resolve().parent
        else:
            exe_dir = Path(__file__).resolve().parent
        cand = exe_dir / "SecurityPortalData"
        if _is_writable_dir(cand):
            return cand
    except Exception:
        pass

    # Fallback to APPDATA
    cand = appdata_root() / "data"
    cand.mkdir(parents=True, exist_ok=True)
    return cand


def ensure_local_streamlit_config(d: Path) -> None:
    # Ensure .streamlit/config.toml exists in the DATA dir so global config can't force dev mode.
    try:
        src_cfg = resource_path(".streamlit") / "config.toml"
        dst_dir = d / ".streamlit"
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst_cfg = dst_dir / "config.toml"

        if not src_cfg.exists():
            dst_cfg.write_text("[global]\ndevelopmentMode=false\n", encoding="utf-8")
            return

        if not dst_cfg.exists():
            shutil.copy2(src_cfg, dst_cfg)

        # Force dev mode disabled (append override; last wins)
        with dst_cfg.open("a", encoding="utf-8") as f:
            f.write("\n[global]\ndevelopmentMode = false\n")
    except Exception:
        pass


def main() -> int:
    # Force Streamlit out of dev mode even if the machine has a global config enabling it
    os.environ.setdefault("STREAMLIT_GLOBAL_DEVELOPMENT_MODE", "false")
    os.environ.setdefault("STREAMLIT_BROWSER_GATHER_USAGE_STATS", "false")

    host = os.environ.get("SECURITY_PORTAL_HOST", "localhost")
    port = int(os.environ.get("SECURITY_PORTAL_PORT", "8501"))

    app_path = resource_path("portal_app.py")
    if not app_path.exists():
        print(f"[FATAL] portal_app.py not found at: {app_path}")
        return 2

    # Use persistent data dir as CWD (so vault.json & notes survive restarts)
    ddir = data_dir()
    ensure_local_streamlit_config(ddir)
    try:
        os.chdir(ddir)
    except Exception:
        pass

    # If port is busy, try a few next ports
    if not port_free(host, port):
        for p in range(port + 1, port + 20):
            if port_free(host, p):
                port = p
                break

    url = f"http://{host}:{port}"
    lp = log_path()

    # Open browser shortly after the server starts
    threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    try:
        from streamlit.web import cli as stcli

        sys.argv = [
            "streamlit",
            "run",
            str(app_path),
            "--server.address",
            host,
            "--server.port",
            str(port),
            "--server.headless",
            "true",
            "--server.fileWatcherType",
            "none",
            "--browser.gatherUsageStats",
            "false",
        ]
        return stcli.main()  # type: ignore[return-value]
    except Exception:
        tb = traceback.format_exc()
        try:
            lp.write_text(tb, encoding="utf-8")
        except Exception:
            pass

        print("\n[ERROR] Nem indult el a szerver.\n")
        print("Adat könyvtár (ide ment a vault / notes):")
        print(f"  {ddir}\n")
        print(f"Részletes log: {lp}\n")
        print(tb)

        # Keep console open when frozen (double click)
        if getattr(sys, "frozen", False):
            input("\nNyomj ENTER-t a kilépéshez...")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
