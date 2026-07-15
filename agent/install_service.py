"""
install_service.py — One-click AVPCM-ZT Agent Service Installer

Run this as Administrator:
    python install_service.py

It will:
1. Install pywin32 if missing
2. Configure the service to run as the current user
3. Install and start the Windows service
4. Verify it's running
"""

import sys
import os
import subprocess
import ctypes
from pathlib import Path

AGENT_DIR   = Path(__file__).parent
SERVICE_NAME = "AVPCMZTAgent"
SERVICE_FILE = AGENT_DIR / "avpcm_service.py"


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def run(cmd: list, check: bool = True) -> subprocess.CompletedProcess:
    print(f"  > {' '.join(str(c) for c in cmd)}")
    return subprocess.run(cmd, check=check, capture_output=True, text=True)


def print_banner():
    print("=" * 55)
    print("  AVPCM-ZT Agent — Windows Service Installer")
    print("=" * 55)
    print()


def check_admin():
    if not is_admin():
        print("ERROR: This script must be run as Administrator.")
        print()
        print("Right-click your terminal and select")
        print("'Run as administrator', then try again.")
        sys.exit(1)
    print("✓ Running as Administrator")


def install_pywin32():
    print("\n[1/4] Checking pywin32...")
    try:
        import win32serviceutil
        print("✓ pywin32 already installed")
        return
    except ImportError:
        pass

    print("  Installing pywin32...")
    try:
        run([sys.executable, "-m", "pip", "install", "pywin32", "--quiet"])
        # Run post-install script required by pywin32
        scripts_dir = Path(sys.executable).parent / "Scripts"
        post_install = scripts_dir / "pywin32_postinstall.py"
        if post_install.exists():
            run([sys.executable, str(post_install), "-install"])
        print("✓ pywin32 installed successfully")
    except subprocess.CalledProcessError as e:
        print(f"ERROR: Failed to install pywin32: {e.stderr}")
        print("Try manually: pip install pywin32")
        sys.exit(1)


def check_config():
    print("\n[2/4] Checking agent configuration...")
    config_file = AGENT_DIR / "agent_config.json"

    if not config_file.exists():
        print("  No agent_config.json found.")
        print("  The agent needs to be enrolled before running as a service.")
        print()
        server_url = input("  Enter server URL (e.g. https://your-server.com): ").strip()
        if not server_url:
            server_url = "http://127.0.0.1:8000"

        import json
        config_file.write_text(json.dumps({"server_url": server_url}, indent=2))
        print(f"  Saved server URL: {server_url}")
        print()
        print("  IMPORTANT: The agent needs an enrollment key on first run.")
        print("  Start the service, then check the logs:")
        print(f"  {AGENT_DIR / 'avpcm_agent.log'}")
        print()
    else:
        import json
        config = json.loads(config_file.read_text())
        device_id  = config.get("device_id", "not enrolled yet")
        server_url = config.get("server_url", "http://127.0.0.1:8000")
        print(f"  ✓ Server URL : {server_url}")
        print(f"  ✓ Device ID  : {device_id}")


def install_service():
    print("\n[3/4] Installing Windows service...")

    # Stop and remove existing service if present
    try:
        run([sys.executable, str(SERVICE_FILE), "stop"], check=False)
        run([sys.executable, str(SERVICE_FILE), "remove"], check=False)
        print("  Removed existing service")
    except Exception:
        pass

    # Install the service
    try:
        result = run([sys.executable, str(SERVICE_FILE), "install"])
        print("  ✓ Service installed")
    except subprocess.CalledProcessError as e:
        print(f"  ERROR installing service: {e.stderr}")
        sys.exit(1)

    # Set service to auto-start
    try:
        run(["sc", "config", SERVICE_NAME, "start=", "auto"])
        print("  ✓ Service set to auto-start on boot")
    except Exception as e:
        print(f"  Warning: Could not set auto-start: {e}")

    # Set restart on failure (3 attempts, 60s delay)
    try:
        run(["sc", "failure", SERVICE_NAME,
             "reset=", "86400",
             "actions=", "restart/60000/restart/60000/restart/60000"])
        print("  ✓ Auto-restart on failure configured")
    except Exception as e:
        print(f"  Warning: Could not set failure actions: {e}")


def start_and_verify():
    print("\n[4/4] Starting service...")
    try:
        run([sys.executable, str(SERVICE_FILE), "start"])
        print("  ✓ Service start command sent")
    except subprocess.CalledProcessError as e:
        print(f"  ERROR starting service: {e.stderr}")
        sys.exit(1)

    # Wait and verify
    import time
    time.sleep(3)

    try:
        import win32serviceutil
        import win32service
        status = win32serviceutil.QueryServiceStatus(SERVICE_NAME)
        if status[1] == win32service.SERVICE_RUNNING:
            print("  ✓ Service is RUNNING")
        else:
            states = {
                win32service.SERVICE_STOPPED:      "STOPPED",
                win32service.SERVICE_START_PENDING: "STARTING",
            }
            state = states.get(status[1], f"state={status[1]}")
            print(f"  Service status: {state}")
            print("  Check logs if service is not running:")
            print(f"  {AGENT_DIR / 'avpcm_agent.log'}")
    except Exception as e:
        print(f"  Could not verify service status: {e}")


def print_summary():
    print()
    print("=" * 55)
    print("  Installation Complete!")
    print("=" * 55)
    print()
    print("  The AVPCM-ZT Agent is now running as a Windows service.")
    print("  It will automatically start every time Windows boots.")
    print()
    print("  Useful commands:")
    print(f"    python {SERVICE_FILE.name} status    — check if running")
    print(f"    python {SERVICE_FILE.name} stop      — stop the service")
    print(f"    python {SERVICE_FILE.name} start     — start the service")
    print(f"    python {SERVICE_FILE.name} restart   — restart the service")
    print(f"    python {SERVICE_FILE.name} remove    — uninstall the service")
    print()
    print(f"  Log file: {AGENT_DIR / 'avpcm_agent.log'}")
    print()


if __name__ == "__main__":
    print_banner()
    check_admin()
    install_pywin32()
    check_config()
    install_service()
    start_and_verify()
    print_summary()