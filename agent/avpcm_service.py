"""
avpcm_service.py — Windows Service wrapper for AVPCM-ZT Agent

This file runs the agent as a proper Windows background service.
The service starts automatically on boot and restarts if it crashes.

Requirements:
    pip install pywin32
    python avpcm_service.py install   (run as Administrator)
    python avpcm_service.py start
"""

import sys
import os
import time
import threading
import logging
from pathlib import Path

# Add agent directory to path
AGENT_DIR = Path(__file__).parent
sys.path.insert(0, str(AGENT_DIR))

# ── Logging setup ─────────────────────────────────────────────────────────────
LOG_FILE = AGENT_DIR / "avpcm_agent.log"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ]
)
log = logging.getLogger("avpcm-zt")


# ── Try importing pywin32 ─────────────────────────────────────────────────────
try:
    import win32serviceutil
    import win32service
    import win32event
    import servicemanager
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False


# ── Agent thread runner ───────────────────────────────────────────────────────

def run_agent_loop():
    """Run the agent in a loop — restarts automatically if it crashes."""
    while True:
        try:
            log.info("Starting AVPCM-ZT agent loop...")
            from agent_runner import run_agent
            run_agent()
        except Exception as e:
            log.error(f"Agent crashed: {e} — restarting in 10 seconds...")
            time.sleep(10)


# ── Windows Service class ─────────────────────────────────────────────────────

if HAS_WIN32:
    class AVPCMAgentService(win32serviceutil.ServiceFramework):
        _svc_name_         = "AVPCMZTAgent"
        _svc_display_name_ = "AVPCM-ZT Security Agent"
        _svc_description_  = (
            "Automated Vulnerability & Patch/Compliance Management - Zero Trust Agent. "
            "Monitors this endpoint and reports to the AVPCM-ZT server."
        )

        def __init__(self, args):
            win32serviceutil.ServiceFramework.__init__(self, args)
            self._stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._agent_thread = None

        def SvcStop(self):
            log.info("Service stop requested.")
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            win32event.SetEvent(self._stop_event)

        def SvcDoRun(self):
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, "")
            )
            log.info("AVPCM-ZT Agent service started.")

            # Run agent in a background thread
            self._agent_thread = threading.Thread(
                target=run_agent_loop, daemon=True, name="avpcm-agent"
            )
            self._agent_thread.start()

            # Wait for stop signal
            win32event.WaitForSingleObject(self._stop_event, win32event.INFINITE)
            log.info("AVPCM-ZT Agent service stopped.")


# ── CLI entry point ───────────────────────────────────────────────────────────

def print_usage():
    print("""
AVPCM-ZT Agent — Windows Service Manager
=========================================
Usage (run as Administrator):

  python avpcm_service.py install     Install the service
  python avpcm_service.py start       Start the service
  python avpcm_service.py stop        Stop the service
  python avpcm_service.py restart     Restart the service
  python avpcm_service.py remove      Uninstall the service
  python avpcm_service.py status      Show current service status
  python avpcm_service.py run         Run agent directly (no service, for testing)

Notes:
  - Must be run as Administrator for install/start/stop/remove
  - Requires: pip install pywin32
  - Logs are written to: avpcm_agent.log (in the agent folder)
  - Service auto-starts on Windows boot after installation
""")


def show_status():
    if not HAS_WIN32:
        print("pywin32 not installed. Run: pip install pywin32")
        return
    try:
        status = win32serviceutil.QueryServiceStatus("AVPCMZTAgent")
        states = {
            win32service.SERVICE_STOPPED:          "STOPPED",
            win32service.SERVICE_START_PENDING:     "STARTING",
            win32service.SERVICE_STOP_PENDING:      "STOPPING",
            win32service.SERVICE_RUNNING:           "RUNNING",
            win32service.SERVICE_CONTINUE_PENDING:  "RESUMING",
            win32service.SERVICE_PAUSE_PENDING:     "PAUSING",
            win32service.SERVICE_PAUSED:            "PAUSED",
        }
        state = states.get(status[1], f"UNKNOWN ({status[1]})")
        print(f"AVPCM-ZT Agent Service: {state}")
    except Exception as e:
        print(f"Service not found or error: {e}")
        print("Run 'python avpcm_service.py install' first.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print_usage()
        sys.exit(0)

    cmd = sys.argv[1].lower()

    if cmd == "run":
        # Run directly without service wrapper — useful for testing
        log.info("Running agent directly (non-service mode)...")
        run_agent_loop()

    elif cmd == "status":
        show_status()

    elif not HAS_WIN32:
        print("ERROR: pywin32 is not installed.")
        print("Run this first: pip install pywin32")
        print("Then re-run this script as Administrator.")
        sys.exit(1)

    elif cmd in ("install", "start", "stop", "restart", "remove",
                 "update", "debug", "egg_info"):
        win32serviceutil.HandleCommandLine(AVPCMAgentService)

    else:
        print(f"Unknown command: {cmd}")
        print_usage()
        sys.exit(1)