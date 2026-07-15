import json
import subprocess
import time
import hashlib

from change_flag import set_change_flag


def get_uninstall_registry_snapshot():
    powershell_command = r"""
    $paths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    $results = foreach ($path in $paths) {
        Get-ItemProperty $path -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName } |
        Select-Object PSChildName, DisplayName, DisplayVersion
    }

    $results | ConvertTo-Json -Depth 3
    """

    completed = subprocess.run(
        ["powershell", "-Command", powershell_command],
        capture_output=True,
        text=True,
        check=True,
    )

    output = completed.stdout.strip()

    if not output:
        return []

    data = json.loads(output)

    if isinstance(data, dict):
        data = [data]

    normalized = sorted(
        data,
        key=lambda x: (
            x.get("PSChildName") or "",
            x.get("DisplayName") or "",
            x.get("DisplayVersion") or "",
        )
    )

    return normalized


def compute_snapshot_hash(snapshot):
    serialized = json.dumps(snapshot, sort_keys=True)
    return hashlib.sha256(serialized.encode()).hexdigest()


def watch_software_changes(poll_interval=30):
    print("Software change watcher started")

    previous_hash = None

    while True:
        try:
            snapshot = get_uninstall_registry_snapshot()
            current_hash = compute_snapshot_hash(snapshot)

            if previous_hash is None:
                previous_hash = current_hash
            elif current_hash != previous_hash:
                print("Software registry change detected")
                set_change_flag()
                previous_hash = current_hash

        except Exception as e:
            print("Software watcher error:", str(e))

        time.sleep(poll_interval)

if __name__ == "__main__":
    watch_software_changes()