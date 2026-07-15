import subprocess
import json


def check_disk_encryption(mode: str, parameters: dict):
    """
    Checks whether BitLocker is enabled and fully encrypted on fixed drives.
    If mode is enforce, attempts to enable BitLocker on any unencrypted fixed volumes.
    """
    print("COMPLIANCE CHECK: disk_encryption_enabled")

    try:
        result = subprocess.run(
            [
                "powershell", "-Command",
                "Get-BitLockerVolume | Select-Object -Property MountPoint,VolumeStatus,EncryptionPercentage,ProtectionStatus | ConvertTo-Json"
            ],
            capture_output=True,
            text=True,
            timeout=60
        )

        print("DISK ENCRYPTION CHECK OUTPUT:", result.stdout)

        if result.returncode != 0 or not result.stdout.strip():
            return {
                "status": "FAILED",
                "detail": "Could not retrieve BitLocker status. BitLocker may not be available on this device."
            }

        try:
            raw = json.loads(result.stdout.strip())
        except Exception:
            return {
                "status": "FAILED",
                "detail": "Could not parse BitLocker status output"
            }

        if isinstance(raw, dict):
            raw = [raw]

        volumes = []
        for volume in raw:
            mount_point = volume.get("MountPoint")
            if not mount_point:
                continue

            protection_status = volume.get("ProtectionStatus")
            encryption_percentage = volume.get("EncryptionPercentage")
            volume_status = volume.get("VolumeStatus")

            try:
                encryption_percentage = int(str(encryption_percentage or 0))
            except Exception:
                encryption_percentage = 0

            volumes.append({
                "mount_point": mount_point,
                "protection_status": protection_status,
                "encryption_percentage": encryption_percentage,
                "volume_status": volume_status,
            })

        if not volumes:
            return {
                "status": "FAILED",
                "detail": "No BitLocker-capable volumes were detected"
            }

        issues = []
        for vol in volumes:
            mount_point = vol["mount_point"]
            protection_status = vol["protection_status"]
            encryption_percentage = vol["encryption_percentage"]
            volume_status = vol.get("volume_status") or "unknown"

            protected = str(protection_status).strip().lower() in ("1", "on", "true")
            encrypted = encryption_percentage == 100 and str(volume_status).strip().lower() in ("fullyencrypted", "fully encrypted")

            if not protected or not encrypted:
                issues.append(
                    f"{mount_point} (status={volume_status}, protection={protection_status}, encryption={encryption_percentage}%)"
                )

        if not issues:
            return {
                "status": "PASSED",
                "detail": "BitLocker is enabled and fully encrypted on all detected volumes"
            }

        if mode == "assess":
            return {
                "status": "FAILED",
                "detail": f"BitLocker is not fully enabled on: {', '.join(issues)}"
            }

        if mode == "enforce":
            print("DISK ENCRYPTION: Attempting to enable BitLocker on unprotected volumes")
            successful = []
            failed = []

            for issue in issues:
                mount_point = issue.split(" ")[0]
                command = (
                    f"Enable-BitLocker -MountPoint '{mount_point}' "
                    f"-EncryptionMethod XtsAes128 -UsedSpaceOnly -TpmProtector -Confirm:$false"
                )

                enforce_result = subprocess.run(
                    ["powershell", "-Command", command],
                    capture_output=True,
                    text=True,
                    timeout=180
                )

                if enforce_result.returncode == 0:
                    successful.append(mount_point)
                else:
                    failed.append(
                        f"{mount_point}: {enforce_result.stderr.strip() or enforce_result.stdout.strip()}"
                    )

            if failed and successful:
                return {
                    "status": "ENFORCE_FAILED",
                    "detail": f"Partially enforced. Success: {', '.join(successful)}; failed: {', '.join(failed)}"
                }

            if failed:
                return {
                    "status": "ENFORCE_FAILED",
                    "detail": f"Failed to enable BitLocker: {', '.join(failed)}"
                }

            return {
                "status": "ENFORCED",
                "detail": f"BitLocker enabled on volumes: {', '.join(successful)}"
            }

        return {
            "status": "FAILED",
            "detail": "Unsupported compliance mode"
        }

    except Exception as e:
        print("DISK ENCRYPTION CHECK EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "detail": f"BitLocker check failed with error: {str(e)}"
        }