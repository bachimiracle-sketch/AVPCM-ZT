import subprocess


def check_patch_management(mode: str, parameters: dict):
    """
    Checks whether there are pending Windows updates.
    If mode is enforce, attempts to download and install available updates.
    """
    print("COMPLIANCE CHECK: patch_management")

    try:
        check_script = (
            "$session = New-Object -ComObject Microsoft.Update.Session; "
            "$searcher = $session.CreateUpdateSearcher(); "
            "$search = $searcher.Search(\"IsInstalled=0 and Type='Software'\"); "
            "$search.Updates.Count"
        )

        result = subprocess.run(
            [
                "powershell", "-Command",
                check_script,
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )

        print("PATCH MANAGEMENT CHECK OUTPUT:", result.stdout)

        if result.returncode != 0 or not result.stdout.strip():
            return {
                "status": "FAILED",
                "detail": "Could not query Windows Update status. Ensure Windows Update is available and PowerShell can access it."
            }

        output = result.stdout.strip()
        pending_count = 0
        try:
            pending_count = int(output)
        except ValueError:
            return {
                "status": "FAILED",
                "detail": f"Unexpected Windows Update query output: {output}"
            }

        if pending_count == 0:
            return {
                "status": "PASSED",
                "detail": "No pending Windows updates were detected."
            }

        if mode == "assess":
            return {
                "status": "FAILED",
                "detail": f"There are {pending_count} pending Windows updates awaiting installation."
            }

        if mode == "enforce":
            print("PATCH MANAGEMENT: Attempting to download and install pending updates")
            install_script = (
                "$session = New-Object -ComObject Microsoft.Update.Session; "
                "$searcher = $session.CreateUpdateSearcher(); "
                "$search = $searcher.Search(\"IsInstalled=0 and Type='Software'\"); "
                "if ($search.Updates.Count -eq 0) { exit 0 }; "
                "$updates = New-Object -ComObject Microsoft.Update.UpdateColl; "
                "foreach ($u in $search.Updates) { $null = $updates.Add($u) }; "
                "$downloader = $session.CreateUpdateDownloader(); $downloader.Updates = $updates; $downloader.Download(); "
                "$installer = $session.CreateUpdateInstaller(); $installer.Updates = $updates; $result = $installer.Install(); "
                "if ($result.ResultCode -in 2,3,4) { exit 0 } else { Write-Output $result.ResultCode; exit 1 }"
            )
            enforce_result = subprocess.run(
                [
                    "powershell", "-Command",
                    install_script,
                ],
                capture_output=True,
                text=True,
                timeout=900,
            )

            print("PATCH MANAGEMENT ENFORCE OUTPUT:", enforce_result.stdout, enforce_result.stderr)

            if enforce_result.returncode == 0:
                return {
                    "status": "ENFORCED",
                    "detail": "Pending Windows updates were downloaded and installed successfully. A reboot may be required."
                }

            return {
                "status": "ENFORCE_FAILED",
                "detail": f"Failed to install Windows updates: {enforce_result.stderr.strip() or enforce_result.stdout.strip()}"
            }

        return {
            "status": "FAILED",
            "detail": "Unsupported compliance mode"
        }

    except Exception as e:
        print("PATCH MANAGEMENT CHECK EXCEPTION:", str(e))
        return {
            "status": "FAILED",
            "detail": f"Patch management check failed with error: {str(e)}"
        }
