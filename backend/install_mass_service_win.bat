@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1

REM ============================================================================
REM MASS Portal - Windows Boot Autostart & Crash Recovery Installer
REM - When run as Administrator: installs elevated Scheduled Task (MASS_Portal_Autostart)
REM - When run as standard user: installs Unicode-safe HKCU Run autostart (no UAC error)
REM ============================================================================

set "BACKEND_DIR=%~dp0"
if "%BACKEND_DIR:~-1%"=="\" set "BACKEND_DIR=%BACKEND_DIR:~0,-1%"
set "START_BAT=%BACKEND_DIR%\start_mass_v3.bat"
set "TASK_NAME=MASS_Portal_Autostart"
set "RAW_ARG=%~1"
set "CMD=%~1"
if "%CMD%"=="" set "CMD=install"

set "MASS_BACKEND_DIR=%BACKEND_DIR%"
set "MASS_START_BAT=%START_BAT%"
set "MASS_TASK_NAME=%TASK_NAME%"

set "IS_ADMIN=0"
net session >nul 2>&1
if not errorlevel 1 set "IS_ADMIN=1"

if /I "%CMD%"=="install" goto do_install
if /I "%CMD%"=="uninstall" goto do_uninstall
if /I "%CMD%"=="status" goto do_status

echo Usage: %~nx0 [install^|uninstall^|status]
set "EXIT_CODE=1"
goto finish

:do_install
if not exist "%START_BAT%" (
    echo [X] start_mass_v3.bat not found at %START_BAT%
    set "EXIT_CODE=1"
    goto finish
)

if "%IS_ADMIN%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $user=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name; $startBat=$env:MASS_START_BAT; $workDir=$env:MASS_BACKEND_DIR; $taskName=$env:MASS_TASK_NAME; $action=New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c \"\"' + $startBat + '\" --auto\"') -WorkingDirectory $workDir; $trigger=New-ScheduledTaskTrigger -AtLogOn -User $user; $principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1); Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null; Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -ErrorAction SilentlyContinue"
    if not errorlevel 1 (
        echo [OK] Scheduled Task '%TASK_NAME%' installed as Administrator ^(interactive logon + crash restart^).
        set "EXIT_CODE=0"
        goto finish
    )
    echo [!] Scheduled Task registration failed; falling back to User Autostart ^(HKCU Run^)...
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $startBat=$env:MASS_START_BAT; $taskName=$env:MASS_TASK_NAME; $cmd='cmd.exe /c \"\"' + $startBat + '\" --auto\"'; Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -Value $cmd -Type String"
if errorlevel 1 (
    echo [X] Failed to configure Windows autostart for %TASK_NAME%.
    set "EXIT_CODE=1"
    goto finish
)
echo [OK] '%TASK_NAME%' installed to Windows User Autostart ^(HKCU\...\Run - no Administrator privileges required^).
if "%IS_ADMIN%"=="0" (
    echo [INFO] For elevated Task Scheduler ^(crash-restart policy^), right-click %~nx0 and choose "Run as administrator".
)
set "EXIT_CODE=0"
goto finish

:do_uninstall
powershell -NoProfile -ExecutionPolicy Bypass -Command "$taskName=$env:MASS_TASK_NAME; Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -ErrorAction SilentlyContinue"
if "%IS_ADMIN%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$taskName=$env:MASS_TASK_NAME; if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false }"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$taskName=$env:MASS_TASK_NAME; if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) { Write-Host '[!] Admin Scheduled Task still exists - run as Administrator to remove it.'; exit 2 }"
    if errorlevel 2 (
        set "EXIT_CODE=1"
        goto finish
    )
)
echo [OK] Autostart '%TASK_NAME%' removed ^(if present^).
set "EXIT_CODE=0"
goto finish

:do_status
powershell -NoProfile -ExecutionPolicy Bypass -Command "$taskName=$env:MASS_TASK_NAME; $t=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue; $runVal=(Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -ErrorAction SilentlyContinue).$taskName; if ($t) { Write-Host ('[OK] ' + $taskName + ': TASK_SCHEDULER (' + $t.State + ')'); exit 0 } elseif ($runVal) { Write-Host ('[OK] ' + $taskName + ': USER_RUN_AUTOSTART (' + $runVal + ')'); exit 0 } else { Write-Host ('[INFO] ' + $taskName + ': NOT_INSTALLED'); exit 1 }"
set "EXIT_CODE=%ERRORLEVEL%"
goto finish

:finish
if "%RAW_ARG%"=="" (
    echo.
    pause
)
exit /b %EXIT_CODE%
