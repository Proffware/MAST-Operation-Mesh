@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1

REM ============================================================================
REM Mast Operation Mesh - Windows Boot Autostart & Always-On Watchdog Installer
REM - When run as Administrator: installs elevated Scheduled Task (MAST_Operation_Mesh_Autostart)
REM - When run as standard user: installs HKCU Run autostart (zero UAC error)
REM ============================================================================

set "BACKEND_DIR=%~dp0"
if "%BACKEND_DIR:~-1%"=="\" set "BACKEND_DIR=%BACKEND_DIR:~0,-1%"
set "START_BAT=%BACKEND_DIR%\start_mass_v3.bat"
set "KEEPALIVE_VBS=%BACKEND_DIR%\mast_keepalive.vbs"
set "TASK_NAME=MAST_Operation_Mesh_Autostart"
set "LEGACY_TASK_NAME=MASS_Portal_Autostart"
set "RAW_ARG=%~1"
set "CMD=%~1"
if "%CMD%"=="" set "CMD=install"

set "MASS_BACKEND_DIR=%BACKEND_DIR%"
set "MASS_START_BAT=%START_BAT%"
set "MASS_KEEPALIVE_VBS=%KEEPALIVE_VBS%"
set "MASS_TASK_NAME=%TASK_NAME%"
set "MASS_LEGACY_TASK_NAME=%LEGACY_TASK_NAME%"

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
if not exist "%START_BAT%" if not exist "%KEEPALIVE_VBS%" (
    echo [X] Neither mast_keepalive.vbs nor start_mass_v3.bat found in %BACKEND_DIR%
    set "EXIT_CODE=1"
    goto finish
)

if "%IS_ADMIN%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $user=[System.Security.Principal.WindowsIdentity]::GetCurrent().Name; $startBat=$env:MASS_START_BAT; $vbs=$env:MASS_KEEPALIVE_VBS; $workDir=$env:MASS_BACKEND_DIR; $taskName=$env:MASS_TASK_NAME; $legacy=$env:MASS_LEGACY_TASK_NAME; if (Test-Path $vbs) { $exe='wscript.exe'; $arg=('//B //NoLogo \"' + $vbs + '\"') } else { $exe='cmd.exe'; $arg=('/c \"\"' + $startBat + '\" --auto\"') }; $action=New-ScheduledTaskAction -Execute $exe -Argument $arg -WorkingDirectory $workDir; $trigger=New-ScheduledTaskTrigger -AtLogOn -User $user; $principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest; $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew; if (Get-ScheduledTask -TaskName $legacy -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $legacy -Confirm:$false }; Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null; Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $legacy -ErrorAction SilentlyContinue; Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -ErrorAction SilentlyContinue"
    if not errorlevel 1 (
        echo [OK] Scheduled Task '%TASK_NAME%' installed as Administrator ^(always-on logon watchdog, legacy task removed^).
        set "EXIT_CODE=0"
        goto finish
    )
    echo [!] Scheduled Task registration failed; falling back to User Autostart ^(HKCU Run^)...
)

powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $startBat=$env:MASS_START_BAT; $vbs=$env:MASS_KEEPALIVE_VBS; $taskName=$env:MASS_TASK_NAME; $legacy=$env:MASS_LEGACY_TASK_NAME; if (Test-Path $vbs) { $cmd='wscript.exe //B //NoLogo \"' + $vbs + '\"' } else { $cmd='cmd.exe /c \"\"' + $startBat + '\" --auto\"' }; Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -Value $cmd -Type String; Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $legacy -ErrorAction SilentlyContinue"
if errorlevel 1 (
    echo [X] Failed to configure Windows autostart for %TASK_NAME%.
    set "EXIT_CODE=1"
    goto finish
)
echo [OK] '%TASK_NAME%' installed to Windows User Autostart ^(HKCU\...\Run - no Administrator privileges required^).
if "%IS_ADMIN%"=="0" (
    echo [INFO] For elevated Task Scheduler ^(unlimited runtime + restart policy^), right-click %~nx0 and choose "Run as administrator".
)
set "EXIT_CODE=0"
goto finish

:do_uninstall
powershell -NoProfile -ExecutionPolicy Bypass -Command "$taskName=$env:MASS_TASK_NAME; $legacy=$env:MASS_LEGACY_TASK_NAME; Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $taskName -ErrorAction SilentlyContinue; Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name $legacy -ErrorAction SilentlyContinue"
if "%IS_ADMIN%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "foreach ($n in @($env:MASS_TASK_NAME, $env:MASS_LEGACY_TASK_NAME)) { if (Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $n -Confirm:$false } }"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -Command "foreach ($n in @($env:MASS_TASK_NAME, $env:MASS_LEGACY_TASK_NAME)) { if (Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue) { Write-Host ('[!] Admin Scheduled Task still exists: ' + $n + ' - run as Administrator to remove it.'); exit 2 } }"
    if errorlevel 2 (
        set "EXIT_CODE=1"
        goto finish
    )
)
echo [OK] Autostart '%TASK_NAME%' and legacy '%LEGACY_TASK_NAME%' removed ^(if present^).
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
