@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1

REM ==============================================================================
REM MASS Backend - Windows Launcher (Master + Node + Tunnel)
REM Usage:
REM   start_mass_v3.bat [--node-id NAME] [--role server^|rack^|workstation^|nas^|pc] [--auto] [--rebuild] [--stop] [--status]
REM ==============================================================================

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "MASS_VER=7.0.0"
if exist "%SCRIPT_DIR%\VERSION" set /p MASS_VER=<"%SCRIPT_DIR%\VERSION"
if exist "%SCRIPT_DIR%\mass-backend\VERSION" if not exist "%SCRIPT_DIR%\VERSION" set /p MASS_VER=<"%SCRIPT_DIR%\mass-backend\VERSION"

set "AUTO_MODE=0"
set "FORCE_REBUILD=0"
set "CUSTOM_NODE_ID="
set "NODE_ROLE="
set "ACTION_MODE=start"
set "EXIT_CODE=0"

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--node-id" (set "CUSTOM_NODE_ID=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--role"    (set "NODE_ROLE=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--auto"    (set "AUTO_MODE=1" & shift & goto parse_args)
if /I "%~1"=="--rebuild" (set "FORCE_REBUILD=1" & shift & goto parse_args)
if /I "%~1"=="--stop"    (set "ACTION_MODE=stop" & set "AUTO_MODE=1" & shift & goto parse_args)
if /I "%~1"=="--status"  (set "ACTION_MODE=status" & set "AUTO_MODE=1" & shift & goto parse_args)
if /I "%~1"=="--ensure"  (set "ACTION_MODE=ensure" & set "AUTO_MODE=1" & shift & goto parse_args)
shift
goto parse_args

:args_done
if /I "%ACTION_MODE%"=="stop" (
    echo stopped > "%SCRIPT_DIR%\.mast_user_stopped"
    sc query mass-node >nul 2>&1 && net stop mass-node >nul 2>&1
    sc query mass-master >nul 2>&1 && net stop mass-master >nul 2>&1
    taskkill /F /IM mass_node.exe >nul 2>&1
    taskkill /F /IM mass_master.exe >nul 2>&1
    taskkill /F /IM cloudflared.exe >nul 2>&1
    echo   [OK] MASS surecleri durduruldu ^(watchdog beklemede^).
    goto finish
)
if /I "%ACTION_MODE%"=="ensure" (
    if exist "%SCRIPT_DIR%\mast_keepalive.ps1" (
        powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\mast_keepalive.ps1" -BackendDir "%SCRIPT_DIR%" -Once
    )
    goto finish
)
if /I "%ACTION_MODE%"=="status" (
    echo   [*] MASS V%MASS_VER% Surec ve Port Durumu:
    powershell -NoProfile -Command "$p = Get-Process mass_master,mass_node,cloudflared -ErrorAction SilentlyContinue | Select-Object ProcessName,Id,StartTime; if ($p) { $p | Format-Table -AutoSize } else { Write-Host '  [INFO] Aktif MASS sureci yok.' }; $c = Get-NetTCPConnection -State Listen -LocalPort 6277,6280,8444,8445 -ErrorAction SilentlyContinue | Select-Object LocalAddress,LocalPort,OwningProcess; if ($c) { $c | Format-Table -AutoSize } else { Write-Host '  [INFO] 6277/6280/8444/8445 dinlenmiyor.' }"
    goto finish
)
if "%AUTO_MODE%"=="0" cls
echo.
echo   ============================================================
echo                MASS Backend V%MASS_VER% [Windows + Linux]
echo   ============================================================
echo.

set "PROJECT_DIR="

for %%C in (
    "%SCRIPT_DIR%"
    "%SCRIPT_DIR%\mass-backend"
    "C:\MASS-Portal\backend"
    "%LOCALAPPDATA%\MASS-Portal\backend"
    "%USERPROFILE%\OneDrive\Masaüstü\MASSPORTAL\backend"
    "%USERPROFILE%\Desktop\MASSPORTAL\backend"
) do (
    if "!PROJECT_DIR!"=="" if exist "%%~C\CMakeLists.txt" set "PROJECT_DIR=%%~fC"
    if "!PROJECT_DIR!"=="" if exist "%%~C\build\Release\mass_master.exe" set "PROJECT_DIR=%%~fC"
    if "!PROJECT_DIR!"=="" if exist "%%~C\build\mass_master.exe" set "PROJECT_DIR=%%~fC"
)

if "%PROJECT_DIR%"=="" (
    echo   [X] MASS proje klasoru [CMakeLists.txt veya build\Release\mass_master.exe] bulunamadi.
    set "EXIT_CODE=1"
    goto finish
)
if exist "%PROJECT_DIR%\VERSION" set /p MASS_VER=<"%PROJECT_DIR%\VERSION"

pushd "%PROJECT_DIR%" >nul

if "%AUTO_MODE%"=="1" (
    if exist ".mast_user_stopped" del /F /Q ".mast_user_stopped" >nul 2>&1
    if exist "certs\ca.crt" if exist "certs\master.crt" if exist "certs\node.crt" if exist "mast_keepalive.vbs" (
        if exist "build\Release\mass_master.exe" (
            start "" wscript.exe //B //NoLogo "%PROJECT_DIR%\mast_keepalive.vbs"
            popd >nul
            goto finish
        )
        if exist "build\mass_master.exe" (
            start "" wscript.exe //B //NoLogo "%PROJECT_DIR%\mast_keepalive.vbs"
            popd >nul
            goto finish
        )
    )
)

if exist ".mass_win_config.cmd" call ".mass_win_config.cmd"

set "DEFAULT_NAME=%COMPUTERNAME%"
if "%DEFAULT_NAME%"=="" set "DEFAULT_NAME=mass-master"

if "%CUSTOM_NODE_ID%"=="" (
    if "%AUTO_MODE%"=="1" (
        if not "%SAVED_NODE_ID%"=="" (set "NODE_ID=%SAVED_NODE_ID%") else (set "NODE_ID=%DEFAULT_NAME%")
    ) else (
        echo   Bu cihazi nasil tanimlamak istersiniz?
        set "IN_NAME="
        set /p "IN_NAME=  Cihaz adi [%DEFAULT_NAME%]: "
        if "!IN_NAME!"=="" (set "NODE_ID=%DEFAULT_NAME%") else (set "NODE_ID=!IN_NAME!")
    )
) else (
    set "NODE_ID=%CUSTOM_NODE_ID%"
)

if "%NODE_ROLE%"=="" (
    if "%AUTO_MODE%"=="1" (
        if not "%SAVED_NODE_ROLE%"=="" (set "NODE_ROLE=%SAVED_NODE_ROLE%") else (set "NODE_ROLE=server")
    ) else (
        echo   Cihaz rolu secin: [1] Ana Sunucu  [2] Server Rack  [3] Workstation  [4] NAS  [5] Kisisel PC
        set "ROLE_CHOICE=1"
        set /p "ROLE_CHOICE=  Secim [1]: "
        if "!ROLE_CHOICE!"=="2" (set "NODE_ROLE=rack") else if "!ROLE_CHOICE!"=="3" (set "NODE_ROLE=workstation") else if "!ROLE_CHOICE!"=="4" (set "NODE_ROLE=nas") else if "!ROLE_CHOICE!"=="5" (set "NODE_ROLE=pc") else (set "NODE_ROLE=server")
    )
)

> ".mass_win_config.cmd" (
    echo set "SAVED_NODE_ID=%NODE_ID%"
    echo set "SAVED_NODE_ROLE=%NODE_ROLE%"
)

echo.
echo   [*] Eski surecler temizleniyor...
sc query mass-node >nul 2>&1 && net stop mass-node >nul 2>&1
sc query mass-master >nul 2>&1 && net stop mass-master >nul 2>&1
taskkill /F /IM mass_node.exe >nul 2>&1
taskkill /F /IM mass_master.exe >nul 2>&1
taskkill /F /IM cloudflared.exe >nul 2>&1
ping -n 2 127.0.0.1 >nul
echo   [OK] Eski surecler temizlendi

set "MASTER_BIN="
set "NODE_BIN="
set "CLI_BIN="
set "KEYGEN_BIN="
if exist "build\mass_master.exe"         set "MASTER_BIN=build\mass_master.exe"
if exist "build\Release\mass_master.exe" set "MASTER_BIN=build\Release\mass_master.exe"
if exist "build\mass_node.exe"           set "NODE_BIN=build\mass_node.exe"
if exist "build\Release\mass_node.exe"   set "NODE_BIN=build\Release\mass_node.exe"
if exist "build\mass-cli.exe"            set "CLI_BIN=build\mass-cli.exe"
if exist "build\mass_cli.exe"            set "CLI_BIN=build\mass_cli.exe"
if exist "build\Release\mass-cli.exe"    set "CLI_BIN=build\Release\mass-cli.exe"
if exist "build\mass_keygen.exe"         set "KEYGEN_BIN=build\mass_keygen.exe"
if exist "build\Release\mass_keygen.exe" set "KEYGEN_BIN=build\Release\mass_keygen.exe"

REM Mevcut derlenmis ikililer hazirsa yeniden baslatmada MSBuild/CMake calistirma (aninda baslat).
REM Kod degisikliginden sonra yeniden derlemek icin: start_mass_v3.bat --rebuild
if "%FORCE_REBUILD%"=="0" if not "%MASTER_BIN%"=="" if not "%NODE_BIN%"=="" (
    echo   [OK] Hazir V%MASS_VER% ikilileri bulundu - hizli baslatiliyor ^(yeniden derleme icin --rebuild^)
    goto master_exec_ready
)

set "VCPKG_TOOLCHAIN="
if defined VCPKG_ROOT if exist "%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake" set "VCPKG_TOOLCHAIN=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake"
if "%VCPKG_TOOLCHAIN%"=="" if exist "%USERPROFILE%\vcpkg\scripts\buildsystems\vcpkg.cmake" set "VCPKG_TOOLCHAIN=%USERPROFILE%\vcpkg\scripts\buildsystems\vcpkg.cmake"

set "VS_GEN="
set "CMAKE_CMD=cmake"
for /f "usebackq tokens=1,2 delims=|" %%A in (`powershell -NoProfile -Command "$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'; $gen = ''; $vscm = ''; if (Test-Path $vswhere) { $ver = & $vswhere -latest -property installationVersion 2>$null; $inst = & $vswhere -latest -property installationPath 2>$null; $gen = if ($ver -match '^18\.') { 'Visual Studio 18 2026' } elseif ($ver -match '^17\.') { 'Visual Studio 17 2022' } elseif ($ver -match '^16\.') { 'Visual Studio 16 2019' } else { '' }; if ($inst) { $cand = Join-Path $inst 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe'; if (Test-Path $cand) { $vscm = $cand } } }; $pathCm = (Get-Command cmake -ErrorAction SilentlyContinue).Source; $pick = if ($vscm) { $vscm } elseif ($pathCm) { $pathCm } else { 'cmake' }; if ($vscm -and $pathCm) { $gv = { param($p) $m = [regex]::Match(((& $p --version 2>$null | Select-Object -First 1) -as [string]), '(\d+\.\d+\.\d+)'); if ($m.Success) { [version]$m.Groups[1].Value } else { [version]'0.0.0' } }; if ((& $gv $pathCm) -gt (& $gv $vscm)) { $pick = $pathCm } }; Write-Output ($gen + '|' + $pick)"`) do (
    set "VS_GEN=%%A"
    set "CMAKE_CMD=%%B"
)

set "_HAS_CMAKE="
if exist "%CMAKE_CMD%" set "_HAS_CMAKE=1"
where cmake >nul 2>&1 && set "_HAS_CMAKE=1"
if not defined _HAS_CMAKE (
    if not "%MASTER_BIN%"=="" goto master_exec_ready
    goto try_wsl_master
)

if not "%MASTER_BIN%"=="" if exist "build\CMakeCache.txt" (
    echo   [*] Artimli C++20 V%MASS_VER% derleniyor...
    if not "%VS_GEN%"=="" (
        "%CMAKE_CMD%" --build "%PROJECT_DIR%\build" --config Release --parallel -- /nodeReuse:false >> "%PROJECT_DIR%\mass_setup.log" 2>&1
    ) else (
        "%CMAKE_CMD%" --build "%PROJECT_DIR%\build" --config Release --parallel >> "%PROJECT_DIR%\mass_setup.log" 2>&1
    )
    if exist "build\Release\mass_master.exe" set "MASTER_BIN=build\Release\mass_master.exe"
    if exist "build\Release\mass_node.exe"   set "NODE_BIN=build\Release\mass_node.exe"
    if exist "build\Release\mass-cli.exe"    set "CLI_BIN=build\Release\mass-cli.exe"
    if exist "build\Release\mass_keygen.exe" set "KEYGEN_BIN=build\Release\mass_keygen.exe"
    goto master_exec_ready
)

echo   [*] C++20 V%MASS_VER% derleniyor...
if exist "build\CMakeCache.txt" (
    findstr /I /C:"mingw" "build\CMakeCache.txt" >nul 2>&1 && rmdir /S /Q "build" >nul 2>&1
)
if not "%VCPKG_TOOLCHAIN%"=="" (
    if not "%VS_GEN%"=="" (
        "%CMAKE_CMD%" -S "%PROJECT_DIR%" -B "%PROJECT_DIR%\build" -G "%VS_GEN%" -A x64 -DCMAKE_TOOLCHAIN_FILE="%VCPKG_TOOLCHAIN%" -DVCPKG_TARGET_TRIPLET=x64-windows > "%PROJECT_DIR%\mass_setup.log" 2>&1
    ) else (
        "%CMAKE_CMD%" -S "%PROJECT_DIR%" -B "%PROJECT_DIR%\build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE="%VCPKG_TOOLCHAIN%" > "%PROJECT_DIR%\mass_setup.log" 2>&1
    )
) else (
    "%CMAKE_CMD%" -S "%PROJECT_DIR%" -B "%PROJECT_DIR%\build" -DCMAKE_BUILD_TYPE=Release > "%PROJECT_DIR%\mass_setup.log" 2>&1
)
if not errorlevel 1 (
    if not "%VS_GEN%"=="" (
        "%CMAKE_CMD%" --build "%PROJECT_DIR%\build" --config Release --parallel -- /nodeReuse:false >> "%PROJECT_DIR%\mass_setup.log" 2>&1
    ) else (
        "%CMAKE_CMD%" --build "%PROJECT_DIR%\build" --config Release --parallel >> "%PROJECT_DIR%\mass_setup.log" 2>&1
    )
)
if exist "build\Release\mass_master.exe" set "MASTER_BIN=build\Release\mass_master.exe"
if exist "build\mass_master.exe"         set "MASTER_BIN=build\mass_master.exe"
if exist "build\Release\mass_node.exe"   set "NODE_BIN=build\Release\mass_node.exe"
if exist "build\mass_node.exe"           set "NODE_BIN=build\mass_node.exe"
if exist "build\Release\mass-cli.exe"    set "CLI_BIN=build\Release\mass-cli.exe"
if exist "build\mass-cli.exe"            set "CLI_BIN=build\mass-cli.exe"
if exist "build\Release\mass_keygen.exe" set "KEYGEN_BIN=build\Release\mass_keygen.exe"
if exist "build\mass_keygen.exe"         set "KEYGEN_BIN=build\mass_keygen.exe"

if not "%MASTER_BIN%"=="" goto master_exec_ready

:try_wsl_master
where wsl >nul 2>&1
if errorlevel 1 goto master_build_failed
echo   [*] Yerel Windows .exe bulunamadi; WSL uzerinden start_mass_v3.bash baslatiliyor...
wsl bash -lc "cd \"$(wslpath '%PROJECT_DIR%')\" && chmod +x start_mass_v3.bash && ./start_mass_v3.bash"
set "EXIT_CODE=%ERRORLEVEL%"
popd >nul
goto finish

:master_build_failed
echo   [X] mass_master.exe bulunamadi ve derlenemedi. Detay: mass_setup.log
set "EXIT_CODE=1"
popd >nul
goto finish

:master_exec_ready

set "LAN_IP=127.0.0.1"
for /f "tokens=1" %%I in ('powershell -NoProfile -Command "$gwIp = (Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.IPv4Address.IPAddress } | Where-Object { $_ -notlike '127.*' -and $_ -notlike '169.254.*' -and $_ -notlike '192.168.56.*' } | Select-Object -First 1); if (-not $gwIp) { $gwIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '192.168.56.*' } | Select-Object -First 1 -ExpandProperty IPAddress) }; if ($gwIp) { Write-Output $gwIp } else { Write-Output '127.0.0.1' }" 2^>nul') do set "LAN_IP=%%I"

netsh advfirewall firewall add rule name="MAST Operation Mesh 6277" dir=in action=allow protocol=TCP localport=6277 profile=any >nul 2>&1
netsh advfirewall firewall add rule name="MAST Discovery UDP 6277" dir=in action=allow protocol=UDP localport=6277 profile=any >nul 2>&1
netsh advfirewall firewall add rule name="MAST Master mTLS 8444" dir=in action=allow protocol=TCP localport=8444 profile=any >nul 2>&1
netsh advfirewall firewall add rule name="MAST Node mTLS 8445" dir=in action=allow protocol=TCP localport=8445 profile=any >nul 2>&1

set "OPENSSL_BIN="
if exist "%PROJECT_DIR%\build\Release\openssl.exe" set "OPENSSL_BIN=%PROJECT_DIR%\build\Release\openssl.exe"
if "%OPENSSL_BIN%"=="" if exist "%PROJECT_DIR%\bin\openssl.exe" set "OPENSSL_BIN=%PROJECT_DIR%\bin\openssl.exe"
if "%OPENSSL_BIN%"=="" where openssl.exe >nul 2>&1 && set "OPENSSL_BIN=openssl.exe"
if "%OPENSSL_BIN%"=="" if exist "C:\Program Files\Git\usr\bin\openssl.exe" set "OPENSSL_BIN=C:\Program Files\Git\usr\bin\openssl.exe"
if "%OPENSSL_BIN%"=="" if exist "C:\Program Files\OpenSSL-Win64\bin\openssl.exe" set "OPENSSL_BIN=C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
if "%OPENSSL_BIN%"=="" if exist "%USERPROFILE%\vcpkg\installed\x64-windows\tools\openssl\openssl.exe" set "OPENSSL_BIN=%USERPROFILE%\vcpkg\installed\x64-windows\tools\openssl\openssl.exe"

REM ------------------------------------------------------------------------------
REM TLS 1.3 / mTLS Sertifika Kontrolu (Yalnizca eksikse olusturulur)
REM ------------------------------------------------------------------------------
if not exist "certs\ca.crt" goto gen_certs
if not exist "certs\master.crt" goto gen_certs
if not exist "certs\node.crt" goto gen_certs
if not exist "certs\ide.crt" goto gen_certs

if not "%OPENSSL_BIN%"=="" if exist "certs\ca.key" (
    set "NEED_CERT_REISSUE=0"
    if not "%LAN_IP%"=="127.0.0.1" (
        "%OPENSSL_BIN%" x509 -in "certs\master.crt" -noout -ext subjectAltName 2>nul | findstr /C:"IP Address:%LAN_IP%" >nul
        if errorlevel 1 set "NEED_CERT_REISSUE=1"
    )
    "%OPENSSL_BIN%" x509 -in "certs\node.crt" -noout -subject 2>nul | findstr /C:"CN=%NODE_ID%" /C:"CN = %NODE_ID%" >nul
    if errorlevel 1 set "NEED_CERT_REISSUE=1"
    if "!NEED_CERT_REISSUE!"=="1" (
        echo   [*] Master/Node TLS sertifikalari [%NODE_ID% / %LAN_IP%] icin guncelleniyor...
        set "SAN_LIST=DNS:localhost,DNS:mass-master,DNS:mass-node,DNS:%NODE_ID%,IP:127.0.0.1"
        if not "%LAN_IP%"=="127.0.0.1" set "SAN_LIST=!SAN_LIST!,IP:%LAN_IP%"
        > "certs\leaf_ext.cnf" (
            echo [v3_leaf]
            echo basicConstraints = critical,CA:FALSE
            echo keyUsage = critical,digitalSignature,keyEncipherment
            echo extendedKeyUsage = serverAuth,clientAuth
            echo subjectAltName = !SAN_LIST!
        )
        set "MSYS_NO_PATHCONV=1"
        "%OPENSSL_BIN%" req -new -key "certs\master.key" -out "certs\master.csr" -subj "/CN=mass-master" >nul 2>&1
        "%OPENSSL_BIN%" x509 -req -in "certs\master.csr" -CA "certs\ca.crt" -CAkey "certs\ca.key" -CAcreateserial -out "certs\master.crt" -days 825 -extfile "certs\leaf_ext.cnf" -extensions v3_leaf >nul 2>&1
        if errorlevel 1 goto cert_failed
        "%OPENSSL_BIN%" req -new -key "certs\node.key" -out "certs\node.csr" -subj "/CN=%NODE_ID%" >nul 2>&1
        "%OPENSSL_BIN%" x509 -req -in "certs\node.csr" -CA "certs\ca.crt" -CAkey "certs\ca.key" -CAcreateserial -out "certs\node.crt" -days 825 -extfile "certs\leaf_ext.cnf" -extensions v3_leaf >nul 2>&1
        if errorlevel 1 goto cert_failed
        echo   [OK] Master/Node TLS sertifikalari [%NODE_ID% / %LAN_IP%] icin guncellendi
    )
)
goto certs_ready

:gen_certs
if "%OPENSSL_BIN%"=="" (
    echo   [X] openssl.exe bulunamadi; TLS sertifikalari uretilemedi.
    set "EXIT_CODE=1"
    popd >nul
    goto finish
)

echo   [*] X.509 v3 TLS 1.3 / mTLS sertifikalari olusturuluyor...
if not exist "certs" mkdir "certs"
set "SAN_LIST=DNS:localhost,DNS:mass-master,DNS:mass-node,DNS:%NODE_ID%,IP:127.0.0.1"
if not "%LAN_IP%"=="127.0.0.1" set "SAN_LIST=%SAN_LIST%,IP:%LAN_IP%"

> "certs\ca_ext.cnf" (
    echo [v3_ca]
    echo basicConstraints = critical,CA:TRUE
    echo keyUsage = critical,keyCertSign,cRLSign
    echo subjectKeyIdentifier = hash
)
> "certs\leaf_ext.cnf" (
    echo [v3_leaf]
    echo basicConstraints = critical,CA:FALSE
    echo keyUsage = critical,digitalSignature,keyEncipherment
    echo extendedKeyUsage = serverAuth,clientAuth
    echo subjectAltName = %SAN_LIST%
)

set "MSYS_NO_PATHCONV=1"
"%OPENSSL_BIN%" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -days 3650 -nodes -keyout "certs\ca.key" -out "certs\ca.crt" -subj "/CN=MASS-Internal-CA" -config "certs\ca_ext.cnf" -extensions v3_ca >nul 2>&1
if errorlevel 1 goto cert_failed

"%OPENSSL_BIN%" req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "certs\master.key" -out "certs\master.csr" -subj "/CN=mass-master" >nul 2>&1
"%OPENSSL_BIN%" x509 -req -in "certs\master.csr" -CA "certs\ca.crt" -CAkey "certs\ca.key" -CAcreateserial -out "certs\master.crt" -days 825 -extfile "certs\leaf_ext.cnf" -extensions v3_leaf >nul 2>&1
if errorlevel 1 goto cert_failed

"%OPENSSL_BIN%" req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "certs\node.key" -out "certs\node.csr" -subj "/CN=%NODE_ID%" >nul 2>&1
"%OPENSSL_BIN%" x509 -req -in "certs\node.csr" -CA "certs\ca.crt" -CAkey "certs\ca.key" -CAcreateserial -out "certs\node.crt" -days 825 -extfile "certs\leaf_ext.cnf" -extensions v3_leaf >nul 2>&1
if errorlevel 1 goto cert_failed

"%OPENSSL_BIN%" req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "certs\ide.key" -out "certs\ide.csr" -subj "/CN=mass-ide" >nul 2>&1
"%OPENSSL_BIN%" x509 -req -in "certs\ide.csr" -CA "certs\ca.crt" -CAkey "certs\ca.key" -CAcreateserial -out "certs\ide.crt" -days 825 -extfile "certs\leaf_ext.cnf" -extensions v3_leaf >nul 2>&1
if errorlevel 1 goto cert_failed

echo   [OK] TLS 1.3 / mTLS sertifikalari hazir
goto certs_ready

:cert_failed
echo   [X] TLS sertifika uretimi basarisiz oldu.
set "EXIT_CODE=1"
popd >nul
goto finish

:certs_ready
REM Free, open source (GNU AGPLv3) — no license key, no device limit.
if exist ".mast_user_stopped" del /F /Q ".mast_user_stopped" >nul 2>&1
if not exist "logs" mkdir "logs"
echo   [*] Master [:6277], WebUI [:6280] ve Node [%NODE_ID% - %NODE_ROLE%] baslatiliyor...
powershell -NoProfile -Command "$a = @('--db','mass_state.db','--cert','certs\master.crt','--key','certs\master.key','--ca','certs\ca.crt','--webui-dir','webui','--enable-discovery','--log-file','logs\master.log'); if ($env:MASS_REMOTE_URL) { $a += @('--remote-url',$env:MASS_REMOTE_URL) }; Start-Process -FilePath '%MASTER_BIN%' -ArgumentList $a -WorkingDirectory '%PROJECT_DIR%' -WindowStyle Hidden"
ping -n 2 127.0.0.1 >nul
if not "%NODE_BIN%"=="" (
    powershell -NoProfile -Command "Start-Process -FilePath '%NODE_BIN%' -ArgumentList @('--require-cmd-sig','--node-id','%NODE_ID%','--role','%NODE_ROLE%','--master-host','127.0.0.1','--master-port','8444','--port','8445','--ip','%LAN_IP%','--cert','certs\node.crt','--key','certs\node.key','--ca','certs\ca.crt','--log-file','logs\node.log') -WorkingDirectory '%PROJECT_DIR%' -WindowStyle Hidden"
)
if exist "mast_keepalive.vbs" (
    start "" wscript.exe //B //NoLogo "%PROJECT_DIR%\mast_keepalive.vbs"
)

if exist "%PROJECT_DIR%\bin\cloudflared.exe" (
    if not "%MASS_TUNNEL_TOKEN%"=="" (
        powershell -NoProfile -Command "$env:TUNNEL_TOKEN=$env:MASS_TUNNEL_TOKEN; Start-Process -FilePath 'bin\cloudflared.exe' -ArgumentList @('tunnel','--no-autoupdate','--origin-ca-pool','certs\ca.crt','run') -WorkingDirectory '%PROJECT_DIR%' -WindowStyle Hidden"
    ) else if "%MASS_ALLOW_QUICK_TUNNEL%"=="1" (
        echo   [WARN] Public trycloudflare quick tunnel baslatiliyor ^(E2E sifreleme onerilir^)...
        powershell -NoProfile -Command "Start-Process -FilePath 'bin\cloudflared.exe' -ArgumentList @('tunnel','--url','https://127.0.0.1:6277','--origin-ca-pool','certs\ca.crt','--logfile','mass_tunnel.log') -WorkingDirectory '%PROJECT_DIR%' -WindowStyle Hidden"
    ) else (
        echo   [INFO] Guvenlik geregi halka acik Quick Tunnel varsayilan kapali ^(MASS_TUNNEL_TOKEN veya MASS_ALLOW_QUICK_TUNNEL=1 kullanin^).
    )
)

echo   [OK] Master [:6277] ve Node [%NODE_ID% - %NODE_ROLE%] aktif [V%MASS_VER%]
echo.
echo   Surum       : V%MASS_VER%
echo   Cihaz       : %NODE_ID% [%NODE_ROLE%]
echo   Wi-Fi [LAN] : https://%LAN_IP%:6277
if not "%CLI_BIN%"=="" (
    for /f "delims=" %%C in ('"%CLI_BIN%" --db mass_state.db device pair-code 2^>nul') do echo   Eslestirme  : %%C
)
echo.
popd >nul

:finish
if "%AUTO_MODE%"=="0" pause
exit /b %EXIT_CODE%
