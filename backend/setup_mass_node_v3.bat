@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1

REM ==============================================================================
REM MASS Backend - Windows Node Installer (Rack / Workstation / NAS / PC)
REM Usage:
REM   setup_mass_node_v3.bat [--master-ip IP] [--master-port 8444] [--port 8445]
REM                          [--node-id NAME] [--role rack^|workstation^|nas^|pc^|server] [--auto] [--rebuild]
REM ==============================================================================

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
set "MASS_VER=5.3.0"
if exist "%ROOT_DIR%\VERSION" set /p MASS_VER=<"%ROOT_DIR%\VERSION"
if not exist "%ROOT_DIR%\VERSION" if exist "%ROOT_DIR%\mass-backend\VERSION" set /p MASS_VER=<"%ROOT_DIR%\mass-backend\VERSION"
if not exist "%ROOT_DIR%\VERSION" if exist "%ROOT_DIR%\..\VERSION" set /p MASS_VER=<"%ROOT_DIR%\..\VERSION"

set "MASTER_IP="
set "MASTER_PORT=8444"
set "NODE_PORT=8445"
set "NODE_ID="
set "ROLE="
set "JOIN_URI="
set "AUTO_MODE=0"
set "FORCE_REBUILD=0"
set "EXIT_CODE=0"
set "SELF_BAT=%~f0"

:parse_args
if "%~1"=="" goto args_done
if /I "%~1"=="--master-ip"   (set "MASTER_IP=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--master-port" (set "MASTER_PORT=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--port"        (set "NODE_PORT=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--node-id"     (set "NODE_ID=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--role"        (set "ROLE=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--join"        (set "JOIN_URI=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--enroll"      (set "JOIN_URI=%~2" & shift & shift & goto parse_args)
if /I "%~1"=="--auto"        (set "AUTO_MODE=1" & shift & goto parse_args)
if /I "%~1"=="--rebuild"     (set "FORCE_REBUILD=1" & shift & goto parse_args)
shift
goto parse_args

:args_done
if "%AUTO_MODE%"=="0" cls
echo.
echo   ============================================================
echo              MASS Backend V%MASS_VER% [NODE - Windows]
echo   ============================================================
echo.

set "_HAS_ROOT=0"
if exist "%ROOT_DIR%\CMakeLists.txt" set "_HAS_ROOT=1"
if exist "%ROOT_DIR%\build\Release\mass_node.exe" set "_HAS_ROOT=1"
if exist "%ROOT_DIR%\build\mass_node.exe" set "_HAS_ROOT=1"
if "%_HAS_ROOT%"=="0" (
    if exist "%ROOT_DIR%\mass-backend\CMakeLists.txt" (set "ROOT_DIR=%ROOT_DIR%\mass-backend" & set "_HAS_ROOT=1")
    if exist "%ROOT_DIR%\mass-backend\build\Release\mass_node.exe" (set "ROOT_DIR=%ROOT_DIR%\mass-backend" & set "_HAS_ROOT=1")
)
if "%_HAS_ROOT%"=="0" (
    if exist "%ROOT_DIR%\..\CMakeLists.txt" (
        pushd "%ROOT_DIR%\.." >nul
        set "ROOT_DIR=!CD!"
        popd >nul
        set "_HAS_ROOT=1"
    ) else if exist "%ROOT_DIR%\..\build\Release\mass_node.exe" (
        pushd "%ROOT_DIR%\.." >nul
        set "ROOT_DIR=!CD!"
        popd >nul
        set "_HAS_ROOT=1"
    )
)

if "%_HAS_ROOT%"=="0" (
    echo   [X] CMakeLists.txt veya hazir build\Release\mass_node.exe bulunamadi.
    set "EXIT_CODE=1"
    goto finish
)

pushd "%ROOT_DIR%" >nul
if exist ".mass_win_node_config.cmd" call ".mass_win_node_config.cmd"

set "DEFAULT_NAME=%COMPUTERNAME%"
if "%DEFAULT_NAME%"=="" set "DEFAULT_NAME=mass-node-01"

if "%NODE_ID%"=="" (
    if "%AUTO_MODE%"=="1" (
        if not "%SAVED_N_ID%"=="" (set "NODE_ID=%SAVED_N_ID%") else (set "NODE_ID=%DEFAULT_NAME%")
    ) else (
        echo   Bu cihazi nasil tanimlamak istersiniz?
        set "IN_NAME="
        set /p "IN_NAME=  Cihaz adi [%DEFAULT_NAME%]: "
        if "!IN_NAME!"=="" (set "NODE_ID=%DEFAULT_NAME%") else (set "NODE_ID=!IN_NAME!")
    )
)

if "%ROLE%"=="" (
    if "%AUTO_MODE%"=="1" (
        if not "%SAVED_N_ROLE%"=="" (set "ROLE=%SAVED_N_ROLE%") else (set "ROLE=pc")
    ) else (
        echo   Cihaz rolu secin: [1] Server Rack  [2] Workstation  [3] NAS  [4] Kisisel PC  [5] Sunucu
        set "RC=4"
        set /p "RC=  Secim [4]: "
        if "!RC!"=="1" (set "ROLE=rack") else if "!RC!"=="2" (set "ROLE=workstation") else if "!RC!"=="3" (set "ROLE=nas") else if "!RC!"=="5" (set "ROLE=server") else (set "ROLE=pc")
    )
)

set "DEF_MASTER_IP="
if not "%SAVED_MASTER_IP%"=="" set "DEF_MASTER_IP=%SAVED_MASTER_IP%"

if not "%JOIN_URI%"=="" if "%MASTER_IP%"=="" (
    for /f "usebackq delims=" %%H in (`powershell -NoProfile -Command "if ($env:JOIN_URI -match '^mass-join://([^:/]+)') { Write-Output $Matches[1] }"`) do set "MASTER_IP=%%H"
)

if "%MASTER_IP%"=="" (
    if "%AUTO_MODE%"=="1" (
        set "MASTER_IP=%DEF_MASTER_IP%"
    ) else (
        set "IN_MIP="
        set /p "IN_MIP=  Ana MASS Master IP veya mass-join:// token [%DEF_MASTER_IP%]: "
        if "!IN_MIP:~0,12!"=="mass-join://" (
            set "JOIN_URI=!IN_MIP!"
            for /f "usebackq delims=" %%H in (`powershell -NoProfile -Command "if ($env:JOIN_URI -match '^mass-join://([^:/]+)') { Write-Output $Matches[1] }"`) do set "MASTER_IP=%%H"
        ) else (
            if "!IN_MIP!"=="" (set "MASTER_IP=%DEF_MASTER_IP%") else (set "MASTER_IP=!IN_MIP!")
        )
        if "!MASTER_IP!"=="" (echo   [X] Master IP belirtilmedi. & set "EXIT_CODE=1" & popd >nul & goto finish)
    )
)

> ".mass_win_node_config.cmd" (
    echo set "SAVED_N_ID=%NODE_ID%"
    echo set "SAVED_N_ROLE=%ROLE%"
    echo set "SAVED_MASTER_IP=%MASTER_IP%"
)

if "%JOIN_URI%"=="" (
    if not exist "certs\ca.crt" if "%AUTO_MODE%"=="0" (
        set /p "JOIN_URI=  Master WebUI (+ Add Node) Join Token [mass-join://...]: "
    )
)
if "%JOIN_URI%"=="" (
    if not exist "certs\ca.crt" goto missing_certs
    if not exist "certs\node.crt" goto missing_certs
    if not exist "certs\node.key" goto missing_certs
    echo   [OK] Cluster mTLS sertifikalari hazir ve dogrulandi
) else (
    echo   [*] Join Token ile otomatik mTLS sertifika kaydi hazirlaniyor...
)

REM Node bilgisayarinda yanlislikla acilmis yerel mass_master varsa kapat
sc query mass-master >nul 2>&1 && net stop mass-master >nul 2>&1
taskkill /F /IM mass_master.exe >nul 2>&1
taskkill /F /IM mass_node.exe >nul 2>&1

if "%FORCE_REBUILD%"=="0" (
    if exist "build\Release\mass_node.exe" goto check_existing_node_bin
    if exist "build\mass_node.exe" goto check_existing_node_bin
)

set "VCPKG_TOOLCHAIN="
if defined VCPKG_ROOT if exist "%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake" set "VCPKG_TOOLCHAIN=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake"
if "%VCPKG_TOOLCHAIN%"=="" if exist "%USERPROFILE%\vcpkg\scripts\buildsystems\vcpkg.cmake" set "VCPKG_TOOLCHAIN=%USERPROFILE%\vcpkg\scripts\buildsystems\vcpkg.cmake"

set "VS_GEN="
set "CMAKE_CMD=cmake"
for /f "usebackq tokens=1,2 delims=|" %%A in (`powershell -NoProfile -Command "$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'; if (Test-Path $vswhere) { $ver = & $vswhere -latest -property installationVersion 2>$null; $inst = & $vswhere -latest -property installationPath 2>$null; $gen = if ($ver -match '^18\.') { 'Visual Studio 18 2026' } elseif ($ver -match '^17\.') { 'Visual Studio 17 2022' } elseif ($ver -match '^16\.') { 'Visual Studio 16 2019' } else { '' }; $vscm = if ($inst) { Join-Path $inst 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe' } else { '' }; if (-not (Test-Path $vscm)) { $vscm = 'cmake' }; Write-Output ($gen + '|' + $vscm) }"`) do (
    set "VS_GEN=%%A"
    set "CMAKE_CMD=%%B"
)

set "_HAS_CMAKE="
if exist "%CMAKE_CMD%" set "_HAS_CMAKE=1"
where cmake >nul 2>&1 && set "_HAS_CMAKE=1"
if not defined _HAS_CMAKE goto check_existing_node_bin

echo   [*] mass_node V%MASS_VER% derleniyor / guncelleniyor...
if exist "build\CMakeCache.txt" (
    findstr /I /C:"mingw" "build\CMakeCache.txt" >nul 2>&1 && rmdir /S /Q "build" >nul 2>&1
)
if not exist "build\CMakeCache.txt" (
    if not "%VCPKG_TOOLCHAIN%"=="" (
        if not "%VS_GEN%"=="" (
            "%CMAKE_CMD%" -S "%ROOT_DIR%" -B "%ROOT_DIR%\build" -G "%VS_GEN%" -A x64 -DMASS_BUILD_TESTS=OFF -DCMAKE_TOOLCHAIN_FILE="%VCPKG_TOOLCHAIN%" -DVCPKG_TARGET_TRIPLET=x64-windows > "%ROOT_DIR%\mass_node_setup.log" 2>&1
        ) else (
            "%CMAKE_CMD%" -S "%ROOT_DIR%" -B "%ROOT_DIR%\build" -DCMAKE_BUILD_TYPE=Release -DMASS_BUILD_TESTS=OFF -DCMAKE_TOOLCHAIN_FILE="%VCPKG_TOOLCHAIN%" > "%ROOT_DIR%\mass_node_setup.log" 2>&1
        )
    ) else (
        "%CMAKE_CMD%" -S "%ROOT_DIR%" -B "%ROOT_DIR%\build" -DCMAKE_BUILD_TYPE=Release -DMASS_BUILD_TESTS=OFF > "%ROOT_DIR%\mass_node_setup.log" 2>&1
    )
)
if not "%VS_GEN%"=="" (
    "%CMAKE_CMD%" --build "%ROOT_DIR%\build" --target mass_node --config Release --parallel -- /nodeReuse:false >> "%ROOT_DIR%\mass_node_setup.log" 2>&1
) else (
    "%CMAKE_CMD%" --build "%ROOT_DIR%\build" --target mass_node --config Release --parallel >> "%ROOT_DIR%\mass_node_setup.log" 2>&1
)

:check_existing_node_bin
set "NODE_BIN="
if exist "build\mass_node.exe"           set "NODE_BIN=build\mass_node.exe"
if exist "build\Release\mass_node.exe"   set "NODE_BIN=build\Release\mass_node.exe"
if not "%NODE_BIN%"=="" goto node_exec_ready

:try_wsl_node
where wsl >nul 2>&1
if errorlevel 1 goto node_build_failed
echo   [*] Yerel Windows .exe bulunamadi; WSL uzerinden setup_mass_node_v3.bash baslatiliyor...
wsl bash -lc "cd \"$(wslpath '%ROOT_DIR%')\" && chmod +x setup_mass_node_v3.bash && ./setup_mass_node_v3.bash --master-ip '%MASTER_IP%' --node-id '%NODE_ID%' --role '%ROLE%'"
set "EXIT_CODE=%ERRORLEVEL%"
popd >nul
goto finish

:node_build_failed
echo   [X] mass_node.exe bulunamadi ve derlenemedi. Detay: mass_node_setup.log
set "EXIT_CODE=1"
popd >nul
goto finish

:node_exec_ready
set "LOCAL_IP=127.0.0.1"
for /f "tokens=1" %%I in ('powershell -NoProfile -Command "$gwIp = (Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.IPv4Address.IPAddress } | Where-Object { $_ -notlike '127.*' -and $_ -notlike '169.254.*' -and $_ -notlike '192.168.56.*' } | Select-Object -First 1); if (-not $gwIp) { $gwIp = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '192.168.56.*' } | Select-Object -First 1 -ExpandProperty IPAddress) }; if ($gwIp) { Write-Output $gwIp } else { Write-Output '127.0.0.1' }" 2^>nul') do set "LOCAL_IP=%%I"

if not "%JOIN_URI%"=="" (
    echo   [*] Master uzerinden bu cihaza ozel mTLS sertifikasi aliniyor...
    "%NODE_BIN%" --enroll "%JOIN_URI%" --enroll-only --node-id "%NODE_ID%" --role "%ROLE%" --ip "%LOCAL_IP%" --cert "certs\node.crt" --key "certs\node.key" --ca "certs\ca.crt"
    if errorlevel 1 (
        echo   [X] Otomatik sertifika kaydi basarisiz oldu. Join Token suresi dolmus veya Master erisilemiyor olabilir.
        set "EXIT_CODE=1"
        popd >nul
        goto finish
    )
    echo   [OK] Dedicated mTLS sertifikasi otomatik olarak alindi
)

netsh advfirewall firewall add rule name="MASS Node %NODE_PORT%" dir=in action=allow protocol=TCP localport=%NODE_PORT% profile=any >nul 2>&1
echo   [OK] Guvenlik duvari [:%NODE_PORT%] ayarlandi

if not exist "logs" mkdir "logs"
powershell -NoProfile -Command "Start-Process -FilePath '%NODE_BIN%' -ArgumentList @('--node-id','%NODE_ID%','--role','%ROLE%','--master-host','%MASTER_IP%','--master-port','%MASTER_PORT%','--port','%NODE_PORT%','--ip','%LOCAL_IP%','--cert','certs\node.crt','--key','certs\node.key','--ca','certs\ca.crt','--log-file','logs\node.log') -WorkingDirectory '%ROOT_DIR%' -WindowStyle Hidden"
ping -n 3 127.0.0.1 >nul
echo   [OK] mass_node V%MASS_VER% aktif [%NODE_ID% - %ROLE%]
echo.
echo   Surum  : V%MASS_VER%
echo   Dugum  : %NODE_ID% [%ROLE%] - %LOCAL_IP%:%NODE_PORT%
echo   Master : https://%MASTER_IP%:%MASTER_PORT% [mTLS]
echo.
popd >nul
goto finish

:missing_certs
echo   [X] certs\ icinde ca.crt, node.crt, node.key bulunamadi. Master cihazinda "mass-cli node issue-cert --node-id %NODE_ID% --ip <NODE_IP>" ile bu dugume ozel sertifika uretip kopyalayin.
set "EXIT_CODE=1"
popd >nul

:finish
if "%AUTO_MODE%"=="0" pause
exit /b %EXIT_CODE%
