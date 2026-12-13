@echo off
setlocal
REM Build minimal release BootMenu.efi from release\loader\ without touching
REM the main development sources in vendor\gbl_root_canoe.
REM
REM Usage:
REM   build_release_loader.bat [PRODUCT_NAME] [OUT_EFI_PATH]

set PRODUCT_NAME=%~1
set OUT_EFI_PATH=%~2

if "%PRODUCT_NAME%"=="" set PRODUCT_NAME=sm8975

set SCRIPT_DIR=%~dp0
for %%I in ("%SCRIPT_DIR%..") do set RELEASE_ROOT=%%~fI
if not defined EFILOADER_REPO_ROOT (
  for %%I in ("%RELEASE_ROOT%\..") do set EFILOADER_REPO_ROOT=%%~fI
)
set REPO_ROOT=%EFILOADER_REPO_ROOT%
if not defined GBL_ROOT_CANOE set GBL_ROOT_CANOE=%REPO_ROOT%\vendor\gbl_root_canoe
set UEFI_DIR=%GBL_ROOT_CANOE%\submodules\uefi
set WORKSPACE=%UEFI_DIR%\edk2
set QCOM_PKG=%WORKSPACE%\QcomModulePkg

if not exist "%QCOM_PKG%" (
  echo [ERROR] Missing Qualcomm EDK2 tree at %QCOM_PKG%
  echo [HINT]  Set EFILOADER_REPO_ROOT or GBL_ROOT_CANOE to a patched gbl_root_canoe checkout.
  exit /b 1
)

if not exist "%WORKSPACE%\BaseTools\Bin\Win32\GenFw.exe" (
  echo [INFO] EDK2 BaseTools not found, building once...
  call "%REPO_ROOT%\tools\build_basetools.bat"
  if errorlevel 1 exit /b 1
)

xcopy "%UEFI_DIR%\Conf" "%WORKSPACE%\Conf\" /E /I /Y >nul

REM Stage release loader files into isolated non-conflicting paths inside QcomModulePkg
if not exist "%QCOM_PKG%\Application\LinuxLoaderRelease" mkdir "%QCOM_PKG%\Application\LinuxLoaderRelease"
copy /y "%RELEASE_ROOT%\loader\LinuxLoader.c" "%QCOM_PKG%\Application\LinuxLoaderRelease\LinuxLoader.c" >nul
copy /y "%RELEASE_ROOT%\loader\LinuxLoaderRelease.inf" "%QCOM_PKG%\Application\LinuxLoaderRelease\LinuxLoaderRelease.inf" >nul
copy /y "%RELEASE_ROOT%\loader\FastbootMainRelease.c" "%QCOM_PKG%\Library\FastbootLib\FastbootMainRelease.c" >nul
copy /y "%RELEASE_ROOT%\loader\FastbootLibRelease.inf" "%QCOM_PKG%\Library\FastbootLib\FastbootLibRelease.inf" >nul
copy /y "%RELEASE_ROOT%\loader\QcomModulePkgRelease.dsc" "%QCOM_PKG%\QcomModulePkgRelease.dsc" >nul

set EDK_TOOLS_PATH=%WORKSPACE%\BaseTools
set BASE_TOOLS_PATH=%WORKSPACE%\BaseTools
set CONF_PATH=%WORKSPACE%\Conf
set PYTHON_COMMAND=python
set PYTHONPATH=%WORKSPACE%\BaseTools\Source\Python;%REPO_ROOT%\tools\pyshim
set PYTHONWARNINGS=ignore::SyntaxWarning

if not defined ANDROID_NDK_ROOT set ANDROID_NDK_ROOT=%LOCALAPPDATA%\Android\Sdk\ndk\30.0.16248370
set CLANG35_BIN=%ANDROID_NDK_ROOT%\toolchains\llvm\prebuilt\windows-x86_64\bin\
if not defined CLANG35_DLL set CLANG35_DLL=%CLANG35_BIN%
set MAKEPATH=%ANDROID_NDK_ROOT%\prebuilt\windows-x86_64\bin\
set FUSE_LD=lld
set CLANG_EXTRA_DLINK_FLAGS=-Wl,--no-relax -Wl,--apply-dynamic-relocs
set PATH=%WORKSPACE%\BaseTools\Bin\Win32;%WORKSPACE%\BaseTools\BinWrappers\WindowsLike;%CLANG35_BIN%;%MAKEPATH%;%PATH%

cd /d "%WORKSPACE%"
if exist BuildRelease\RELEASE_CLANG35 rmdir /s /q BuildRelease\RELEASE_CLANG35

python "%WORKSPACE%\BaseTools\Source\Python\build\build.py" ^
  -p "%QCOM_PKG%\QcomModulePkgRelease.dsc" ^
  -a AARCH64 ^
  -t CLANG35 ^
  -b RELEASE ^
  -n 8 ^
  -D ABL_OUT_DIR=BuildRelease ^
  -D BOARD_BOOTLOADER_PRODUCT_NAME=%PRODUCT_NAME% ^
  -D CLANG_EXTRA_DLINK_FLAGS="-Wl,--no-relax -Wl,--apply-dynamic-relocs"

set BUILD_RC=%ERRORLEVEL%

REM Clean up staged files so vendor\gbl_root_canoe remains untouched
if exist "%QCOM_PKG%\Application\LinuxLoaderRelease" rmdir /s /q "%QCOM_PKG%\Application\LinuxLoaderRelease"
if exist "%QCOM_PKG%\Library\FastbootLib\FastbootMainRelease.c" del /f /q "%QCOM_PKG%\Library\FastbootLib\FastbootMainRelease.c"
if exist "%QCOM_PKG%\Library\FastbootLib\FastbootLibRelease.inf" del /f /q "%QCOM_PKG%\Library\FastbootLib\FastbootLibRelease.inf"
if exist "%QCOM_PKG%\QcomModulePkgRelease.dsc" del /f /q "%QCOM_PKG%\QcomModulePkgRelease.dsc"

if not "%BUILD_RC%"=="0" exit /b %BUILD_RC%

set BUILT_EFI=%WORKSPACE%\BuildRelease\RELEASE_CLANG35\AARCH64\LinuxLoaderRelease.efi
if not exist "%BUILT_EFI%" (
  echo [ERROR] Build did not produce %BUILT_EFI%
  exit /b 1
)

if not "%OUT_EFI_PATH%"=="" (
  for %%D in ("%OUT_EFI_PATH%") do if not exist "%%~dpD" mkdir "%%~dpD"
  copy /y "%BUILT_EFI%" "%OUT_EFI_PATH%" >nul
  echo [OK] Release loader copied to %OUT_EFI_PATH%
)
