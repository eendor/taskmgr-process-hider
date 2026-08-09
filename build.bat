@echo off
set PATH=C:\Tools\ruby\msys64\ucrt64\bin;%PATH%
set GCC=gcc.exe
set WINDRES=windres.exe

echo ========================================================
echo Building Task Manager Process Hider ^& Testing Suite (C)
echo ========================================================

echo [1/4] Compiling manifest.rc...
"%WINDRES%" manifest.rc -o manifest.o
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to compile manifest.rc
    exit /b 1
)

echo [2/4] Compiling hook_dll.dll...
"%GCC%" -shared -O2 -I. -Iminhook/include -Iminhook/src hook_dll.c minhook/src/buffer.c minhook/src/hook.c minhook/src/trampoline.c minhook/src/hde/hde64.c minhook/src/hde/hde32.c -o hook_dll.dll -lkernel32 -luser32 -ladvapi32 -lwtsapi32
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to compile hook_dll.dll
    exit /b 1
)
echo      -^> hook_dll.dll compiled successfully!

echo [3/4] Compiling ProcessHiderGUI.exe with Admin Manifest...
"%GCC%" -O2 -I. gui_main.c injector.c manifest.o -o ProcessHiderGUI.exe -mwindows -lcomctl32 -lkernel32 -luser32 -ladvapi32
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to compile ProcessHiderGUI.exe
    exit /b 1
)
echo      -^> ProcessHiderGUI.exe compiled successfully!

echo [4/4] Compiling SecretTargetProcess.exe...
"%GCC%" -O2 test_dummy.c -o SecretTargetProcess.exe
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to compile SecretTargetProcess.exe
    exit /b 1
)
echo      -^> SecretTargetProcess.exe compiled successfully!

echo ========================================================
echo SUCCESS: All binaries built cleanly with Admin Manifest!
echo  - ProcessHiderGUI.exe (Win32 GUI Controller - Admin Elevated)
echo  - hook_dll.dll (Taskmgr NtQuerySystemInformation ^& WTS Hooks)
echo  - SecretTargetProcess.exe (Test Dummy Target App)
echo ========================================================
