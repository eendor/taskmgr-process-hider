@echo off
set PATH=C:\Tools\ruby\msys64\ucrt64\bin;%PATH%
set GCC=gcc.exe

echo ========================================================
echo Building Task Manager Process Hider ^& Testing Suite (C)
echo ========================================================

echo [1/3] Compiling hook_dll.dll...
"%GCC%" -shared -O2 -I. -Iminhook/include -Iminhook/src hook_dll.c minhook/src/buffer.c minhook/src/hook.c minhook/src/trampoline.c minhook/src/hde/hde64.c minhook/src/hde/hde32.c -o hook_dll.dll -lkernel32 -luser32 -ladvapi32
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to compile hook_dll.dll
    exit /b 1
)
echo      -^> hook_dll.dll compiled successfully!

echo [2/3] Compiling ProcessHiderGUI.exe...
"%GCC%" -O2 -I. gui_main.c injector.c -o ProcessHiderGUI.exe -mwindows -lcomctl32 -lkernel32 -luser32 -ladvapi32
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to compile ProcessHiderGUI.exe
    exit /b 1
)
echo      -^> ProcessHiderGUI.exe compiled successfully!

echo [3/3] Compiling SecretTargetProcess.exe...
"%GCC%" -O2 test_dummy.c -o SecretTargetProcess.exe
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to compile SecretTargetProcess.exe
    exit /b 1
)
echo      -^> SecretTargetProcess.exe compiled successfully!

echo ========================================================
echo SUCCESS: All binaries built cleanly!
echo  - ProcessHiderGUI.exe (Win32 GUI Controller)
echo  - hook_dll.dll (Taskmgr NtQuerySystemInformation Hook)
echo  - SecretTargetProcess.exe (Test Dummy Target App)
echo ========================================================
