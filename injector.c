#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <wchar.h>
#include "injector.h"

BOOL EnableSeDebugPrivilege(VOID) {
    HANDLE hToken;
    LUID luid;
    TOKEN_PRIVILEGES tp;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        return FALSE;
    }

    if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) {
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) {
        CloseHandle(hToken);
        return FALSE;
    }

    CloseHandle(hToken);
    return (GetLastError() == ERROR_SUCCESS);
}

DWORD FindProcessIdByName(const WCHAR *processName) {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    DWORD pid = 0;
    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (_wcsicmp(pe32.szExeFile, processName) == 0) {
                pid = pe32.th32ProcessID;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    return pid;
}

BOOL IsDllInjected(DWORD processId, const WCHAR *dllName) {
    if (processId == 0) return FALSE;

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, processId);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        return FALSE;
    }

    MODULEENTRY32W me32;
    me32.dwSize = sizeof(MODULEENTRY32W);

    BOOL found = FALSE;
    if (Module32FirstW(hSnapshot, &me32)) {
        do {
            if (_wcsicmp(me32.szModule, dllName) == 0) {
                found = TRUE;
                break;
            }
        } while (Module32NextW(hSnapshot, &me32));
    }

    CloseHandle(hSnapshot);
    return found;
}

BOOL InjectDllToProcess(DWORD processId, const WCHAR *dllPath, WCHAR *errBuffer, DWORD errBufSize) {
    if (processId == 0) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"Invalid Process ID (0).");
        return FALSE;
    }

    EnableSeDebugPrivilege();

    HANDLE hProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, processId
    );

    if (!hProcess) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"OpenProcess failed (Error %lu). Try running as Administrator.", GetLastError());
        return FALSE;
    }

    SIZE_T pathSize = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    LPVOID pRemoteMem = VirtualAllocEx(hProcess, NULL, pathSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pRemoteMem) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"VirtualAllocEx failed (Error %lu).", GetLastError());
        CloseHandle(hProcess);
        return FALSE;
    }

    if (!WriteProcessMemory(hProcess, pRemoteMem, dllPath, pathSize, NULL)) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"WriteProcessMemory failed (Error %lu).", GetLastError());
        VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return FALSE;
    }

    LPVOID pLoadLibrary = (LPVOID)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    if (!pLoadLibrary) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"Failed to get LoadLibraryW address.");
        VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return FALSE;
    }

    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pLoadLibrary, pRemoteMem, 0, NULL);
    if (!hThread) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"CreateRemoteThread failed (Error %lu).", GetLastError());
        VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
        CloseHandle(hProcess);
        return FALSE;
    }

    WaitForSingleObject(hThread, 5000);

    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProcess, pRemoteMem, 0, MEM_RELEASE);
    CloseHandle(hProcess);

    if (exitCode == 0) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"Remote LoadLibraryW returned NULL (DLL init failed).");
        return FALSE;
    }

    if (errBuffer) swprintf(errBuffer, errBufSize, L"DLL injected successfully! (Module Base: 0x%p)", (void*)(ULONG_PTR)exitCode);
    return TRUE;
}

BOOL EjectDllFromProcess(DWORD processId, const WCHAR *dllName, WCHAR *errBuffer, DWORD errBufSize) {
    if (processId == 0) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"Invalid Process ID (0).");
        return FALSE;
    }

    EnableSeDebugPrivilege();

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, processId);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"Failed to open module snapshot for target process.");
        return FALSE;
    }

    MODULEENTRY32W me32;
    me32.dwSize = sizeof(MODULEENTRY32W);

    HMODULE hRemoteModule = NULL;
    if (Module32FirstW(hSnapshot, &me32)) {
        do {
            if (_wcsicmp(me32.szModule, dllName) == 0) {
                hRemoteModule = me32.hModule;
                break;
            }
        } while (Module32NextW(hSnapshot, &me32));
    }
    CloseHandle(hSnapshot);

    if (!hRemoteModule) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"Module '%s' is not loaded in target process.", dllName);
        return FALSE;
    }

    HANDLE hProcess = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION,
        FALSE, processId
    );

    if (!hProcess) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"OpenProcess failed (Error %lu).", GetLastError());
        return FALSE;
    }

    LPVOID pFreeLibrary = (LPVOID)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary");
    if (!pFreeLibrary) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"Failed to get FreeLibrary address.");
        CloseHandle(hProcess);
        return FALSE;
    }

    HANDLE hThread = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)pFreeLibrary, (LPVOID)hRemoteModule, 0, NULL);
    if (!hThread) {
        if (errBuffer) swprintf(errBuffer, errBufSize, L"CreateRemoteThread FreeLibrary failed (Error %lu).", GetLastError());
        CloseHandle(hProcess);
        return FALSE;
    }

    WaitForSingleObject(hThread, 5000);
    CloseHandle(hThread);
    CloseHandle(hProcess);

    if (errBuffer) swprintf(errBuffer, errBufSize, L"Hook DLL ejected successfully from Task Manager.");
    return TRUE;
}

BOOL LaunchTaskmgrProcess(DWORD *pPid) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));

    WCHAR taskmgrPath[] = L"C:\\Windows\\System32\\taskmgr.exe";

    if (CreateProcessW(taskmgrPath, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        if (pPid) *pPid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return TRUE;
    }

    return FALSE;
}
