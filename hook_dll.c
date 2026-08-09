#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include "shared.h"
#include "MinHook.h"

#define SystemProcessInformation 5

typedef NTSTATUS (NTAPI *pfnNtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

static pfnNtQuerySystemInformation pOriginalNtQuerySystemInformation = NULL;
static HIDER_SHARED_CONFIG *g_pSharedConfig = NULL;
static HANDLE g_hSharedMemory = NULL;

typedef struct _MY_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
} MY_SYSTEM_PROCESS_INFORMATION, *PMY_SYSTEM_PROCESS_INFORMATION;

static BOOL InitSharedMemory(VOID) {
    if (g_pSharedConfig != NULL) return TRUE;

    g_hSharedMemory = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, SHARED_MEM_NAME);
    if (g_hSharedMemory == NULL) {
        // Fallback create if GUI hasn't created yet
        g_hSharedMemory = CreateFileMappingW(
            INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(HIDER_SHARED_CONFIG), SHARED_MEM_NAME
        );
    }

    if (g_hSharedMemory != NULL) {
        g_pSharedConfig = (HIDER_SHARED_CONFIG*)MapViewOfFile(
            g_hSharedMemory, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(HIDER_SHARED_CONFIG)
        );
    }

    return (g_pSharedConfig != NULL);
}

static BOOL ShouldHideProcess(DWORD pid, PCWSTR imageBuffer) {
    if (!g_pSharedConfig || !g_pSharedConfig->isEnabled) {
        return FALSE;
    }

    // Always hide ProcessHiderGUI.exe itself
    if (imageBuffer != NULL && _wcsicmp(imageBuffer, L"ProcessHiderGUI.exe") == 0) {
        return TRUE;
    }
    
    // Check PID matching
    if (g_pSharedConfig->hideByPid && g_pSharedConfig->targetPid != 0) {
        if (pid == g_pSharedConfig->targetPid) {
            return TRUE;
        }
    }

    // Check Name matching
    if (g_pSharedConfig->hideByName && imageBuffer != NULL && g_pSharedConfig->targetName[0] != L'\0') {
        if (_wcsicmp(imageBuffer, g_pSharedConfig->targetName) == 0) {
            return TRUE;
        }
    }

    return FALSE;
}

static NTSTATUS NTAPI HookedNtQuerySystemInformation(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
) {
    NTSTATUS status = pOriginalNtQuerySystemInformation(
        SystemInformationClass,
        SystemInformation,
        SystemInformationLength,
        ReturnLength
    );

    if (SystemInformationClass == SystemProcessInformation && status == 0 && SystemInformation != NULL) {
        // Ensure shared memory connection is active
        InitSharedMemory();

        if (g_pSharedConfig != NULL && g_pSharedConfig->isEnabled) {
            PMY_SYSTEM_PROCESS_INFORMATION pCurr = (PMY_SYSTEM_PROCESS_INFORMATION)SystemInformation;
            PMY_SYSTEM_PROCESS_INFORMATION pPrev = NULL;

            while (pCurr != NULL) {
                DWORD pid = (DWORD)(ULONG_PTR)pCurr->UniqueProcessId;
                PCWSTR pName = (pCurr->ImageName.Buffer != NULL) ? pCurr->ImageName.Buffer : L"";

                if (ShouldHideProcess(pid, pName)) {
                    // Update hidden count statistics
                    g_pSharedConfig->hiddenCountTotal++;

                    if (pPrev != NULL) {
                        if (pCurr->NextEntryOffset != 0) {
                            pPrev->NextEntryOffset += pCurr->NextEntryOffset;
                        } else {
                            pPrev->NextEntryOffset = 0;
                        }
                        
                        ULONG curOffset = pCurr->NextEntryOffset;
                        if (curOffset == 0) {
                            break;
                        }
                        pCurr = (PMY_SYSTEM_PROCESS_INFORMATION)((PBYTE)pCurr + curOffset);
                        continue;
                    } else {
                        // First entry match
                        if (pCurr->NextEntryOffset != 0) {
                            PMY_SYSTEM_PROCESS_INFORMATION pEnd = pCurr;
                            while (pEnd->NextEntryOffset != 0) {
                                pEnd = (PMY_SYSTEM_PROCESS_INFORMATION)((PBYTE)pEnd + pEnd->NextEntryOffset);
                            }
                            SIZE_T restBytes = ((PBYTE)pEnd - (PBYTE)pCurr) + sizeof(MY_SYSTEM_PROCESS_INFORMATION) + 0x200;
                            memmove(pCurr, (PBYTE)pCurr + pCurr->NextEntryOffset, restBytes);
                            continue;
                        } else {
                            break;
                        }
                    }
                }

                pPrev = pCurr;
                if (pCurr->NextEntryOffset == 0) {
                    break;
                }
                pCurr = (PMY_SYSTEM_PROCESS_INFORMATION)((PBYTE)pCurr + pCurr->NextEntryOffset);
            }
        }
    }

    return status;
}

static BOOL InstallHook(VOID) {
    if (MH_Initialize() != MH_OK) {
        return FALSE;
    }

    HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (hNtdll == NULL) {
        return FALSE;
    }

    pfnNtQuerySystemInformation pNtQuery = (pfnNtQuerySystemInformation)GetProcAddress(hNtdll, "NtQuerySystemInformation");
    if (pNtQuery == NULL) {
        return FALSE;
    }

    if (MH_CreateHook(pNtQuery, (LPVOID)&HookedNtQuerySystemInformation, (LPVOID*)&pOriginalNtQuerySystemInformation) != MH_OK) {
        return FALSE;
    }

    if (MH_EnableHook(pNtQuery) != MH_OK) {
        return FALSE;
    }

    return TRUE;
}

static VOID RemoveHook(VOID) {
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();

    if (g_pSharedConfig != NULL) {
        UnmapViewOfFile(g_pSharedConfig);
        g_pSharedConfig = NULL;
    }
    if (g_hSharedMemory != NULL) {
        CloseHandle(g_hSharedMemory);
        g_hSharedMemory = NULL;
    }
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    switch (fdwReason) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(hinstDLL);
            InitSharedMemory();
            if (g_pSharedConfig != NULL) {
                g_pSharedConfig->isDllInjected = TRUE;
            }
            InstallHook();
            break;
        case DLL_PROCESS_DETACH:
            if (g_pSharedConfig != NULL) {
                g_pSharedConfig->isDllInjected = FALSE;
            }
            RemoveHook();
            break;
    }
    return TRUE;
}
