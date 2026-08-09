#ifndef INJECTOR_H
#define INJECTOR_H

#include <windows.h>
#include <tlhelp32.h>

#ifdef __cplusplus
extern "C" {
#endif

BOOL EnableSeDebugPrivilege(VOID);
DWORD FindProcessIdByName(const WCHAR *processName);
BOOL IsDllInjected(DWORD processId, const WCHAR *dllName);
BOOL InjectDllToProcess(DWORD processId, const WCHAR *dllPath, WCHAR *errBuffer, DWORD errBufSize);
BOOL EjectDllFromProcess(DWORD processId, const WCHAR *dllName, WCHAR *errBuffer, DWORD errBufSize);
BOOL LaunchTaskmgrProcess(DWORD *pPid);

#ifdef __cplusplus
}
#endif

#endif // INJECTOR_H
