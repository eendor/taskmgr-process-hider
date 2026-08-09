#ifndef SHARED_H
#define SHARED_H

#include <windows.h>

#define SHARED_MEM_NAME L"Local\\TaskmgrHiderSharedMemory"
#define MAX_TARGET_NAME 256

typedef struct {
    DWORD targetPid;
    WCHAR targetName[MAX_TARGET_NAME];
    BOOL hideByPid;
    BOOL hideByName;
    BOOL isEnabled;
    DWORD hiddenCountTotal;
    BOOL isDllInjected;
} HIDER_SHARED_CONFIG;

#endif // SHARED_H
