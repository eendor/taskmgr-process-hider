#include <windows.h>
#include <stdio.h>

int main(void) {
    SetConsoleTitleW(L"Secret Dummy Target Process (Process Hider Test)");
    
    DWORD pid = GetCurrentProcessId();
    printf("\n=======================================================\n");
    printf("   [+] Dummy Target Process Started!\n");
    printf("   [+] Process Name: SecretTargetProcess.exe\n");
    printf("   [+] Process ID (PID): %lu\n", pid);
    printf("   [+] Status: Running. Inspect Task Manager to verify!\n");
    printf("=======================================================\n\n");
    printf("Press Ctrl+C to stop this dummy target process.\n");

    while (1) {
        Sleep(1000);
    }

    return 0;
}
