#define UNICODE
#define _UNICODE
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <tlhelp32.h>
#include "shared.h"
#include "injector.h"

#pragma comment(lib, "comctl32.lib")

#define IDC_BTN_LAUNCH_TASKMGR 1001
#define IDC_BTN_INJECT         1002
#define IDC_BTN_EJECT          1003
#define IDC_RAD_HIDE_PID       1004
#define IDC_RAD_HIDE_NAME      1005
#define IDC_EDIT_TARGET_PID    1006
#define IDC_EDIT_TARGET_NAME   1007
#define IDC_CHK_ENABLE         1008
#define IDC_BTN_APPLY          1009
#define IDC_LIST_PROCESSES     1010
#define IDC_BTN_REFRESH_LIST   1011
#define IDC_EDIT_FILTER        1012
#define IDC_EDIT_LOG           1013
#define IDC_TIMER_STATUS       2001

static HWND g_hMainWnd = NULL;
static HWND g_hStatusLabel = NULL;
static HWND g_hEditTargetPid = NULL;
static HWND g_hEditTargetName = NULL;
static HWND g_hRadPid = NULL;
static HWND g_hRadName = NULL;
static HWND g_hChkEnable = NULL;
static HWND g_hListProcesses = NULL;
static HWND g_hEditFilter = NULL;
static HWND g_hEditLog = NULL;

static HBRUSH g_hBkgndBrush = NULL;
static HBRUSH g_hGroupBrush = NULL;
static HFONT g_hFontNormal = NULL;
static HFONT g_hFontBold = NULL;
static HFONT g_hFontHeader = NULL;

static HANDLE g_hSharedMap = NULL;
static HIDER_SHARED_CONFIG *g_pConfig = NULL;
static WCHAR g_dllFullPath[MAX_PATH] = {0};

static VOID LogMessage(const WCHAR *format, ...) {
    WCHAR buffer[1024];
    SYSTEMTIME st;
    GetLocalTime(&st);

    int prefixLen = swprintf(buffer, 1024, L"[%02d:%02d:%02d] ", st.wHour, st.wMinute, st.wSecond);

    va_list args;
    va_start(args, format);
    vswprintf(buffer + prefixLen, 1024 - prefixLen, format, args);
    va_end(args);

    wcscat_s(buffer, 1024, L"\r\n");

    int len = GetWindowTextLengthW(g_hEditLog);
    SendMessageW(g_hEditLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
    SendMessageW(g_hEditLog, EM_REPLACESEL, FALSE, (LPARAM)buffer);
}

static BOOL InitSharedMemoryController(VOID) {
    g_hSharedMap = CreateFileMappingW(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof(HIDER_SHARED_CONFIG), SHARED_MEM_NAME
    );

    if (g_hSharedMap == NULL) {
        g_hSharedMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, SHARED_MEM_NAME);
    }

    if (g_hSharedMap != NULL) {
        g_pConfig = (HIDER_SHARED_CONFIG*)MapViewOfFile(
            g_hSharedMap, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(HIDER_SHARED_CONFIG)
        );
        if (g_pConfig != NULL) {
            // Default settings: target notepad.exe by default
            if (g_pConfig->targetName[0] == L'\0') {
                wcscpy_s(g_pConfig->targetName, MAX_TARGET_NAME, L"notepad.exe");
                g_pConfig->hideByName = TRUE;
                g_pConfig->hideByPid = FALSE;
                g_pConfig->isEnabled = TRUE;
                g_pConfig->targetPid = 0;
            }
            return TRUE;
        }
    }
    return FALSE;
}

static BOOL StrContainsIC(const WCHAR *haystack, const WCHAR *needle) {
    if (!haystack || !needle) return FALSE;
    if (needle[0] == L'\0') return TRUE;

    WCHAR hLower[256], nLower[256];
    wcscpy_s(hLower, 256, haystack);
    wcscpy_s(nLower, 256, needle);
    _wcslwr_s(hLower, 256);
    _wcslwr_s(nLower, 256);

    return (wcsstr(hLower, nLower) != NULL);
}

static VOID PopulateProcessList(const WCHAR *filter) {
    SendMessageW(g_hListProcesses, LVM_DELETEALLITEMS, 0, 0);

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    int index = 0;
    if (Process32FirstW(hSnapshot, &pe32)) {
        do {
            if (filter && filter[0] != L'\0') {
                if (!StrContainsIC(pe32.szExeFile, filter)) {
                    continue;
                }
            }

            LVITEMW lvi;
            ZeroMemory(&lvi, sizeof(lvi));
            lvi.mask = LVIF_TEXT;
            lvi.iItem = index;

            // Col 0: PID
            WCHAR pidBuf[32];
            swprintf(pidBuf, 32, L"%lu", pe32.th32ProcessID);
            lvi.pszText = pidBuf;
            ListView_InsertItem(g_hListProcesses, &lvi);

            // Col 1: Process Name
            ListView_SetItemText(g_hListProcesses, index, 1, pe32.szExeFile);

            // Col 2: Threads
            WCHAR threadBuf[32];
            swprintf(threadBuf, 32, L"%lu", pe32.cntThreads);
            ListView_SetItemText(g_hListProcesses, index, 2, threadBuf);

            index++;
        } while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
}

static VOID ApplyConfigFromUI(VOID) {
    if (!g_pConfig) return;

    g_pConfig->hideByPid = (SendMessageW(g_hRadPid, BM_GETCHECK, 0, 0) == BST_CHECKED);
    g_pConfig->hideByName = (SendMessageW(g_hRadName, BM_GETCHECK, 0, 0) == BST_CHECKED);
    g_pConfig->isEnabled = (SendMessageW(g_hChkEnable, BM_GETCHECK, 0, 0) == BST_CHECKED);

    WCHAR pidStr[32] = {0};
    GetWindowTextW(g_hEditTargetPid, pidStr, 32);
    g_pConfig->targetPid = _wtoi(pidStr);

    GetWindowTextW(g_hEditTargetName, g_pConfig->targetName, MAX_TARGET_NAME);

    LogMessage(L"Config Applied: Mode=[%s], TargetPID=[%lu], TargetName=[%s], Enabled=[%s]",
        g_pConfig->hideByPid ? L"By PID" : L"By Name",
        g_pConfig->targetPid,
        g_pConfig->targetName,
        g_pConfig->isEnabled ? L"YES" : L"NO"
    );
}

static VOID UpdateStatusUI(VOID) {
    DWORD taskmgrPid = FindProcessIdByName(L"taskmgr.exe");
    BOOL injected = IsDllInjected(taskmgrPid, L"hook_dll.dll");

    WCHAR statusText[256];
    if (taskmgrPid == 0) {
        swprintf(statusText, 256, L"Status: Task Manager is NOT running.");
    } else {
        swprintf(statusText, 256, L"Status: Task Manager RUNNING (PID: %lu) | Hook DLL: %s | Hidden Total: %lu",
            taskmgrPid,
            injected ? L"INJECTED [ACTIVE]" : L"NOT INJECTED",
            g_pConfig ? g_pConfig->hiddenCountTotal : 0
        );
    }
    SetWindowTextW(g_hStatusLabel, statusText);
}

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            g_hMainWnd = hWnd;

            // Get path of hook_dll.dll in current executable directory
            GetModuleFileNameW(NULL, g_dllFullPath, MAX_PATH);
            WCHAR *lastSlash = wcsrchr(g_dllFullPath, L'\\');
            if (lastSlash) *(lastSlash + 1) = L'\0';
            wcscat_s(g_dllFullPath, MAX_PATH, L"hook_dll.dll");

            // Fonts & Brushes
            g_hBkgndBrush = CreateSolidBrush(RGB(245, 247, 250));
            g_hGroupBrush = CreateSolidBrush(RGB(255, 255, 255));
            g_hFontNormal = CreateFontW(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            g_hFontBold = CreateFontW(15, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
            g_hFontHeader = CreateFontW(19, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

            // Title Banner
            HWND hTitle = CreateWindowW(L"STATIC", L" Task Manager Process Hider Test Suite", WS_CHILD | WS_VISIBLE | SS_LEFT, 15, 12, 750, 28, hWnd, NULL, NULL, NULL);
            SendMessageW(hTitle, WM_SETFONT, (WPARAM)g_hFontHeader, TRUE);

            // Group 1: Task Manager Injection Controller
            HWND hGrp1 = CreateWindowW(L"BUTTON", L" Task Manager Injection Controller ", WS_CHILD | WS_VISIBLE | BS_GROUPBOX, 15, 45, 755, 95, hWnd, NULL, NULL, NULL);
            SendMessageW(hGrp1, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            g_hStatusLabel = CreateWindowW(L"STATIC", L"Status: Checking...", WS_CHILD | WS_VISIBLE | SS_LEFT, 30, 70, 720, 20, hWnd, NULL, NULL, NULL);
            SendMessageW(g_hStatusLabel, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            HWND hBtnLaunch = CreateWindowW(L"BUTTON", L"Launch Taskmgr", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 30, 98, 140, 30, hWnd, (HMENU)IDC_BTN_LAUNCH_TASKMGR, NULL, NULL);
            SendMessageW(hBtnLaunch, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            HWND hBtnInject = CreateWindowW(L"BUTTON", L"Inject Hook DLL", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 180, 98, 140, 30, hWnd, (HMENU)IDC_BTN_INJECT, NULL, NULL);
            SendMessageW(hBtnInject, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            HWND hBtnEject = CreateWindowW(L"BUTTON", L"Eject Hook DLL", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 330, 98, 140, 30, hWnd, (HMENU)IDC_BTN_EJECT, NULL, NULL);
            SendMessageW(hBtnEject, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            // Group 2: Target Hiding Configuration
            HWND hGrp2 = CreateWindowW(L"BUTTON", L" Target Process Hiding Configuration ", WS_CHILD | WS_VISIBLE | BS_GROUPBOX, 15, 150, 755, 120, hWnd, NULL, NULL, NULL);
            SendMessageW(hGrp2, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            g_hRadName = CreateWindowW(L"BUTTON", L"Hide by Image Name:", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 30, 180, 170, 22, hWnd, (HMENU)IDC_RAD_HIDE_NAME, NULL, NULL);
            SendMessageW(g_hRadName, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            g_hEditTargetName = CreateWindowW(L"EDIT", L"notepad.exe", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 205, 178, 180, 24, hWnd, (HMENU)IDC_EDIT_TARGET_NAME, NULL, NULL);
            SendMessageW(g_hEditTargetName, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            g_hRadPid = CreateWindowW(L"BUTTON", L"Hide by PID:", WS_CHILD | WS_VISIBLE | BS_AUTORADIOBUTTON, 410, 180, 110, 22, hWnd, (HMENU)IDC_RAD_HIDE_PID, NULL, NULL);
            SendMessageW(g_hRadPid, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            g_hEditTargetPid = CreateWindowW(L"EDIT", L"0", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_NUMBER | ES_AUTOHSCROLL, 525, 178, 120, 24, hWnd, (HMENU)IDC_EDIT_TARGET_PID, NULL, NULL);
            SendMessageW(g_hEditTargetPid, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            g_hChkEnable = CreateWindowW(L"BUTTON", L"Enable Process Hiding Filter", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX, 30, 225, 230, 24, hWnd, (HMENU)IDC_CHK_ENABLE, NULL, NULL);
            SendMessageW(g_hChkEnable, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            HWND hBtnApply = CreateWindowW(L"BUTTON", L"Apply Configuration", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 270, 222, 170, 30, hWnd, (HMENU)IDC_BTN_APPLY, NULL, NULL);
            SendMessageW(hBtnApply, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            // Group 3: System Processes Picker
            HWND hGrp3 = CreateWindowW(L"BUTTON", L" Active System Processes Picker (Click to Select Target) ", WS_CHILD | WS_VISIBLE | BS_GROUPBOX, 15, 280, 755, 220, hWnd, NULL, NULL, NULL);
            SendMessageW(hGrp3, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            HWND hLblFilter = CreateWindowW(L"STATIC", L"Filter:", WS_CHILD | WS_VISIBLE, 30, 310, 45, 20, hWnd, NULL, NULL, NULL);
            SendMessageW(hLblFilter, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            g_hEditFilter = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL, 80, 308, 200, 24, hWnd, (HMENU)IDC_EDIT_FILTER, NULL, NULL);
            SendMessageW(g_hEditFilter, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            HWND hBtnRefresh = CreateWindowW(L"BUTTON", L"Refresh List", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 290, 305, 120, 28, hWnd, (HMENU)IDC_BTN_REFRESH_LIST, NULL, NULL);
            SendMessageW(hBtnRefresh, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            g_hListProcesses = CreateWindowW(WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL, 30, 340, 725, 145, hWnd, (HMENU)IDC_LIST_PROCESSES, NULL, NULL);
            SendMessageW(g_hListProcesses, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);
            ListView_SetExtendedListViewStyle(g_hListProcesses, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

            LVCOLUMNW lvc;
            ZeroMemory(&lvc, sizeof(lvc));
            lvc.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
            
            lvc.pszText = L"PID";
            lvc.cx = 100;
            ListView_InsertColumn(g_hListProcesses, 0, &lvc);

            lvc.pszText = L"Process Name";
            lvc.cx = 300;
            ListView_InsertColumn(g_hListProcesses, 1, &lvc);

            lvc.pszText = L"Thread Count";
            lvc.cx = 150;
            ListView_InsertColumn(g_hListProcesses, 2, &lvc);

            // Group 4: Log Output Console
            HWND hGrp4 = CreateWindowW(L"BUTTON", L" Execution & Hook Event Log ", WS_CHILD | WS_VISIBLE | BS_GROUPBOX, 15, 510, 755, 140, hWnd, NULL, NULL, NULL);
            SendMessageW(hGrp4, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

            g_hEditLog = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | ES_MULTILINE | ES_AUTOVSCROLL | WS_VSCROLL | ES_READONLY, 30, 535, 725, 105, hWnd, (HMENU)IDC_EDIT_LOG, NULL, NULL);
            SendMessageW(g_hEditLog, WM_SETFONT, (WPARAM)g_hFontNormal, TRUE);

            // Set initial state
            SendMessageW(g_hRadName, BM_SETCHECK, BST_CHECKED, 0);
            SendMessageW(g_hChkEnable, BM_SETCHECK, BST_CHECKED, 0);

            InitSharedMemoryController();
            PopulateProcessList(NULL);
            LogMessage(L"Process Hider GUI initialized.");
            LogMessage(L"Hook DLL Path: %s", g_dllFullPath);

            // Auto-inject on startup if Task Manager is running
            DWORD taskmgrPid = FindProcessIdByName(L"taskmgr.exe");
            if (taskmgrPid != 0) {
                if (!IsDllInjected(taskmgrPid, L"hook_dll.dll")) {
                    WCHAR errBuf[512] = {0};
                    if (InjectDllToProcess(taskmgrPid, g_dllFullPath, errBuf, 512)) {
                        LogMessage(L"Auto-injected hook DLL into Task Manager on startup.");
                    }
                }
            }

            SetTimer(hWnd, IDC_TIMER_STATUS, 1000, NULL);
            UpdateStatusUI();
            break;
        }

        case WM_TIMER:
            if (wParam == IDC_TIMER_STATUS) {
                UpdateStatusUI();
            }
            break;

        case WM_COMMAND: {
            WORD id = LOWORD(wParam);
            WORD code = HIWORD(wParam);

            if (id == IDC_BTN_LAUNCH_TASKMGR) {
                DWORD pid = 0;
                if (LaunchTaskmgrProcess(&pid)) {
                    LogMessage(L"Launched taskmgr.exe successfully (PID: %lu).", pid);
                } else {
                    LogMessage(L"Failed to launch taskmgr.exe (Error %lu).", GetLastError());
                }
                UpdateStatusUI();
            }
            else if (id == IDC_BTN_INJECT) {
                DWORD pid = FindProcessIdByName(L"taskmgr.exe");
                if (pid == 0) {
                    LogMessage(L"Task Manager is not running. Launching taskmgr.exe first...");
                    LaunchTaskmgrProcess(&pid);
                    Sleep(500);
                    pid = FindProcessIdByName(L"taskmgr.exe");
                }

                if (pid != 0) {
                    WCHAR errBuf[512] = {0};
                    LogMessage(L"Injecting hook DLL into Task Manager (PID: %lu)...", pid);
                    if (InjectDllToProcess(pid, g_dllFullPath, errBuf, 512)) {
                        LogMessage(L"%s", errBuf);
                    } else {
                        LogMessage(L"Injection Error: %s", errBuf);
                    }
                } else {
                    LogMessage(L"Could not find Task Manager process.");
                }
                UpdateStatusUI();
            }
            else if (id == IDC_BTN_EJECT) {
                DWORD pid = FindProcessIdByName(L"taskmgr.exe");
                if (pid != 0) {
                    WCHAR errBuf[512] = {0};
                    LogMessage(L"Ejecting hook DLL from Task Manager (PID: %lu)...", pid);
                    if (EjectDllFromProcess(pid, L"hook_dll.dll", errBuf, 512)) {
                        LogMessage(L"%s", errBuf);
                    } else {
                        LogMessage(L"Ejection Error: %s", errBuf);
                    }
                } else {
                    LogMessage(L"Task Manager process not found.");
                }
                UpdateStatusUI();
            }
            else if (id == IDC_BTN_APPLY) {
                ApplyConfigFromUI();
            }
            else if (id == IDC_BTN_REFRESH_LIST) {
                WCHAR filter[128] = {0};
                GetWindowTextW(g_hEditFilter, filter, 128);
                PopulateProcessList(filter);
                LogMessage(L"Refreshed process list.");
            }
            else if (id == IDC_EDIT_FILTER && code == EN_CHANGE) {
                WCHAR filter[128] = {0};
                GetWindowTextW(g_hEditFilter, filter, 128);
                PopulateProcessList(filter);
            }
            break;
        }

        case WM_NOTIFY: {
            LPNMHDR pnmh = (LPNMHDR)lParam;
            if (pnmh->idFrom == IDC_LIST_PROCESSES && pnmh->code == NM_CLICK) {
                int selectedIndex = ListView_GetNextItem(g_hListProcesses, -1, LVNI_SELECTED);
                if (selectedIndex != -1) {
                    WCHAR pidStr[32] = {0};
                    WCHAR nameStr[MAX_TARGET_NAME] = {0};

                    ListView_GetItemText(g_hListProcesses, selectedIndex, 0, pidStr, 32);
                    ListView_GetItemText(g_hListProcesses, selectedIndex, 1, nameStr, MAX_TARGET_NAME);

                    SetWindowTextW(g_hEditTargetPid, pidStr);
                    SetWindowTextW(g_hEditTargetName, nameStr);

                    LogMessage(L"Selected Process from List: PID %s (%s)", pidStr, nameStr);
                }
            }
            break;
        }

        case WM_DESTROY: {
            DWORD taskmgrPid = FindProcessIdByName(L"taskmgr.exe");
            if (taskmgrPid != 0 && IsDllInjected(taskmgrPid, L"hook_dll.dll")) {
                WCHAR errBuf[512] = {0};
                EjectDllFromProcess(taskmgrPid, L"hook_dll.dll", errBuf, 512);
            }
            KillTimer(hWnd, IDC_TIMER_STATUS);
            if (g_pConfig) UnmapViewOfFile(g_pConfig);
            if (g_hSharedMap) CloseHandle(g_hSharedMap);
            if (g_hBkgndBrush) DeleteObject(g_hBkgndBrush);
            if (g_hGroupBrush) DeleteObject(g_hGroupBrush);
            if (g_hFontNormal) DeleteObject(g_hFontNormal);
            if (g_hFontBold) DeleteObject(g_hFontBold);
            if (g_hFontHeader) DeleteObject(g_hFontHeader);
            PostQuitMessage(0);
            break;
        }

        default:
            return DefWindowProcW(hWnd, msg, wParam, lParam);
    }
    return 0;
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    INITCOMMONCONTROLSEX icex;
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_WIN95_CLASSES | ICC_LISTVIEW_CLASSES;
    InitCommonControlsEx(&icex);

    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof(wc));
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"TaskmgrHiderGUIClass";

    if (!RegisterClassExW(&wc)) {
        MessageBoxW(NULL, L"Failed to register main window class.", L"Error", MB_ICONERROR);
        return 1;
    }

    HWND hWnd = CreateWindowExW(
        0, L"TaskmgrHiderGUIClass",
        L"Windows Task Manager Process Hider - Testing Suite",
        WS_OVERLAPPEDWINDOW & ~WS_MAXIMIZEBOX & ~WS_THICKFRAME,
        CW_USEDEFAULT, CW_USEDEFAULT, 800, 700,
        NULL, NULL, hInstance, NULL
    );

    if (!hWnd) {
        MessageBoxW(NULL, L"Failed to create main window.", L"Error", MB_ICONERROR);
        return 1;
    }

    ShowWindow(hWnd, nCmdShow);
    UpdateWindow(hWnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return (int)msg.wParam;
}
