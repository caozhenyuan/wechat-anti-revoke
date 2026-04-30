#include "revoke_hook.h"
#include <Windows.h>
#include <Shellapi.h>
#include <TlHelp32.h>
#include <memory>
#include <string>

static std::string GetWeixinVersion() {
    wchar_t exePath[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH)) {
        DWORD handle = 0;
        DWORD size = GetFileVersionInfoSizeW(exePath, &handle);
        if (size > 0) {
            auto data = std::make_unique<BYTE[]>(size);
            if (GetFileVersionInfoW(exePath, 0, size, data.get())) {
                VS_FIXEDFILEINFO* fi = nullptr;
                UINT fiLen = 0;
                if (VerQueryValueW(data.get(), L"\\", (LPVOID*)&fi, &fiLen) && fi) {
                    auto major = HIWORD(fi->dwFileVersionMS);
                    auto minor = LOWORD(fi->dwFileVersionMS);
                    auto build = HIWORD(fi->dwFileVersionLS);
                    auto patch = LOWORD(fi->dwFileVersionLS);
                    char ver[64]{};
                    snprintf(ver, sizeof(ver), "%d.%d.%d.%d", major, minor, build, patch);
                    return ver;
                }
            }
        }
    }
    return "unknown";
}

struct WeixinDllInfo {
    uintptr_t base;
    size_t size;
};

static WeixinDllInfo FindWeixinDll() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return {};
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    WeixinDllInfo info{};
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, L"Weixin.dll") == 0) {
                info.base = (uintptr_t)me.modBaseAddr;
                info.size = me.modBaseSize;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return info;
}

static HMODULE g_hModule = nullptr;
static HWND g_hWnd = nullptr;
static HICON g_hIcon = nullptr;
static UINT g_wmTaskbarRestart = 0;
static bool g_hookActive = false;

#define WM_TRAYICON     (WM_USER + 1)
#define ID_TRAYICON     1
#define IDM_EJECT       1001
#define IDM_STATUS      1002

// Use system application icon
static HICON LoadAntiRevokeIcon() {
    return LoadIcon(nullptr, IDI_APPLICATION);
}

static void ShowContextMenu() {
    POINT pt;
    GetCursorPos(&pt);
    HMENU hMenu = CreatePopupMenu();
    InsertMenuW(hMenu, 0, MF_BYPOSITION | MF_STRING | MF_GRAYED,
                IDM_STATUS, g_hookActive ? L"Anti-Revoke: Active" : L"Anti-Revoke: Inactive");
    InsertMenuW(hMenu, 1, MF_BYPOSITION | MF_SEPARATOR, 0, nullptr);
    InsertMenuW(hMenu, 2, MF_BYPOSITION | MF_STRING, IDM_EJECT, L"Eject DLL");
    SetForegroundWindow(g_hWnd);
    TrackPopupMenu(hMenu, TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, g_hWnd, nullptr);
    DestroyMenu(hMenu);
}

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (msg == g_wmTaskbarRestart && g_hookActive) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = g_hWnd;
        nid.uID = ID_TRAYICON;
        nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
        nid.hIcon = g_hIcon;
        wcscpy_s(nid.szTip, L"Anti-Revoke: Active");
        nid.uCallbackMessage = WM_TRAYICON;
        Shell_NotifyIconW(NIM_ADD, &nid);
        return 0;
    }

    if (msg == WM_TRAYICON) {
        if (LOWORD(lParam) == WM_RBUTTONUP) {
            ShowContextMenu();
        }
        return 0;
    }

    if (msg == WM_COMMAND && LOWORD(wParam) == IDM_EJECT) {
        PostMessage(hWnd, WM_CLOSE, 0, 0);
        return 0;
    }

    if (msg == WM_CLOSE) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = g_hWnd;
        nid.uID = ID_TRAYICON;
        Shell_NotifyIconW(NIM_DELETE, &nid);

        hook::UninstallHooks();
        g_hookActive = false;

        FreeLibraryAndExitThread(g_hModule, 0);
        return 0;
    }

    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

static DWORD WINAPI InitThread(LPVOID param) {
    OutputDebugStringA("[AntiRevoke] DLL loaded\n");

    std::string version = GetWeixinVersion();
    OutputDebugStringA(("[AntiRevoke] Weixin version: " + version + "\n").c_str());

    auto dll = FindWeixinDll();
    if (!dll.base) {
        OutputDebugStringA("[AntiRevoke] Weixin.dll not found!\n");
        return 1;
    }

    char buf[128];
    snprintf(buf, sizeof(buf), "[AntiRevoke] Weixin.dll base=0x%llx size=0x%zx\n",
             (unsigned long long)dll.base, dll.size);
    OutputDebugStringA(buf);

    if (hook::AutoInstall(dll.base, dll.size)) {
        g_hookActive = true;
        OutputDebugStringA("[AntiRevoke] Anti-revoke active!\n");
    } else {
        OutputDebugStringA("[AntiRevoke] Anti-revoke failed\n");
    }

    // Create custom icon
    g_hIcon = LoadAntiRevokeIcon();

    // Register window class
    g_wmTaskbarRestart = RegisterWindowMessageW(L"TaskbarCreated");

    WNDCLASSW wc{};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = g_hModule;
    wc.lpszClassName = L"WeixinAntiRevokeWnd";
    RegisterClassW(&wc);

    // Create hidden window for tray icon message loop
    g_hWnd = CreateWindowExW(0, L"WeixinAntiRevokeWnd", L"WeixinAntiRevoke",
                              0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, g_hModule, nullptr);

    // Add tray icon
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = g_hWnd;
    nid.uID = ID_TRAYICON;
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
    nid.hIcon = g_hIcon ? g_hIcon : LoadIcon(nullptr, IDI_SHIELD);
    wcscpy_s(nid.szTip, L"Anti-Revoke: Active");
    nid.uCallbackMessage = WM_TRAYICON;
    Shell_NotifyIconW(NIM_ADD, &nid);

    // Message loop
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {
    switch (reason) {
    case DLL_PROCESS_ATTACH: {
        g_hModule = hModule;
        DisableThreadLibraryCalls(hModule);
        HANDLE hThread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
        break;
    }
    case DLL_PROCESS_DETACH: {
        if (g_hWnd) {
            NOTIFYICONDATAW nid{};
            nid.cbSize = sizeof(nid);
            nid.hWnd = g_hWnd;
            nid.uID = ID_TRAYICON;
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        hook::UninstallHooks();
        if (g_hIcon) { DestroyIcon(g_hIcon); g_hIcon = nullptr; }
        break;
    }
    }
    return TRUE;
}
