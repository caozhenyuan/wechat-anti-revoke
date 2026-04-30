#include "process_utils.h"
#include <Windows.h>
#include <iostream>
#include <string>

// DLL path to inject
static std::wstring GetDllPath() {
    wchar_t buf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring path(buf);
    auto pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos)
        path = path.substr(0, pos + 1);
    path += L"wechat_hook.dll";
    return path;
}

static bool InjectDll(DWORD pid, const std::wstring& dll_path) {
    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
        PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
        FALSE, pid);
    if (!hProc) {
        std::cerr << "OpenProcess failed: " << GetLastError() << "\n";
        return false;
    }

    size_t pathSize = (dll_path.size() + 1) * sizeof(wchar_t);
    LPVOID remoteBuf = VirtualAllocEx(hProc, nullptr, pathSize,
                                       MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteBuf) {
        std::cerr << "VirtualAllocEx failed: " << GetLastError() << "\n";
        CloseHandle(hProc);
        return false;
    }

    if (!WriteProcessMemory(hProc, remoteBuf, dll_path.c_str(), pathSize, nullptr)) {
        std::cerr << "WriteProcessMemory failed: " << GetLastError() << "\n";
        VirtualFreeEx(hProc, remoteBuf, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    HMODULE hKernel = GetModuleHandleW(L"kernel32.dll");
    FARPROC pLoadLib = GetProcAddress(hKernel, "LoadLibraryW");

    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
                                         (LPTHREAD_START_ROUTINE)pLoadLib,
                                         remoteBuf, 0, nullptr);
    if (!hThread) {
        std::cerr << "CreateRemoteThread failed: " << GetLastError() << "\n";
        VirtualFreeEx(hProc, remoteBuf, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    WaitForSingleObject(hThread, 5000);

    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);

    CloseHandle(hThread);
    VirtualFreeEx(hProc, remoteBuf, 0, MEM_RELEASE);
    CloseHandle(hProc);

    return exitCode != 0;
}

static bool EjectDll(DWORD pid, const std::wstring& dll_path) {
    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION,
        FALSE, pid);
    if (!hProc) return false;

    // Find the DLL in the remote process
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    HMODULE hRemoteDll = nullptr;
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (_wcsicmp(me.szModule, L"wechat_hook.dll") == 0) {
                    hRemoteDll = me.hModule;
                    break;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    if (!hRemoteDll) {
        std::cerr << "wechat_hook.dll not found in target process\n";
        CloseHandle(hProc);
        return false;
    }

    HMODULE hKernel = GetModuleHandleW(L"kernel32.dll");
    FARPROC pFreeLib = GetProcAddress(hKernel, "FreeLibrary");

    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
                                         (LPTHREAD_START_ROUTINE)pFreeLib,
                                         hRemoteDll, 0, nullptr);
    if (hThread) {
        WaitForSingleObject(hThread, 5000);
        CloseHandle(hThread);
    }

    CloseHandle(hProc);
    return hThread != nullptr;
}

int main(int argc, char* argv[]) {
    std::cout << "=== WeChat Anti-Revoke Injector ===\n\n";

    auto wechat = process::FindWeChatProcess();
    if (wechat.pid == 0) {
        std::cerr << "Weixin.exe not found. Please start WeChat first.\n";
        return 1;
    }

    std::wcout << L"Found Weixin: PID=" << wechat.pid
               << L" Base=0x" << std::hex << wechat.base_addr
               << L" Size=0x" << wechat.image_size << std::dec << L"\n";
    std::wcout << L"Path: " << wechat.path << L"\n\n";

    std::wstring dllPath = GetDllPath();
    std::wcout << L"DLL: " << dllPath << L"\n\n";

    if (argc > 1 && std::string(argv[1]) == "-e") {
        std::cout << "Ejecting DLL...\n";
        if (EjectDll(wechat.pid, dllPath))
            std::cout << "DLL ejected successfully.\n";
        else
            std::cerr << "Eject failed.\n";
    } else {
        if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            std::cerr << "wechat_hook.dll not found. Build it first.\n";
            return 1;
        }
        std::cout << "Injecting DLL...\n";
        if (InjectDll(wechat.pid, dllPath))
            std::cout << "DLL injected successfully!\n";
        else
            std::cerr << "Injection failed.\n";
    }

    return 0;
}
