#include "process_utils.h"
#include <iostream>

namespace process {

ProcessInfo FindWeChatProcess() {
    ProcessInfo info;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return info;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"Weixin.exe") == 0) {
                info.pid = pe.th32ProcessID;
                info.name = pe.szExeFile;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    if (info.pid != 0) {
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, info.pid);
        if (hProc) {
            wchar_t buf[MAX_PATH]{};
            DWORD sz = MAX_PATH;
            if (QueryFullProcessImageNameW(hProc, 0, buf, &sz))
                info.path = buf;
            CloseHandle(hProc);
        }

        uintptr_t base; size_t imgSize;
        if (GetModuleInfo(info.pid, L"Weixin.exe", base, imgSize)) {
            info.base_addr = base;
            info.image_size = imgSize;
        }
    }
    return info;
}

std::vector<MODULEINFO> EnumModules(DWORD pid) {
    std::vector<MODULEINFO> mods;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return mods;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            MODULEINFO mi{};
            mi.lpBaseOfDll = me.modBaseAddr;
            mi.SizeOfImage = me.modBaseSize;
            mi.EntryPoint  = nullptr;
            mods.push_back(mi);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return mods;
}

bool ReadMemory(HANDLE process, uintptr_t addr, void* buf, size_t size) {
    SIZE_T read = 0;
    return ReadProcessMemory(process, (LPCVOID)addr, buf, size, &read) && read == size;
}

bool GetModuleInfo(DWORD pid, const std::wstring& module_name, uintptr_t& base, size_t& size) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, module_name.c_str()) == 0) {
                base = (uintptr_t)me.modBaseAddr;
                size = me.modBaseSize;
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

uintptr_t PatternScan(HANDLE process, uintptr_t start, size_t size,
                       const std::string& pattern, const std::string& mask) {
    std::vector<uint8_t> buf(size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(process, (LPCVOID)start, buf.data(), size, &read))
        return 0;

    for (size_t i = 0; i <= read - mask.size(); ++i) {
        bool match = true;
        for (size_t j = 0; j < mask.size(); ++j) {
            if (mask[j] == 'x' && buf[i + j] != (uint8_t)pattern[j]) {
                match = false;
                break;
            }
        }
        if (match) return start + i;
    }
    return 0;
}

} // namespace process
