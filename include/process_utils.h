#pragma once
#include <Windows.h>
#include <TlHelp32.h>
#include <Psapi.h>
#include <string>
#include <cstdint>
#include <vector>

namespace process {

struct ProcessInfo {
    DWORD pid = 0;
    std::wstring name;
    std::wstring path;
    uintptr_t base_addr = 0;
    size_t image_size = 0;
};

ProcessInfo FindWeChatProcess();
std::vector<MODULEINFO> EnumModules(DWORD pid);
bool ReadMemory(HANDLE process, uintptr_t addr, void* buf, size_t size);

uintptr_t PatternScan(HANDLE process, uintptr_t start, size_t size,
                      const std::string& pattern, const std::string& mask);

bool GetModuleInfo(DWORD pid, const std::wstring& module_name,
                   uintptr_t& base, size_t& size);

} // namespace process
