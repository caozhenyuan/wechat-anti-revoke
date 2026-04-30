#pragma once
#include <Windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace scanner {

struct ScanResult {
    uintptr_t address = 0;
    std::string context;
    std::string description;
};

std::vector<ScanResult> ScanForStrings(DWORD pid,
                                        const std::vector<std::string>& keywords);

std::vector<ScanResult> PatternScanModule(DWORD pid,
                                           const std::wstring& module_name,
                                           const std::string& pattern);

void DumpModuleInfo(DWORD pid, const std::wstring& module_name);

} // namespace scanner
