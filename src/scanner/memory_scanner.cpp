#include "memory_scanner.h"
#include "process_utils.h"
#include <Windows.h>
#include <TlHelp32.h>
#include <Psapi.h>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <algorithm>

namespace scanner {

static std::string ToHex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i)
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i] << " ";
    return oss.str();
}

std::vector<ScanResult> ScanForStrings(DWORD pid, const std::vector<std::string>& keywords) {
    std::vector<ScanResult> results;

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) {
        std::cerr << "[Scanner] Cannot open process " << pid << "\n";
        return results;
    }

    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0;
    const size_t BUF_SIZE = 4096;
    auto buf = std::make_unique<uint8_t[]>(BUF_SIZE);

    while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi))) {
        if (mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE))) {

            uintptr_t regionBase = (uintptr_t)mbi.BaseAddress;
            size_t regionSize = mbi.RegionSize;

            for (size_t offset = 0; offset < regionSize; offset += BUF_SIZE) {
                size_t readSize = (std::min)(BUF_SIZE, regionSize - offset);
                SIZE_T bytesRead = 0;
                if (ReadProcessMemory(hProc, (LPCVOID)(regionBase + offset),
                                       buf.get(), readSize, &bytesRead)) {
                    for (const auto& kw : keywords) {
                        if (kw.size() > bytesRead) continue;
                        for (size_t i = 0; i <= bytesRead - kw.size(); ++i) {
                            if (memcmp(buf.get() + i, kw.data(), kw.size()) == 0) {
                                ScanResult r;
                                r.address = regionBase + offset + i;
                                size_t ctxStart = (i >= 16) ? i - 16 : 0;
                                size_t ctxLen = (std::min)((size_t)48, bytesRead - ctxStart);
                                r.context = ToHex(buf.get() + ctxStart, ctxLen);
                                r.description = "Found \"" + kw + "\"";
                                results.push_back(r);
                            }
                        }
                    }
                }
            }
        }
        addr = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (addr < (uintptr_t)mbi.BaseAddress) break;
    }

    CloseHandle(hProc);
    return results;
}

std::vector<ScanResult> PatternScanModule(DWORD pid, const std::wstring& module_name,
                                           const std::string& pattern) {
    std::vector<ScanResult> results;

    uintptr_t base; size_t size;
    if (!process::GetModuleInfo(pid, module_name, base, size)) {
        std::cerr << "[Scanner] Module not found: ";
        std::wcerr << module_name << L"\n";
        return results;
    }

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) return results;

    auto buf = std::make_unique<uint8_t[]>(size);
    SIZE_T bytesRead = 0;
    if (ReadProcessMemory(hProc, (LPCVOID)base, buf.get(), size, &bytesRead)) {
        std::vector<uint8_t> patBytes;
        std::vector<bool> patMask;
        std::istringstream iss(pattern);
        std::string token;
        while (iss >> token) {
            if (token == "??" || token == "?") {
                patBytes.push_back(0);
                patMask.push_back(false);
            } else {
                patBytes.push_back((uint8_t)strtoul(token.c_str(), nullptr, 16));
                patMask.push_back(true);
            }
        }

        for (size_t i = 0; i + patBytes.size() <= bytesRead; ++i) {
            bool match = true;
            for (size_t j = 0; j < patBytes.size(); ++j) {
                if (patMask[j] && buf[i + j] != patBytes[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                ScanResult r;
                r.address = base + i;
                size_t ctxLen = (std::min)((size_t)32, bytesRead - i);
                r.context = ToHex(buf.get() + i, ctxLen);
                r.description = "Pattern match";
                results.push_back(r);
            }
        }
    }

    CloseHandle(hProc);
    return results;
}

void DumpModuleInfo(DWORD pid, const std::wstring& module_name) {
    uintptr_t base; size_t size;
    if (!process::GetModuleInfo(pid, module_name, base, size)) {
        std::wcerr << L"[Scanner] Module not found: " << module_name << L"\n";
        return;
    }

    std::cout << "[Scanner] Module: ";
    std::wcout << module_name;
    std::cout << " Base=0x" << std::hex << base
              << " Size=0x" << size << std::dec << " (" << size << " bytes)\n";

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProc) return;

    size_t dumpSize = (std::min)(size, (size_t)4096);
    auto buf = std::make_unique<uint8_t[]>(dumpSize);
    SIZE_T bytesRead = 0;
    if (ReadProcessMemory(hProc, (LPCVOID)base, buf.get(), dumpSize, &bytesRead)) {
        auto* dos = (IMAGE_DOS_HEADER*)buf.get();
        std::cout << "  DOS: e_magic=0x" << std::hex << dos->e_magic
                  << " e_lfanew=0x" << dos->e_lfanew << std::dec << "\n";

        if (dos->e_magic == IMAGE_DOS_SIGNATURE && (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) <= bytesRead) {
            auto* nt = (IMAGE_NT_HEADERS*)(buf.get() + dos->e_lfanew);
            std::cout << "  PE: Signature=0x" << std::hex << nt->Signature << std::dec << "\n";
            std::cout << "  Sections: " << nt->FileHeader.NumberOfSections << "\n";

            auto* sec = IMAGE_FIRST_SECTION(nt);
            for (int i = 0; i < nt->FileHeader.NumberOfSections && i < 16; ++i) {
                char name[9]{};
                memcpy(name, sec[i].Name, 8);
                std::cout << "    [" << name << "] VA=0x" << std::hex
                          << sec[i].VirtualAddress << " Size=0x"
                          << sec[i].Misc.VirtualSize << std::dec << "\n";
            }
        }
    }

    CloseHandle(hProc);
}

} // namespace scanner
