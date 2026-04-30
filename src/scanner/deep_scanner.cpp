#include "process_utils.h"
#include <Windows.h>
#include <Psapi.h>
#include <TlHelp32.h>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <string>
#include <algorithm>

// This scanner searches for the actual message dispatch function in Weixin.dll
// by looking for patterns related to message type checking and the revokemsg flow.

// Read a module's .text section into memory
static std::pair<std::unique_ptr<uint8_t[]>, size_t> ReadTextSection(
    HANDLE hProc, uintptr_t modBase, size_t modSize,
    uintptr_t& textBaseOut, size_t& textSizeOut) {

    auto peBuf = std::make_unique<uint8_t[]>(4096);
    SIZE_T peRead = 0;
    ReadProcessMemory(hProc, (LPCVOID)modBase, peBuf.get(), 4096, &peRead);

    auto* dos = (IMAGE_DOS_HEADER*)peBuf.get();
    auto* nt = (IMAGE_NT_HEADERS*)(peBuf.get() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);

    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char name[9]{};
        memcpy(name, sec[i].Name, 8);
        if (strcmp(name, ".text") == 0) {
            textBaseOut = modBase + sec[i].VirtualAddress;
            textSizeOut = sec[i].Misc.VirtualSize;
            auto buf = std::make_unique<uint8_t[]>(textSizeOut);
            SIZE_T bytesRead = 0;
            ReadProcessMemory(hProc, (LPCVOID)textBaseOut, buf.get(), textSizeOut, &bytesRead);
            return {std::move(buf), bytesRead};
        }
    }
    return {nullptr, 0};
}

// Find all xrefs (LEA rip-relative) to a target address within .text
static std::vector<uintptr_t> FindXrefsToAddr(
    const uint8_t* text, size_t textSize, uintptr_t textBase,
    uintptr_t targetAddr) {

    std::vector<uintptr_t> results;
    for (size_t i = 0; i + 7 <= textSize; ++i) {
        uint8_t b0 = text[i], b1 = text[i+1], b2 = text[i+2];
        bool isLea = (b0 == 0x48 || b0 == 0x4C) && b1 == 0x8D && ((b2 & 0xC7) == 0x05);
        if (!isLea) continue;

        uintptr_t instrAddr = textBase + i;
        uintptr_t nextRip = instrAddr + 7;
        int32_t disp = *(int32_t*)(text + i + 3);
        if (nextRip + disp == targetAddr) {
            results.push_back(instrAddr);
        }
    }
    return results;
}

// Find function prologue by scanning backward
static uintptr_t FindFuncStart(const uint8_t* text, size_t textSize, uintptr_t textBase,
                                uintptr_t addr, uintptr_t modBase) {
    size_t offset = addr - textBase;
    size_t scanBack = (offset >= 0x2000) ? offset - 0x2000 : 0;

    for (size_t k = offset; k > scanBack; --k) {
        // 48 89 5C 24 xx / 48 83 EC xx / 40 53 / 55 / 48 8B EC
        bool isPrologue = false;
        if (k + 5 <= textSize && text[k]==0x48 && text[k+1]==0x89 && text[k+2]==0x5C && text[k+3]==0x24)
            isPrologue = true;
        if (k + 4 <= textSize && text[k]==0x48 && text[k+1]==0x83 && text[k+2]==0xEC)
            isPrologue = true;
        if (k + 2 <= textSize && text[k]==0x40 && text[k+1]==0x53)
            isPrologue = true;
        if (text[k] == 0x55)
            isPrologue = true;
        if (k + 3 <= textSize && text[k]==0x48 && text[k+1]==0x8B && text[k+2]==0xEC)
            isPrologue = true;
        if (isPrologue) return textBase + k;
    }
    return 0;
}

// Find string in module memory
static std::vector<uintptr_t> FindString(HANDLE hProc, uintptr_t base, size_t size,
                                          const std::string& target) {
    std::vector<uintptr_t> results;
    const size_t CHUNK = 64 * 1024 * 1024; // 64MB chunks
    for (size_t off = 0; off < size; off += CHUNK) {
        size_t rs = (std::min)(CHUNK, size - off);
        auto buf = std::make_unique<uint8_t[]>(rs);
        SIZE_T br = 0;
        if (ReadProcessMemory(hProc, (LPCVOID)(base + off), buf.get(), rs, &br)) {
            for (size_t i = 0; i + target.size() <= br; ++i) {
                if (memcmp(buf.get() + i, target.data(), target.size()) == 0)
                    results.push_back(base + off + i);
            }
        }
    }
    return results;
}

int main() {
    std::cout << "=== Weixin Deep Revoke Scanner ===\n\n";

    auto wechat = process::FindWeChatProcess();
    if (wechat.pid == 0) {
        std::cerr << "Weixin.exe not found.\n";
        return 1;
    }

    std::wcout << L"PID=" << wechat.pid << L"\n\n";

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, wechat.pid);
    if (!hProc) { std::cerr << "Cannot open process.\n"; return 1; }

    // Find Weixin.dll
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, wechat.pid);
    uintptr_t dllBase = 0; size_t dllSize = 0;
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{}; me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (_wcsicmp(me.szModule, L"Weixin.dll") == 0) {
                    dllBase = (uintptr_t)me.modBaseAddr;
                    dllSize = me.modBaseSize;
                    break;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    if (!dllBase) { std::cerr << "Weixin.dll not found.\n"; CloseHandle(hProc); return 1; }

    std::cout << "Weixin.dll: Base=0x" << std::hex << dllBase << " Size=0x" << dllSize << std::dec << "\n\n";

    // Step 1: Find key strings in Weixin.dll
    std::cout << "=== Step 1: Finding key strings ===\n";
    struct StrTarget { std::string str; std::string desc; };
    std::vector<StrTarget> strTargets = {
        {"SyncAddMsg",           "SyncAddMsg (message receive)"},
        {"OnAddMsg",             "OnAddMsg (message handler)"},
        {"AddMsg",               "AddMsg"},
        {"DoAddMsg",             "DoAddMsg"},
        {"HandleMsg",            "HandleMsg"},
        {"MsgMgr",               "MsgMgr"},
        {"ChatMgr",              "ChatMgr"},
        {"RevokeMsg",            "RevokeMsg"},
        {"ShowRevokeMsgEntry",   "ShowRevokeMsgEntry"},
        {"revokemsg",            "revokemsg XML tag"},
        {"SysRevMsg",            "SysRevMsg"},
    };

    struct FoundStr { uintptr_t addr; std::string desc; };
    std::vector<FoundStr> allFound;

    for (auto& t : strTargets) {
        auto addrs = FindString(hProc, dllBase, dllSize, t.str);
        if (!addrs.empty()) {
            std::cout << "  " << t.desc << ": " << addrs.size() << " occurrence(s)\n";
            for (auto a : addrs) {
                std::cout << "    0x" << std::hex << a << " (RVA=0x" << (a - dllBase) << ")" << std::dec << "\n";
                allFound.push_back({a, t.desc});
            }
        }
    }

    // Step 2: Read .text section and find xrefs
    std::cout << "\n=== Step 2: Reading .text section for xref analysis ===\n";
    uintptr_t textBase = 0; size_t textSize = 0;
    auto [textBuf, textRead] = ReadTextSection(hProc, dllBase, dllSize, textBase, textSize);
    if (!textBuf) { std::cerr << "Failed to read .text\n"; CloseHandle(hProc); return 1; }
    std::cout << ".text: Base=0x" << std::hex << textBase << " Size=0x" << textSize << std::dec << "\n";

    // Step 3: For each found string, find LEA xrefs and trace to function start
    std::cout << "\n=== Step 3: Cross-referencing strings to functions ===\n";

    struct FuncCandidate { uintptr_t addr; uintptr_t rva; std::string desc; int xrefCount; };
    std::vector<FuncCandidate> candidates;

    for (auto& [strAddr, desc] : allFound) {
        auto xrefs = FindXrefsToAddr(textBuf.get(), textRead, textBase, strAddr);
        if (xrefs.empty()) continue;

        std::cout << "\n--- " << desc << " (0x" << std::hex << strAddr << std::dec << ") ---\n";

        for (auto& xrefAddr : xrefs) {
            uintptr_t funcAddr = FindFuncStart(textBuf.get(), textRead, textBase, xrefAddr, dllBase);
            if (!funcAddr) continue;

            uintptr_t funcRva = funcAddr - dllBase;
            uintptr_t xrefRva = xrefAddr - dllBase;

            // Check if we already have this function
            bool dup = false;
            for (auto& c : candidates) {
                if (c.addr == funcAddr) { c.xrefCount++; dup = true; break; }
            }
            if (dup) continue;

            std::cout << "  LEA at RVA=0x" << std::hex << xrefRva
                      << " -> Func at RVA=0x" << funcRva << std::dec << "\n";

            // Read first 16 bytes of the function
            size_t funcOff = funcAddr - textBase;
            if (funcOff + 16 <= textRead) {
                std::cout << "    Prologue: ";
                for (int i = 0; i < 16; ++i)
                    std::cout << std::hex << std::setw(2) << std::setfill('0') << (int)textBuf[funcOff + i] << " ";
                std::cout << std::dec << "\n";
            }

            candidates.push_back({funcAddr, funcRva, desc, 1});
        }
    }

    // Step 4: Find functions with multiple revoke-related xrefs (most likely the dispatch function)
    std::cout << "\n=== Step 4: Best candidates (functions with most revoke-related xrefs) ===\n";
    std::sort(candidates.begin(), candidates.end(),
              [](const FuncCandidate& a, const FuncCandidate& b) { return a.xrefCount > b.xrefCount; });

    for (int i = 0; i < (std::min)((int)candidates.size(), 20); ++i) {
        auto& c = candidates[i];
        std::cout << "  RVA=0x" << std::hex << c.rva << std::dec
                  << " (xrefs=" << c.xrefCount << ") " << c.desc << "\n";
    }

    // Step 5: Also search for the specific pattern of message type comparison
    // In WeChat, message type 10002 is typically the revoke system message
    // Look for: CMP reg, 0x2712 (10002 decimal) or CMP reg, 0x2710 (10000)
    std::cout << "\n=== Step 5: Searching for message type comparisons ===\n";

    // CMP dword [reg+off], 0x2712 => 81 7F xx 12 27 00 00 (approx)
    // CMP reg, 0x2712 => 3D 12 27 00 00 (EAX) or 81 F8 12 27 00 00 (any reg)
    for (size_t i = 0; i + 5 <= textRead; ++i) {
        // 3D 12 27 00 00 (CMP EAX, 0x2712)
        if (textBuf[i] == 0x3D && *(uint32_t*)(textBuf.get()+i+1) == 0x2712) {
            uintptr_t addr = textBase + i;
            uintptr_t funcAddr = FindFuncStart(textBuf.get(), textRead, textBase, addr, dllBase);
            if (funcAddr) {
                std::cout << "  CMP EAX, 0x2712 at RVA=0x" << std::hex << (addr - dllBase)
                          << " in func RVA=0x" << (funcAddr - dllBase) << std::dec << "\n";
            }
        }
        // 81 F8 12 27 00 00 (CMP EAX, 0x2712 with ModRM)
        if (i + 6 <= textRead && textBuf[i] == 0x81 && textBuf[i+1] == 0xF8 &&
            *(uint32_t*)(textBuf.get()+i+2) == 0x2712) {
            uintptr_t addr = textBase + i;
            uintptr_t funcAddr = FindFuncStart(textBuf.get(), textRead, textBase, addr, dllBase);
            if (funcAddr) {
                std::cout << "  CMP EAX, 0x2712 (81 F8) at RVA=0x" << std::hex << (addr - dllBase)
                          << " in func RVA=0x" << (funcAddr - dllBase) << std::dec << "\n";
            }
        }
    }

    CloseHandle(hProc);
    std::cout << "\n=== Scan Complete ===\n";
    return 0;
}
