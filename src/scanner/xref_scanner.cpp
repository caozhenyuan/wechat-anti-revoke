#include "process_utils.h"
#include <Windows.h>
#include <Psapi.h>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <string>
#include <algorithm>

// Scan .text section for LEA instructions that reference a target address
// On x64, LEA with RIP-relative: 48/4C 8D xx yy yy yy yy
// ModR/M for RIP-relative: Mod=00, R/M=101 → lower 3 bits = 101
// Valid ModR/M values: 0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D

struct XrefResult {
    uintptr_t instr_addr;       // address of the LEA instruction
    uintptr_t target_addr;      // address it references
    std::string register_name;
    std::string context_hex;
};

static bool IsRipRelativeLea(uint8_t b) {
    // Lower 3 bits must be 101 (R/M=5 for RIP-relative), Mod=00
    return (b & 0xC7) == 0x05;
}

static const char* RegNameFromModRM(uint8_t modrm, bool rex_r) {
    static const char* regs[16] = {
        "rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
        "r8","r9","r10","r11","r12","r13","r14","r15"
    };
    int reg = ((modrm >> 3) & 7) | (rex_r ? 8 : 0);
    // RSP (index 4) is not encodable as LEA dest with RIP-relative
    return regs[reg];
}

// Find all LEA reg, [rip+disp32] that point to targetAddr
std::vector<XrefResult> FindLeaXrefs(HANDLE hProc, uintptr_t textBase, size_t textSize,
                                      uintptr_t targetAddr) {
    std::vector<XrefResult> results;

    auto buf = std::make_unique<uint8_t[]>(textSize);
    SIZE_T bytesRead = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)textBase, buf.get(), textSize, &bytesRead))
        return results;

    for (size_t i = 0; i + 7 <= bytesRead; ++i) {
        uint8_t b0 = buf[i];
        uint8_t b1 = buf[i + 1];
        uint8_t b2 = buf[i + 2];

        // Check REX prefix + LEA opcode
        bool isLea = false;
        bool rex_r = false;

        if (b0 == 0x48 && b1 == 0x8D && IsRipRelativeLea(b2)) {
            isLea = true;
            rex_r = false;
        } else if (b0 == 0x4C && b1 == 0x8D && IsRipRelativeLea(b2)) {
            isLea = true;
            rex_r = true;
        }

        if (!isLea) continue;

        // Calculate target: next_rip + disp32
        uintptr_t instrAddr = textBase + i;
        uintptr_t nextRip = instrAddr + 7;
        int32_t disp = *(int32_t*)(buf.get() + i + 3);
        uintptr_t computedTarget = nextRip + disp;

        if (computedTarget == targetAddr) {
            XrefResult r;
            r.instr_addr = instrAddr;
            r.target_addr = targetAddr;
            r.register_name = RegNameFromModRM(b2, rex_r);

            // Show 24 bytes of context around the instruction
            size_t ctxStart = (i >= 8) ? i - 8 : 0;
            size_t ctxLen = (std::min)((size_t)32, bytesRead - ctxStart);
            std::ostringstream oss;
            for (size_t k = ctxStart; k < ctxStart + ctxLen; ++k)
                oss << std::hex << std::setw(2) << std::setfill('0') << (int)buf.get()[k] << " ";
            r.context_hex = oss.str();

            results.push_back(r);
        }
    }

    return results;
}

// Also scan for MOV reg, [rip+disp32] pattern (89/8B with RIP-relative)
// and for CALL [rip+disp32] pattern (FF 15 xx xx xx xx)

// Find string in a memory region, return all occurrences
std::vector<uintptr_t> FindStringInRegion(HANDLE hProc, uintptr_t base, size_t size,
                                           const std::string& target) {
    std::vector<uintptr_t> results;
    auto buf = std::make_unique<uint8_t[]>(size);
    SIZE_T bytesRead = 0;
    if (!ReadProcessMemory(hProc, (LPCVOID)base, buf.get(), size, &bytesRead))
        return results;

    for (size_t i = 0; i + target.size() <= bytesRead; ++i) {
        if (memcmp(buf.get() + i, target.data(), target.size()) == 0) {
            results.push_back(base + i);
        }
    }
    return results;
}

int main() {
    std::cout << "=== Weixin Cross-Reference Scanner ===\n\n";

    auto wechat = process::FindWeChatProcess();
    if (wechat.pid == 0) {
        std::cerr << "Weixin.exe not found.\n";
        return 1;
    }

    std::wcout << L"PID=" << wechat.pid
               << L" Base=0x" << std::hex << wechat.base_addr
               << L" Size=0x" << wechat.image_size << std::dec << L"\n\n";

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, wechat.pid);
    if (!hProc) {
        std::cerr << "Cannot open process.\n";
        return 1;
    }

    // Read PE headers to find .text and .rdata sections
    auto peBuf = std::make_unique<uint8_t[]>(4096);
    SIZE_T peRead = 0;
    ReadProcessMemory(hProc, (LPCVOID)wechat.base_addr, peBuf.get(), 4096, &peRead);

    auto* dos = (IMAGE_DOS_HEADER*)peBuf.get();
    auto* nt = (IMAGE_NT_HEADERS*)(peBuf.get() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);

    uintptr_t textBase = 0; size_t textSize = 0;
    uintptr_t rdataBase = 0; size_t rdataSize = 0;
    uintptr_t dataBase = 0; size_t dataSize = 0;

    std::cout << "Sections:\n";
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char name[9]{};
        memcpy(name, sec[i].Name, 8);
        uintptr_t sBase = wechat.base_addr + sec[i].VirtualAddress;
        size_t sSize = sec[i].Misc.VirtualSize;
        std::cout << "  [" << name << "] VA=0x" << std::hex << sBase
                  << " Size=0x" << sSize << std::dec << "\n";

        if (strcmp(name, ".text") == 0)  { textBase = sBase; textSize = sSize; }
        if (strcmp(name, ".rdata") == 0) { rdataBase = sBase; rdataSize = sSize; }
        if (strcmp(name, ".data") == 0)  { dataBase = sBase; dataSize = sSize; }
    }

    if (!textBase || !rdataBase) {
        std::cerr << "Failed to locate .text or .rdata\n";
        CloseHandle(hProc);
        return 1;
    }

    std::cout << "\n=== Scanning .rdata for target strings ===\n";

    // First, enumerate all loaded modules
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, wechat.pid);
    std::vector<std::pair<std::wstring, std::pair<uintptr_t, size_t>>> modules;
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                uintptr_t mBase = (uintptr_t)me.modBaseAddr;
                size_t mSize = me.modBaseSize;
                modules.push_back({me.szModule, {mBase, mSize}});
                std::wcout << L"  " << me.szModule << L" Base=0x" << std::hex << mBase
                           << L" Size=0x" << mSize << std::dec << L"\n";
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    // Search ALL loaded modules for target strings
    std::vector<std::pair<uintptr_t, std::string>> foundStrings;
    struct Target { std::string str; std::string desc; };
    std::vector<Target> targets = {
        {"ShowRevokeMsgEntry", "ShowRevokeMsgEntry function name"},
        {"RevokeMsgItemReq",   "protobuf RevokeMsgItemReq"},
        {"RevokeMsgItemResp",  "protobuf RevokeMsgItemResp"},
        {"RevokeMsgRequest",   "protobuf RevokeMsgRequest"},
        {"RevokeMsgResponse",  "protobuf RevokeMsgResponse"},
        {"BatchRevokeMsgRequest",  "protobuf BatchRevokeMsgRequest"},
        {"BatchRevokeMsgResponse", "protobuf BatchRevokeMsgResponse"},
        {"revokemsg",          "XML revokemsg tag"},
    };

    for (auto& [modName, modInfo] : modules) {
        auto [modBase, modSize] = modInfo;
        for (auto& t : targets) {
            auto addrs = FindStringInRegion(hProc, modBase, modSize, t.str);
            for (auto addr : addrs) {
                std::string modNameStr(modName.begin(), modName.end());
                std::cout << "  0x" << std::hex << addr << std::dec << " : "
                          << t.desc << " (in " << modNameStr << ")\n";
                foundStrings.push_back({addr, t.desc + " (" + modNameStr + ")"});
            }
        }
    }

    if (foundStrings.empty()) {
        std::cerr << "\nNo target strings found in any module.\n";
        CloseHandle(hProc);
        return 0;
    }

    std::cout << "\n=== Cross-referencing from .text (LEA [rip+disp32]) ===\n";
    std::cout << "This may take a minute...\n\n";

    // Find Weixin.dll base and sections for xref scanning
    uintptr_t weixinDllBase = 0; size_t weixinDllSize = 0;
    uintptr_t weixinDllTextBase = 0; size_t weixinDllTextSize = 0;
    for (auto& [modName, modInfo] : modules) {
        if (modName == L"Weixin.dll") {
            weixinDllBase = modInfo.first;
            weixinDllSize = modInfo.second;
            break;
        }
    }

    if (weixinDllBase) {
        // Parse Weixin.dll PE to find .text section
        auto dllPeBuf = std::make_unique<uint8_t[]>(4096);
        SIZE_T dllPeRead = 0;
        if (ReadProcessMemory(hProc, (LPCVOID)weixinDllBase, dllPeBuf.get(), 4096, &dllPeRead)) {
            auto* dllDos = (IMAGE_DOS_HEADER*)dllPeBuf.get();
            if (dllDos->e_magic == IMAGE_DOS_SIGNATURE) {
                auto* dllNt = (IMAGE_NT_HEADERS*)(dllPeBuf.get() + dllDos->e_lfanew);
                auto* dllSec = IMAGE_FIRST_SECTION(dllNt);
                for (int i = 0; i < dllNt->FileHeader.NumberOfSections; ++i) {
                    char sname[9]{};
                    memcpy(sname, dllSec[i].Name, 8);
                    if (strcmp(sname, ".text") == 0) {
                        weixinDllTextBase = weixinDllBase + dllSec[i].VirtualAddress;
                        weixinDllTextSize = dllSec[i].Misc.VirtualSize;
                        std::cout << "Weixin.dll .text: Base=0x" << std::hex << weixinDllTextBase
                                  << " Size=0x" << weixinDllTextSize << std::dec << "\n\n";
                        break;
                    }
                }
            }
        }
    }

    uintptr_t scanTextBase = weixinDllTextBase ? weixinDllTextBase : textBase;
    size_t scanTextSize = weixinDllTextSize ? weixinDllTextSize : textSize;
    uintptr_t scanModBase = weixinDllBase ? weixinDllBase : wechat.base_addr;

    for (auto& [targetAddr, desc] : foundStrings) {
        auto xrefs = FindLeaXrefs(hProc, scanTextBase, scanTextSize, targetAddr);
        if (xrefs.empty()) continue;

        std::cout << "--- References to " << desc << " (0x"
                  << std::hex << targetAddr << std::dec << ") ---\n";

        for (auto& x : xrefs) {
            uintptr_t rva = x.instr_addr - scanModBase;
            std::cout << "  LEA " << x.register_name << ", [rip+...] at 0x"
                      << std::hex << x.instr_addr
                      << " (RVA=0x" << rva << ")" << std::dec << "\n";
            std::cout << "    Context: " << x.context_hex << "\n";

            // Try to find function start by scanning backward for common prologues
            // x64 common prologues: 48 89 5C 24, 48 8B C4, 55 48 8B EC, 40 53 48 83 EC
            auto funcBuf = std::make_unique<uint8_t[]>(0x1000);
            SIZE_T funcRead = 0;
            uintptr_t scanStart = (x.instr_addr >= scanModBase + 0x1000)
                                   ? x.instr_addr - 0x1000 : scanModBase;
            ReadProcessMemory(hProc, (LPCVOID)scanStart, funcBuf.get(),
                             x.instr_addr - scanStart, &funcRead);

            for (int k = (int)funcRead - 1; k >= 0; --k) {
                bool isPrologue = false;
                // 48 89 5C 24 xx (MOV [rsp+xx], RBX)
                if (k + 5 <= (int)funcRead &&
                    funcBuf[k] == 0x48 && funcBuf[k+1] == 0x89 &&
                    funcBuf[k+2] == 0x5C && funcBuf[k+3] == 0x24)
                    isPrologue = true;
                // 48 83 EC xx (SUB RSP, xx)
                if (k + 4 <= (int)funcRead &&
                    funcBuf[k] == 0x48 && funcBuf[k+1] == 0x83 &&
                    funcBuf[k+2] == 0xEC)
                    isPrologue = true;
                // 40 53 (PUSH RBX) with REX prefix
                if (k + 2 <= (int)funcRead &&
                    funcBuf[k] == 0x40 && funcBuf[k+1] == 0x53)
                    isPrologue = true;
                // 55 (PUSH RBP)
                if (funcBuf[k] == 0x55)
                    isPrologue = true;

                if (isPrologue) {
                    uintptr_t funcAddr = scanStart + k;
                    uintptr_t funcRva = funcAddr - scanModBase;
                    std::cout << "    Likely function start: 0x" << std::hex << funcAddr
                              << " (RVA=0x" << funcRva << ")" << std::dec << "\n";
                    break;
                }
            }
            std::cout << "\n";
        }
    }

    CloseHandle(hProc);

    std::cout << "\n=== Scan Complete ===\n";
    std::cout << "Copy the RVA values of interest to config/offsets.json\n";
    std::cout << "Use x64dbg to verify by setting breakpoints at the function addresses\n";
    return 0;
}
