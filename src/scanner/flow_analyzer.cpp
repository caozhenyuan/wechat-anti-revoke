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

// Targeted scanner: dump bytes around each candidate revoke function
// and look for the specific pattern of how the revoke flow works

static std::pair<std::unique_ptr<uint8_t[]>, size_t> ReadModuleText(
    HANDLE hProc, uintptr_t modBase, uintptr_t& textBaseOut, size_t& textSizeOut) {

    auto peBuf = std::make_unique<uint8_t[]>(4096);
    SIZE_T peRead = 0;
    ReadProcessMemory(hProc, (LPCVOID)modBase, peBuf.get(), 4096, &peRead);
    auto* dos = (IMAGE_DOS_HEADER*)peBuf.get();
    auto* nt = (IMAGE_NT_HEADERS*)(peBuf.get() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char name[9]{}; memcpy(name, sec[i].Name, 8);
        if (strcmp(name, ".text") == 0) {
            textBaseOut = modBase + sec[i].VirtualAddress;
            textSizeOut = sec[i].Misc.VirtualSize;
            auto buf = std::make_unique<uint8_t[]>(textSizeOut);
            SIZE_T br = 0;
            ReadProcessMemory(hProc, (LPCVOID)textBaseOut, buf.get(), textSizeOut, &br);
            return {std::move(buf), br};
        }
    }
    return {nullptr, 0};
}

// Dump a function (up to 512 bytes) as hex with ASCII
static void DumpFunction(const uint8_t* data, size_t len, uintptr_t baseAddr, const char* label) {
    std::cout << "\n--- " << label << " at 0x" << std::hex << baseAddr << std::dec << " ---\n";
    for (size_t i = 0; i < len; i += 16) {
        std::cout << "  " << std::hex << std::setw(8) << std::setfill('0') << (baseAddr + i) << ": ";
        for (size_t j = 0; j < 16 && (i+j) < len; ++j)
            std::cout << std::setw(2) << (int)data[i+j] << " ";
        // Pad
        for (size_t j = (len-i < 16 ? len-i : 16); j < 16; ++j)
            std::cout << "   ";
        std::cout << " |";
        for (size_t j = 0; j < 16 && (i+j) < len; ++j)
            std::cout << (char)(data[i+j] >= 0x20 && data[i+j] < 0x7f ? data[i+j] : '.');
        std::cout << "|\n";
    }
    std::cout << std::dec;
}

// Find CALL rel32 instructions within a function and resolve their targets
static void FindCallsInFunc(const uint8_t* text, size_t textSize, uintptr_t textBase,
                             uintptr_t funcAddr, size_t funcLen, uintptr_t dllBase) {
    size_t funcOff = funcAddr - textBase;
    std::cout << "  Calls from this function:\n";
    for (size_t i = funcOff; i + 5 <= funcOff + funcLen && i + 5 <= textSize; ++i) {
        if (text[i] == 0xE8) {
            int32_t rel = *(int32_t*)(text + i + 1);
            uintptr_t target = textBase + i + 5 + rel;
            uintptr_t targetRva = target - dllBase;
            uintptr_t callRva = (textBase + i) - dllBase;
            // Only show calls within Weixin.dll range
            if (target >= dllBase && target < dllBase + 0xAD2E000) {
                std::cout << "    RVA=0x" << std::hex << callRva << " -> CALL 0x" << targetRva << std::dec << "\n";
            }
        }
    }
}

int main() {
    std::cout << "=== Weixin Revoke Flow Analyzer ===\n\n";

    auto wechat = process::FindWeChatProcess();
    if (wechat.pid == 0) { std::cerr << "Weixin not found.\n"; return 1; }

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, wechat.pid);
    if (!hProc) { std::cerr << "Cannot open process.\n"; return 1; }

    // Find Weixin.dll
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, wechat.pid);
    uintptr_t dllBase = 0;
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{}; me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (_wcsicmp(me.szModule, L"Weixin.dll") == 0) { dllBase = (uintptr_t)me.modBaseAddr; break; }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    if (!dllBase) { std::cerr << "Weixin.dll not found.\n"; CloseHandle(hProc); return 1; }

    uintptr_t textBase = 0; size_t textSize = 0;
    auto [textBuf, textRead] = ReadModuleText(hProc, dllBase, textBase, textSize);
    if (!textBuf) { std::cerr << "Failed to read .text\n"; CloseHandle(hProc); return 1; }

    std::cout << "Weixin.dll base=0x" << std::hex << dllBase << " .text=0x" << textBase << std::dec << "\n";

    // Key RVA candidates from previous scans
    struct Candidate { uintptr_t rva; const char* desc; };
    Candidate candidates[] = {
        { 0x9dbe06,   "Revoke handler #1 (near ShowRevokeMsgEntry)" },
        { 0x21cc5c6,  "Revoke handler #2" },
        { 0x21e13d0,  "Revoke handler #3 (2 xrefs to revokemsg)" },
        { 0x2b23a58,  "MsgType 0x2712 checker #1" },
        { 0x5a15918,  "MsgType 0x2712 checker #2" },
    };

    // Analyze each candidate
    for (auto& c : candidates) {
        uintptr_t funcAddr = dllBase + c.rva;
        size_t funcOff = funcAddr - textBase;
        if (funcOff + 512 > textRead) continue;

        std::cout << "\n========================================\n";
        std::cout << c.desc << " (RVA=0x" << std::hex << c.rva << std::dec << ")\n";

        DumpFunction(textBuf.get() + funcOff, 256, funcAddr, c.desc);
        FindCallsInFunc(textBuf.get(), textRead, textBase, funcAddr, 256, dllBase);
    }

    // Special: for the RVA=0x9dbe06 function, dump MORE to find the revokemsg branch
    std::cout << "\n========================================\n";
    std::cout << "Extended dump of RVA=0x9dbe06 (first 1024 bytes):\n";
    uintptr_t funcAddr = dllBase + 0x9dbe06;
    size_t funcOff = funcAddr - textBase;
    if (funcOff + 1024 <= textRead) {
        DumpFunction(textBuf.get() + funcOff, 1024, funcAddr, "Extended revoke handler #1");
    }

    // Also dump around the LEA that references revokemsg (RVA=0x9dc44e)
    std::cout << "\n========================================\n";
    std::cout << "Bytes around revokemsg LEA (RVA=0x9dc44e):\n";
    uintptr_t leaAddr = dllBase + 0x9dc44e;
    size_t leaOff = leaAddr - textBase;
    if (leaOff >= 64 && leaOff + 128 <= textRead) {
        DumpFunction(textBuf.get() + leaOff - 64, 192, leaAddr - 64, "Around revokemsg LEA");
    }

    // For the 0x21e13d0 function (2 xrefs), also dump extended
    std::cout << "\n========================================\n";
    std::cout << "Extended dump of RVA=0x21e13d0 (first 1024 bytes):\n";
    funcAddr = dllBase + 0x21e13d0;
    funcOff = funcAddr - textBase;
    if (funcOff + 1024 <= textRead) {
        DumpFunction(textBuf.get() + funcOff, 1024, funcAddr, "Extended revoke handler #3");
    }

    CloseHandle(hProc);
    std::cout << "\n=== Analysis Complete ===\n";
    return 0;
}
