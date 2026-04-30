#include "revoke_hook.h"
#include <iostream>
#include <cstring>

namespace hook {

static bool g_hooksInstalled = false;

struct PatchInfo {
    uintptr_t addr;
    uint8_t  origBytes[16];
    size_t   patchSize;
    bool     active;
};

static PatchInfo g_patches[32] = {};
static int g_patchCount = 0;

static void DebugLog(const char* msg) {
    OutputDebugStringA(msg);
}

static void DebugLogFmt(const char* fmt, ...) {
    char buf[256];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    OutputDebugStringA(buf);
}

static bool WriteMemory(uintptr_t addr, const void* data, size_t size) {
    DWORD oldProtect;
    if (!VirtualProtect((LPVOID)addr, size, PAGE_READWRITE, &oldProtect))
        return false;
    memcpy((void*)addr, data, size);
    VirtualProtect((LPVOID)addr, size, oldProtect, &oldProtect);
    FlushInstructionCache(GetCurrentProcess(), (LPCVOID)addr, size);
    return true;
}

static bool ReadMemory(uintptr_t addr, void* data, size_t size) {
    DWORD oldProtect;
    if (!VirtualProtect((LPVOID)addr, size, PAGE_EXECUTE_READ, &oldProtect))
        return false;
    memcpy(data, (const void*)addr, size);
    VirtualProtect((LPVOID)addr, size, oldProtect, &oldProtect);
    return true;
}

static void AddPatch(uintptr_t addr, const void* origBytes, size_t size) {
    if (g_patchCount >= 32) {
        DebugLog("[Hook] Too many patches!\n");
        return;
    }
    g_patches[g_patchCount].addr = addr;
    g_patches[g_patchCount].patchSize = size;
    memcpy(g_patches[g_patchCount].origBytes, origBytes, size);
    g_patches[g_patchCount].active = true;
    g_patchCount++;
}

bool AutoInstall(uintptr_t dllBase, size_t dllSize) {
    if (g_hooksInstalled) {
        DebugLog("[Hook] Hooks already installed\n");
        return false;
    }

    DebugLog("[Hook] Auto-scanning for 'revokemsg' strings...\n");
    DebugLogFmt("[Hook] DLL range: 0x%llx - 0x%llx\n",
                (unsigned long long)dllBase, (unsigned long long)(dllBase + dllSize));

    const char* target = "revokemsg";
    const size_t targetLen = 9;
    const uint8_t patch[] = {'x', 'X', 'x', 'o', 'k', 'e', 'm', 's', 'g'};

    uintptr_t addr = dllBase;
    uintptr_t endAddr = dllBase + dllSize;
    int patched = 0;

    MEMORY_BASIC_INFORMATION mbi{};
    while (addr < endAddr) {
        if (VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi)) == 0)
            break;

        if (mbi.State == MEM_COMMIT &&
            (mbi.Protect == PAGE_READONLY ||
             mbi.Protect == PAGE_READWRITE ||
             mbi.Protect == PAGE_EXECUTE_READ ||
             mbi.Protect == PAGE_EXECUTE_READWRITE ||
             mbi.Protect == PAGE_WRITECOPY ||
             mbi.Protect == PAGE_EXECUTE_WRITECOPY)) {

            size_t regionSize = mbi.RegionSize;
            const size_t MAX_REGION = 64 * 1024 * 1024;
            for (size_t off = 0; off < regionSize; off += MAX_REGION) {
                size_t chunkSize = (std::min)(MAX_REGION, regionSize - off);
                auto buf = std::make_unique<uint8_t[]>(chunkSize);
                SIZE_T bytesRead = 0;
                if (!ReadProcessMemory(GetCurrentProcess(),
                        (LPCVOID)((uintptr_t)mbi.BaseAddress + off),
                        buf.get(), chunkSize, &bytesRead))
                    continue;

                for (size_t i = 0; i + targetLen <= bytesRead; ++i) {
                    if (memcmp(buf.get() + i, target, targetLen) == 0) {
                        uintptr_t strAddr = (uintptr_t)mbi.BaseAddress + off + i;
                        uint8_t verify[16]{};
                        if (ReadMemory(strAddr, verify, targetLen) &&
                            memcmp(verify, target, targetLen) == 0) {
                            if (WriteMemory(strAddr, patch, targetLen)) {
                                DebugLogFmt("[Hook] Patched 'revokemsg' at RVA=0x%llx\n",
                                            (unsigned long long)(strAddr - dllBase));
                                AddPatch(strAddr, target, targetLen);
                                patched++;
                            }
                        }
                    }
                }
            }
        }

        addr = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
    }

    DebugLogFmt("[Hook] Patched %d 'revokemsg' string(s)\n", patched);

    if (patched > 0) {
        g_hooksInstalled = true;
        return true;
    }

    DebugLog("[Hook] No 'revokemsg' strings found\n");
    return false;
}

void UninstallHooks() {
    if (!g_hooksInstalled) return;

    for (int i = 0; i < g_patchCount; ++i) {
        if (g_patches[i].active) {
            WriteMemory(g_patches[i].addr, g_patches[i].origBytes, g_patches[i].patchSize);
            g_patches[i].active = false;
            DebugLogFmt("[Hook] Restored patch at 0x%llx\n", (unsigned long long)g_patches[i].addr);
        }
    }
    g_patchCount = 0;
    g_hooksInstalled = false;
    DebugLog("[Hook] All patches removed\n");
}

} // namespace hook
