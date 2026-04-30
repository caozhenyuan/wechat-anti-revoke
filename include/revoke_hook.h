#pragma once
#include <Windows.h>
#include <cstdint>

namespace hook {

// Auto-scan Weixin.dll memory for "revokemsg" strings and patch them.
// Returns true if at least one string was patched.
bool AutoInstall(uintptr_t dllBase, size_t dllSize);

// Restore all patched strings to original values.
void UninstallHooks();

} // namespace hook
