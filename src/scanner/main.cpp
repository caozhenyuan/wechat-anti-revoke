#include "memory_scanner.h"
#include "process_utils.h"
#include <iostream>
#include <string>
#include <vector>

static void PrintResults(const std::vector<scanner::ScanResult>& results) {
    std::cout << "Found " << results.size() << " result(s)\n\n";
    for (auto& r : results) {
        std::cout << "  0x" << std::hex << r.address << std::dec
                  << "  " << r.description << "\n"
                  << "    Context: " << r.context << "\n\n";
    }
}

int main(int argc, char* argv[]) {
    std::cout << "=== WeChat Memory Scanner ===\n\n";

    auto wechat = process::FindWeChatProcess();
    if (wechat.pid == 0) {
        std::cerr << "Weixin.exe not found. Please start WeChat first.\n";
        return 1;
    }

    std::wcout << L"Found Weixin: PID=" << wechat.pid
               << L" Base=0x" << std::hex << wechat.base_addr
               << L" Size=0x" << wechat.image_size << std::dec << L"\n\n";

    // 1. Dump module info
    std::cout << "--- Module Info ---\n";
    scanner::DumpModuleInfo(wechat.pid, L"Weixin.exe");

    // 2. Search for revoke-related strings
    std::cout << "\n--- Scanning for Revoke Strings ---\n";
    std::vector<std::string> keywords = {
        "revokemsg",
        "RevokeMsg",
        "SysRevMsg",
        "revokemsg_xml",  // XML template key
    };

    auto results = scanner::ScanForStrings(wechat.pid, keywords);
    PrintResults(results);

    if (results.empty()) {
        std::cout << "No string matches found. Weixin may use obfuscated strings.\n";
        std::cout << "Try scanning with broader keywords or use x64dbg for manual analysis.\n";
    }

    // 3. Known pattern scan for common Weixin versions
    std::cout << "\n--- Pattern Scan (known signatures) ---\n";
    // These patterns are examples — real ones come from RE of your specific version
    // Typical revoke function pattern: look for call near "revokemsg" string reference
    std::vector<std::pair<std::string, std::string>> patterns = {
        {"SyncAddMsg prologue (example)", "55 8B EC 83 EC ?? 53 56 57"},
        {"Revoke check (example)",        "E8 ?? ?? ?? ?? 85 C0 74 ?? 8B"},
    };

    for (auto& [desc, pattern] : patterns) {
        std::cout << "Scanning: " << desc << "\n";
        auto patResults = scanner::PatternScanModule(wechat.pid, L"Weixin.exe", pattern);
        if (patResults.empty())
            std::cout << "  No matches\n";
        else
            PrintResults(patResults);
    }

    std::cout << "\n=== Scan Complete ===\n";
    std::cout << "Next step: Use x64dbg to set breakpoints at found addresses\n";
    std::cout << "and trace the revoke message handling function.\n";

    return 0;
}
