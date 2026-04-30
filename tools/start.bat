@echo off
echo === WeChat Anti-Revoke - Quick Start ===
echo.
echo Step 1: Build the project
echo   tools\build.bat
echo.
echo Step 2: Run scanner to analyze WeChat process
echo   build\out\scanner.exe
echo.
echo Step 3: After finding offsets, update config/offsets.json
echo.
echo Step 4: Inject the hook DLL into WeChat
echo   build\out\injector.exe
echo.
echo Step 5: To eject the DLL
echo   build\out\injector.exe -e
echo.
echo === Reverse Engineering Guide ===
echo.
echo 1. Run scanner.exe to find revoke-related strings in WeChat memory
echo 2. Use x64dbg to attach to WeChat.exe
echo 3. Set breakpoints at addresses found by scanner
echo 4. Send a test message and revoke it
echo 5. When breakpoint hits, trace the call stack
echo 6. Find the function that processes revoke messages
echo 7. Document the RVA (address - base) and WeChat version
echo 8. Add the RVA to config/offsets.json
echo.
echo === Common WeChat Internal Functions ===
echo.
echo - SyncAddMsg:     Receives incoming messages (including revoke)
echo - RevokeMsg:      Processes revoke notifications
echo - GetNickName:    Gets contact display name
echo - SendTextMsg:    Sends text messages
echo.
echo Key strings to search for in memory:
echo   "revokemsg", "SysRevMsg", "revoke", "withdraw"
echo   Chinese: "撤回", "撤回了一条消息"
