@echo off

:: Setup MSVC environment — auto-detect vcvars64.bat
set "VCVARS="
if defined VS180COMNTOOLS set "VCVARS=%VS180COMNTOOLS%..\..\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if defined VS170COMNTOOLS set "VCVARS=%VS170COMNTOOLS%..\..\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2019\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not defined VCVARS if defined VCVARS_PATH set "VCVARS=%VCVARS_PATH%"
if not defined VCVARS (
    echo Failed to find vcvars64.bat. Please set VS180COMNTOOLS or install Visual Studio.
    exit /b 1
)
call "%VCVARS%"

set PROJECT_ROOT=%~dp0..
set BUILD_DIR=%PROJECT_ROOT%\build
set OUT_DIR=%BUILD_DIR%\out

if not exist "%BUILD_DIR%" mkdir "%BUILD_DIR%"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

set INCLUDES=/I"%PROJECT_ROOT%\include" /I"%PROJECT_ROOT%\deps\MinHook\include"

echo === Building scanner ===
cl.exe /nologo /std:c++17 /EHsc /W3 /utf-8 %INCLUDES% ^
    "%PROJECT_ROOT%\src\scanner\main.cpp" ^
    "%PROJECT_ROOT%\src\scanner\memory_scanner.cpp" ^
    "%PROJECT_ROOT%\src\injector\process_utils.cpp" ^
    /Fe"%OUT_DIR%\scanner.exe" /Fo"%BUILD_DIR%\\" /link Psapi.lib advapi32.lib

echo.
echo === Building xref_scanner ===
cl.exe /nologo /std:c++17 /EHsc /W3 /utf-8 %INCLUDES% ^
    "%PROJECT_ROOT%\src\scanner\xref_scanner.cpp" ^
    "%PROJECT_ROOT%\src\injector\process_utils.cpp" ^
    /Fe"%OUT_DIR%\xref_scanner.exe" /Fo"%BUILD_DIR%\\" /link Psapi.lib advapi32.lib

echo.
echo === Building deep_scanner ===
cl.exe /nologo /std:c++17 /EHsc /W3 /utf-8 %INCLUDES% ^
    "%PROJECT_ROOT%\src\scanner\deep_scanner.cpp" ^
    "%PROJECT_ROOT%\src\injector\process_utils.cpp" ^
    /Fe"%OUT_DIR%\deep_scanner.exe" /Fo"%BUILD_DIR%\\" /link Psapi.lib advapi32.lib

echo.
echo === Building flow_analyzer ===
cl.exe /nologo /std:c++17 /EHsc /W3 /utf-8 %INCLUDES% ^
    "%PROJECT_ROOT%\src\scanner\flow_analyzer.cpp" ^
    "%PROJECT_ROOT%\src\injector\process_utils.cpp" ^
    /Fe"%OUT_DIR%\flow_analyzer.exe" /Fo"%BUILD_DIR%\\" /link Psapi.lib advapi32.lib

echo.
echo === Building injector ===
cl.exe /nologo /std:c++17 /EHsc /W3 /utf-8 %INCLUDES% ^
    "%PROJECT_ROOT%\src\injector\main.cpp" ^
    "%PROJECT_ROOT%\src\injector\process_utils.cpp" ^
    /Fe"%OUT_DIR%\injector.exe" /Fo"%BUILD_DIR%\\" /link Psapi.lib advapi32.lib

echo.
echo === Building wechat_hook.dll ===

:: Compile MinHook C sources (use /TC for C compilation)
cl.exe /nologo /TC /W3 /c ^
    /I"%PROJECT_ROOT%\deps\MinHook\include" ^
    /I"%PROJECT_ROOT%\deps\MinHook\src\hde" ^
    "%PROJECT_ROOT%\deps\MinHook\src\buffer.c" ^
    "%PROJECT_ROOT%\deps\MinHook\src\hook.c" ^
    "%PROJECT_ROOT%\deps\MinHook\src\trampoline.c" ^
    "%PROJECT_ROOT%\deps\MinHook\src\hde\hde64.c" ^
    /Fo"%BUILD_DIR%\\"

:: Compile hook DLL C++ sources
cl.exe /nologo /std:c++17 /EHsc /W3 /utf-8 /c %INCLUDES% ^
    "%PROJECT_ROOT%\src\hook\dll_main.cpp" ^
    "%PROJECT_ROOT%\src\hook\revoke_hook.cpp" ^
    /Fo"%BUILD_DIR%\\"

:: Link DLL
link.exe /nologo /DLL /OUT:"%OUT_DIR%\wechat_hook.dll" ^
    "%BUILD_DIR%\dll_main.obj" ^
    "%BUILD_DIR%\revoke_hook.obj" ^
    "%BUILD_DIR%\buffer.obj" ^
    "%BUILD_DIR%\hook.obj" ^
    "%BUILD_DIR%\trampoline.obj" ^
    "%BUILD_DIR%\hde64.obj" ^
    Psapi.lib advapi32.lib version.lib Shell32.lib User32.lib Gdi32.lib

echo.
if exist "%OUT_DIR%\scanner.exe" if exist "%OUT_DIR%\injector.exe" if exist "%OUT_DIR%\wechat_hook.dll" (
    echo === Build successful ===
    dir /b "%OUT_DIR%"
) else (
    echo === Build FAILED ===
)

endlocal
