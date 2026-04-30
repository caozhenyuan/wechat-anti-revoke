cmake_minimum_required(VERSION 3.20)
project(wechat-anti-revoke LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# MinHook
add_subdirectory(deps/MinHook)

# === Injector ===
add_executable(injector
    src/injector/main.cpp
    src/injector/process_utils.cpp
)
target_include_directories(injector PRIVATE include)

# === Hook DLL ===
add_library(wechat_hook SHARED
    src/hook/dll_main.cpp
    src/hook/revoke_hook.cpp
    src/hook/version_config.cpp
)
target_include_directories(wechat_hook PRIVATE include)
target_link_libraries(wechat_hook PRIVATE minhook)

# === Scanner (memory analysis tool) ===
add_executable(scanner
    src/scanner/main.cpp
    src/scanner/memory_scanner.cpp
)
target_include_directories(scanner PRIVATE include)
