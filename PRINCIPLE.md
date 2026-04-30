# Weixin Anti-Revoke 原理说明

## 概述

本工具通过 DLL 注入方式，在微信（Weixin）进程内存中修改关键字符串，使撤回消息检测失效，从而保留被撤回的消息。

## 微信撤回机制

微信撤回一条消息的流程大致如下：

1. 用户点击"撤回"，客户端向服务器发送撤回请求
2. 服务器广播撤回通知给会话中的所有成员
3. 客户端收到撤回通知后，在 XML 消息中查找 `<revokemsg>` 标签
4. 如果匹配到 `revokemsg` 字符串，客户端将原始消息替换为"已撤回"提示

核心检测逻辑：微信代码通过字符串匹配（如 `strstr`/`strcmp`）来识别撤回消息类型，关键字就是 `"revokemsg"`。

## 防撤回原理

本工具的思路是：**不修改任何代码逻辑，只篡改字符串常量**。

具体操作：

- 在 Weixin.dll 的内存空间中搜索所有 `"revokemsg"` 字符串
- 将其前 3 个字节改为 `"xXx"`，即 `"revokemsg"` → `"xXxokemsg"`
- 由于字符串长度不变，不会影响内存布局
- 代码执行字符串比较时，`"xXxokemsg" != "revokemsg"`，撤回检测失败
- 原始消息不会被替换，保留在聊天窗口中

### 为什么不修改代码指令

之前尝试过两种代码 patch 方案，均导致微信崩溃：

1. **NOP 条件跳转（JZ/JNZ）**：修改消息类型比较后的分支跳转，导致函数内部状态不一致
2. **NOP CALL 指令**：直接跳过撤回处理函数调用，破坏调用栈平衡

字符串篡改方案的优势：
- 不改变任何代码流程，只影响字符串比较的结果
- 不破坏寄存器、栈、调用约定
- 不会导致崩溃

## 技术架构

### DLL 注入

```
injector.exe                    Weixin.exe
    │                              │
    ├─ FindWeChatProcess() ──────► 找到 Weixin.exe 进程
    ├─ OpenProcess() ────────────► 获取进程句柄
    ├─ VirtualAllocEx() ────────► 在目标进程分配内存
    ├─ WriteProcessMemory() ────► 写入 DLL 路径
    └─ CreateRemoteThread() ────► 调用 LoadLibraryW 加载 DLL
                                   │
                              wechat_hook.dll
                                   │
                                   ├─ FindWeixinDll()      找到 Weixin.dll 基址和大小
                                   ├─ AutoInstall()         扫描并 patch revokemsg 字符串
                                   └─ 托盘图标消息循环      提供右键菜单和卸载功能
```

### 自动扫描

DLL 加载后不需要任何硬编码偏移，而是运行时自动扫描：

1. 获取 Weixin.dll 的基址和大小（通过 `CreateToolhelp32Snapshot`）
2. 使用 `VirtualQuery` 遍历 Weixin.dll 地址空间中所有已提交的可读页面
3. 在每个页面中线性搜索 9 字节模式 `"revokemsg"`（`memcmp`）
4. 对每个匹配项验证内容后，将前 3 字节改为 `"xXx"`
5. 记录原始字节，卸载时恢复

这意味着工具**不依赖特定版本号**，只要微信仍使用 `"revokemsg"` 字符串来标识撤回消息，工具就能正常工作。

### 卸载流程

1. 右键托盘图标 → "Eject DLL"
2. 恢复所有被 patch 的字符串到原始值
3. 移除托盘图标
4. 调用 `FreeLibraryAndExitThread` 卸载 DLL

## 文件结构

```
wechat-anti-revoke/
├── src/
│   ├── hook/
│   │   ├── dll_main.cpp          # DLL 入口、托盘图标、消息循环
│   │   └── revoke_hook.cpp       # 自动扫描和字符串 patch 逻辑
│   ├── injector/
│   │   ├── main.cpp              # 注入/卸载主程序
│   │   └── process_utils.cpp     # 进程查找、模块枚举
│   └── scanner/                  # 逆向分析工具（开发调试用）
│       ├── main.cpp
│       ├── memory_scanner.cpp
│       ├── deep_scanner.cpp
│       ├── xref_scanner.cpp
│       └── flow_analyzer.cpp
├── include/                      # 头文件
├── deps/MinHook/                 # MinHook 库
├── tools/build.bat               # MSVC 构建脚本
└── build/out/                    # 编译输出
    ├── injector.exe
    └── wechat_hook.dll
```

## 局限性

- 仅影响 PC 端，手机端仍显示"已撤回"
- 如果微信更新后改用其他方式检测撤回（如 Unicode 字符串、加密标识等），需要相应调整
- 搜索整个 Weixin.dll 内存空间（约 173MB）需要几秒钟
- 仅用于学习研究，请遵守相关法律法规
