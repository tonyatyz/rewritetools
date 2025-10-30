# BinaryRewriter

> 一个基于ELF的64位x64静态二进制插桩工具 
> 在无法获得源代码或中间表示（IR）的场景下，对ELF二进制进行静态插桩、并发触发与监控。

---

## 目录

- [简介](#简介)
- [功能特性](#功能特性)
- [使用方法](#使用方法)
  - [命令行示例](#命令行示例)
  - [JSON 配置示例](#json-配置示例)
- [错误码](#错误码)
- [实验环境](#实验环境)
- [工程细节](#工程细节)

---

## 简介

**BinaryRewriter** 是一个用于工业级复杂系统的静态二进制重写工具，目标是为并发缺陷（如竞态、死锁等）测试提供支撑能力，适用于无法获得源代码或难以适配源代码/IR 的场景。工具实现了两类重写技术路线的其中一条：基于跳转（Detour-based）的静态重写。

主要特点包括多架构支持（x86、x64、ARM32、AArch64）、符号表解析定位、在 ELF 中安全创建可执行段、插入 Payload 并通过 jumper 恢复原程序流，以及可配置的寄存器现场保护。

---

## 功能特性

- 静态二进制插桩（无需源码/`IR`）
- 支持在函数**调用前**或**调用后**插入`Payload`
- 自动读取并解析`.symtab`定位目标函数
- 在`ELF`中创建新的`.load`段以存储`Payload`（自动更新`Phdr/Shdr`）
- 支持寄存器现场保护与用户自定义不保存寄存器列表
- `CLI`与`JSON`配置文件双接口

## 使用方法

### 编译

```bash
make
```

### 先决条件

- 目标为ELF可执行文件（Linux平台）
- 所需Payload为二进制代码片段（应考虑调用约定与系统调用语义）
- 推荐在受控测试环境（虚拟机或沙箱）中运行

### 命令行示例

```bash
./binary_rewriter <目标二进制文件> [选项]
```

**常用选项**

| 参数 | 含义 |
|------|------|
| `-f, --function <函数名>` | 指定目标函数名称 |
| `-p, --payload <文件路径>` | 指定 Payload 二进制文件 |
| `-t, --type <before\|after>` | 指定插入类型（调用前 / 调用后） |
| `-r, --register <寄存器>` | 指定无需保护的寄存器（可多个） |
| `-o, --output <文件路径>` | 指定重写后的输出文件 |
| `-c, --config <config.json>` | 使用 JSON 配置文件 |

**示例**

```bash
./binary_rewriter toy.elf -f target_func -p smile.bin -t before -r '' -o toy_patched.elf
```

### JSON 配置示例

保存为 `config.json`：

```json
{
  "target_binary": "toy.elf",
  "function_name": "target_func",
  "payload_file": "smile.bin",
  "insert_type": "before",
  "register_no_preserve": ["rax", "rbx"],
  "output_file": "toy_patched.elf"
}
```

运行：

```bash
./binary_rewriter -c config.json
```

---

## 错误码

工具使用统一错误码以便自动化调用与诊断：

| 错误码 | 含义 |
|--------|------|
| `0`    | 成功 |
| `1`    | 文件未找到 |
| `2`    | 符号未找到 |
| `3`    | 无效 ELF 文件 |
| `4`    | 不支持的架构 |
| `5`    | 内存分配失败 |
| `6`    | 插入空间创建失败 |
| `7`    | 插入点替换失败 |
| `8`    | Payload 写入失败 |

## 实验环境：

- Ubuntu 22.04.4 LTS (x86-64)  
- GCC 11.4.0 / GLIBC 2.35    
**依赖库：**
- `libcapstone-dev`
---

## 工程细节

- 实现语言：C  
- 支持格式：ELF (Linux)  
- 支持架构：x64 
- 输入：目标 ELF 文件、Payload 文件、配置文件  
- 输出：插桩后的 ELF 可执行文件  

