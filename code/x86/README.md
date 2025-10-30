# binaryrewrite-x86

> 一个基于ELF的32位x86静态二进制插桩工具  
> 支持直接在编译好的可执行文件中插入自定义机器码（Payload），实现函数级跳转与代码注入。

---

## 项目简介

`binaryrewrite-x86`是一个面向**Linux ELF 32-bit**可执行文件的二进制静态插桩工具。  
它通过分析 ELF 文件结构与反汇编目标指令，在指定地址处注入一段跳转逻辑，将执行流重定向到用户提供的**Payload 代码**，并在Payload执行后恢复现场继续执行原程序。

该工具无需源码即可完成插桩操作，非常适用于闭源二进制测试、并发验证、动态行为追踪和安全分析。

---

## 架构与依赖

| 模块 | 功能 |
|------|------|
| ELF解析 | 读取 ELF 头与程序段表，定位可执行段 |
|Hook定位 | 根据用户输入虚拟地址查找对应文件偏移 |
| 反汇编 | 确定需要覆盖的指令长度，识别跳转类型 |
| Payload构建 | 组合保存现场、用户代码、恢复现场与跳回逻辑 |
| 段扩展 | 更新最后一个可执行 LOAD 段的大小 |
| 文件重写 | 将 Payload 写入文件末尾，修改 Phdr 并保存 |

**依赖库：**
- `libcapstone-dev`
- 标准 C 库 (`stdio.h`, `stdlib.h`, `elf.h`, `string.h`, `unistd.h`)

---

## 使用方法

### 编译

```bash
gcc binaryrewrite-x86.c -o binaryrewrite-x86 -lcapstone
```

### 运行

```bash
./binaryrewrite-x86 <目标ELF文件> <Hook虚拟地址> <Payload二进制文件>
```

**示例：**

```bash
./binaryrewrite-x86 test 0x08048415 my_code.bin
```

该命令将在`test`可执行文件中地址`0x08048415`处插入跳转逻辑，执行`my_code.bin`中的代码。

程序运行后会输出类似信息：

```
Loaded instrumentation code: 24 bytes from my_code.bin
Hook address: 0x08048415
Hook virtual address: 0x08048415
Payload virtual address: 0x08049000
Trampoline injected successfully!
```

---

## 输出文件结构

执行成功后，工具会：

1. 生成原文件的备份：`<filename>.bak`
2. 修改目标 ELF：
   - 在文件尾部追加Payload代码
   - 更新最后一个可执行段的`p_filesz`和`p_memsz`
   - 在指定地址写入trampoline跳转指令

---

## 注意事项

- 仅支持 **32位ELF可执行文件（ELFCLASS32）**。
- 目标地址(`hook_address`)必须位于可执行段内。
- 用户提供的Payload必须是**原生机器码（裸二进制）**。
- 插桩时建议在虚拟机或调试环境中操作，以避免破坏系统可执行文件。
---

## 实验环境

- Ubuntu 22.04.4 LTS (x86)
- GCC 11.4.0
- Capstone v4.0.2
