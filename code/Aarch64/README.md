# binaryrewrite-aarch64

> 基于 ELF 的 AArch64 (ARM64) 静态二进制插桩工具  
> 支持在编译好的可执行文件中追加 Payload，并在指定虚拟地址插入 trampoline，将执行流重定向到 Payload，执行完成后跳回原程序流。

---

## 项目简介

`binaryrewrite-aarch64` 是一个面向 **Linux ELF 64-bit (AArch64/ARM64)** 的静态二进制插桩工具。  
工具通过解析 ELF 文件、定位可执行段与插桩点，使用 **Capstone** 做反汇编并利用 **Keystone**／手工编码生成 ARM64 指令序列，完成在目标地址插入 trampoline 并将执行流重定向到追加在段末的 Payload。Payload 中包含寄存器保存/恢复、用户插桩代码、搬运被覆盖指令的重定位逻辑以及跳回原位的跳转。

该工具实现了对常见相对分支（B/BL/CBZ/CBNZ/TBZ/TBNZ 等）的识别与基本重定位处理，自动对段末地址进行 4 字节对齐，并更新最后一个可执行 LOAD 段的 `p_filesz`/`p_memsz`。

---

## 关键特性

- 支持 **AArch64 (ARM64)** ELF 二进制的静态插桩  
- 使用 **Capstone**（反汇编）识别被覆盖指令并判断是否为相对跳转  
- 使用 **Keystone**（可选）或直接编码生成保存/恢复序列与跳转指令  
- 自动追加 Payload 到最后一个可执行 LOAD 段，并更新段表  
- 对 B/BL 等相对跳转实现重定位处理（简单的 imm26 重写）  
- 生成 trampoline（B 指令）并以 NOP 填充覆盖区

---

## 依赖

- libcapstone-dev（Capstone）
- libkeystone-dev（Keystone）
- 标准 C 头：`stdio.h`, `stdlib.h`, `string.h`, `elf.h`, `unistd.h`, `stdint.h`

---

## 编译

在目标（或交叉）环境中编译：

```bash
gcc binaryrewrite-aarch64.c -o binaryrewrite-aarch64 -lcapstone -lkeystone
```

如果在 x86 主机上交叉编译，请确保 Capstone/Keystone 库可供交叉链接或在 AArch64 目标机上直接编译运行。

---

## 使用方法

```bash
./binaryrewrite-aarch64 <目标ELF文件> <Hook虚拟地址> <Payload二进制文件>
```

示例：

```bash
./binaryrewrite-aarch64 test_aarch64 0x400580 my_code.bin
```

示例输出（运行时）：

```
Loaded instrumentation code: 64 bytes from my_code.bin
Hook address: 0x400580
save_size: 112
restore_size: 112
patched_len: 20
Trampoline injected successfully!
Hook address: 0x400580
Payload address: 0x401000
Instrumentation code size: 64 bytes
```

## 注意事项与已知限制

- **仅支持 64-bit ELF（ELFCLASS64）AArch64 可执行文件**。  
- **PC 相对数据访问（literal pools）**：如果被搬移的指令依赖于文字池或 PC 相对地址（例如加载常量/字符串），搬移后可能失效。建议手工检查并在必要时迁移文字池或改写相关指令。  
- **分支范围限制**：B/BL 指令使用 26-bit immediate（imm26）编码，有范围限制。工具会在可行范围内直接修改 imm26；超出范围时采用加载常量到寄存器并 `br` 的绝对跳转序列。  
- **对齐**：Payload 写入点会对齐到 4 字节（ARM64 指令大小为 4 字节），但在某些场景下还需考虑页对齐/内存保护。  
- **保存/恢复开销**：默认保存大量寄存器（工具示例使用了多对 stp/ldp 指令），会增加 payload 大小并影响性能——可按需裁剪寄存器集合。  
- **Capstone/Keystone 版本兼容性**：请使用较新的 Capstone/Keystone（建议 Capstone >= 4.0，Keystone >= 0.9）以获得更好兼容性。  
- **在修改系统关键二进制前务必备份并在沙箱/虚拟机中测试**。

---

## 实验环境

- 在 QEMU AArch64 或真实 AArch64 机器上进行测试。 

---

## 输出说明

- 生成 `<filename>.bak` 备份。  
- 修改原 ELF：在文件末尾追加 payload 并更新最后可执行 LOAD 段的 `p_filesz` / `p_memsz`。  
- 插桩点处写入 trampoline（B 指令），覆盖原始指令区域（并以 NOP 填充剩余字节）。

