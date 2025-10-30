# binaryrewrite-arm32-thumb

> 一个基于ELF的32位ARM静态二进制插桩工具  
> 支持在编译好的可执行文件中插入自定义机器码（Payload），实现函数级跳转与代码注入，为 humb/Thumb-2指令集和Arm指令集各设计了一种方案。

---

## 项目简介

`binaryrewrite-arm32-thumb` 是一个面向**Linux ELF 32-bit (ARM, Thumb)**的二进制静态插桩工具。  
工具通过解析ELF文件结构、定位可执行段与插桩点，并使用**Capstone**（反汇编）与**Keystone**（重新汇编）进行指令分析与生成，完成在指定虚拟地址处注入trampoline并将执行流重定向到文件末尾的Payload。Payload执行后会恢复寄存器并跳回原程序流。

Thumb代码工具针对Thumb与Thumb-2指令集做了特殊处理（例如保持Thumb状态位、使用Thumb指令编码生成trampoline、保存/恢复寄存器使用STM/LDM指令序列），并对常见的相对分支（B/BL/条件分支）提供了重定位支持。

Arm代码工具针对Arm指令集做处理，使用Arm指令编码生成trampoline、保存/恢复寄存器，对常见的相对分支提供重定位支持。

---

## 关键特性

- 支持**ARM 32-bit**指令集的静态插桩  
- 使用**Capstone**做反汇编，**Keystone**做汇编（重写分支、生成trampoline）  
- 自动寻找最后一个可执行 LOAD 段并将 Payload 写入段末，同时更新`p_filesz`/`p_memsz` 
- 在Payload中自动插入寄存器保存/恢复序列（`stmdb sp!, {r0-r12, lr}`/`ldmia sp!, {r0-r12, lr}`）  
- 对简单的相对分支（B/BL/条件Bx）进行重定位并重新汇编为新位置的等效分支  
- 处理Thumb/Arm指令对齐与Thumb/Arm状态（地址最低位为1的惯例在使用时注意）

---

## 架构与依赖

| 模块 | 功能 |
|------|------|
| ELF解析 | 读取ELF头与程序段表，定位可执行段 |
| Hook定位 | 根据用户输入虚拟地址查找对应文件偏移 |
| Capstone | 反汇编hook位置处的若干字节，识别指令边界 |
| Keystone | 在payload/trampoline处生成指令编码 |
| Payload构建 | 生成prologue（寄存器保存）、插入用户代码、恢复、搬运被覆盖指令并重定位相对分支、跳回原位 |
| 段扩展 | 将Payload写入段末并更新 Phdr |

**依赖库：**
- `libcapstone-dev`
- `libkeystone-dev`
- 标准 C 头文件 (`stdio.h`, `stdlib.h`, `elf.h`, `string.h`, `unistd.h`, `stdint.h`)

---

## 编译

```bash
gcc binaryrewrite-thumb-arm32.c -o binaryrewrite-arm32-thumb -lcapstone -lkeystone
gcc binaryrewrite-arm-arm32.c -o binaryrewrite-arm32-arm -lcapstone -lkeystone
```

> 如果交叉编译以在x86主机上生成运行于ARM的二进制，请确保使用合适的交叉编译器和链接到目标平台可用的Capstone/Keystone库（或在ARM目标机上直接编译运行）。

---

## 运行方式

```bash
./binaryrewrite-arm32-thumb <目标ELF文件> <Hook虚拟地址> <Payload二进制文件>
./binaryrewrite-arm32-arm <目标ELF文件> <Hook虚拟地址> <Payload二进制文件>
```

**示例：**

```bash
./binaryrewrite-arm32-thumb test_arm 0x0010340 my_code.bin
./binaryrewrite-arm32-arm test_arm 0x0010340 my_code.bin
```
**注意：**
请在确定Hook虚拟地址处的指令架构类型（Thumb/Arm）后再调用相对应的插桩程序。

运行后示例输出：

```
Loaded instrumentation code: 48 bytes from my_code.bin
Hook address: 0x0010340
Injected payload at 0x00120000, trampoline at 0x0010340, covered 4 bytes
Instrumentation code size: 48 bytes
NOTE: This implementation handles branch relocation for simple B/BL instructions.
      For LDR (literal) and other PC-relative data accesses you may need
      to migrate literal pools or rewrite those instructions explicitly.
```

## 注意事项与已知限制

- **Literal pool（文字池）与PC相对加载（LDR literal）**：当前实现对这类指令没有完全迁移处理。若原指令使用PC相对读取常量或数据（例如 `LDR rX, [PC, #imm]`），搬运到新的payload地址后可能会失效。需要迁移文字池或对相关指令进行重写（工具中有提示需手动处理）。  
- **Thumb 状态位**：调用/跳转到Thumb指令地址时需确保最低位设置为 `1`（表示Thumb状态）。工具在生成跳转指令时使用Keystone以正确编码Thumb指令，但在外部传入地址时请注意约定。  
- **覆盖长度**：工具默认覆盖 4 字节（`HOOK_SIZE = 4`），实际覆盖长度由被覆盖指令的总字节长度决定（会确保完整覆盖指令边界）。对于某些位置可能需要更大覆盖长度以容纳完整的 trampoline 编码。  
- **指令边界**：Capstone用于识别指令边界，但在某些混合/异常二进制中可能出现误判，需要人工确认反汇编结果。  
- **权限与对齐**：写入段末时，工具会简单地将 Payload 追加到最后一个可执行段的文件末尾，并增加 `p_filesz`/`p_memsz`。对于严格对齐或内存映射/加载优化场景，可能需要更精细的段表/页对齐处理。  
- **运行环境**：建议在测试环境或虚拟机中验证修改后的二进制，避免在生产系统直接替换关键可执行文件。

---

## 实验环境

建议的实验环境：

- ARM目标机（或QEMU ARM用户态 / 全系统模拟）  
- GCC for ARM（或交叉编译工具链）  
- Capstone v4+、Keystone v0.9+（或更高）


## 安全提示

- 在修改二进制前务必备份，工具会自动产生 `.bak` 文件作为备份。  
- 对关键系统二进制请在隔离环境中进行测试。  
- 插桩可能影响程序稳定性，尤其当 Payload 修改堆栈/全局状态或与异常处理/信号交互时。

---

