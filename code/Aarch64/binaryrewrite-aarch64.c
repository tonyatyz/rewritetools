// ARM64 version
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <elf.h>
#include <unistd.h>
#include <capstone/capstone.h>
#include <keystone/keystone.h>

// 从文件读取插桩代码
unsigned char *read_instrumentation_code(const char *filename, size_t *code_size) {
    FILE *f = fopen(filename, "rb");
    if (!f) {
        perror("fopen instrumentation code");
        return NULL;
    }
    
    fseek(f, 0, SEEK_END);
    *code_size = ftell(f);
    fseek(f, 0, SEEK_SET);
    
    unsigned char *code = malloc(*code_size);
    if (!code) {
        perror("malloc");
        fclose(f);
        return NULL;
    }
    
    if (fread(code, 1, *code_size, f) != *code_size) {
        perror("fread");
        free(code);
        fclose(f);
        return NULL;
    }
    
    fclose(f);
    return code;
}

#define JMP_SIZE 4  // ARM64 相对跳转需要4字节
#define MAX_ORIG_BYTES 32
#define MAX_PATCHED_BYTES 128

// 判断是否为相对跳转/调用指令
int is_rel_jump(const cs_insn *insn) {
    if (!insn->detail) return 0;
    
    // ARM64 相对跳转指令
    switch (insn->id) {
        case ARM64_INS_B:
        case ARM64_INS_BL:
        case ARM64_INS_CBZ:
        case ARM64_INS_CBNZ:
        case ARM64_INS_TBZ:
        case ARM64_INS_TBNZ:
            return 1;
        default:
            break;
    }
    
    return 0;
}

// 获取指令的立即数偏移（对于相对跳转）
int64_t get_branch_offset(const cs_insn *insn) {
    if (!insn->detail || insn->detail->arm64.op_count == 0)
        return 0;
    
    cs_arm64_op *op = &insn->detail->arm64.operands[0];
    if (op->type == ARM64_OP_IMM) {
        return op->imm - insn->address;
    }
    
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <executable> <hook_address> <instrumentation_code_file>\n", argv[0]);
        fprintf(stderr, "Example: %s test 0x400580 my_code.bin\n", argv[0]);
        return 1;
    }

    // 解析hook地址
    unsigned long hook_addr = strtoul(argv[2], NULL, 0);
    if (hook_addr == 0) {
        fprintf(stderr, "Invalid hook address: %s\n", argv[2]);
        return 1;
    }

    // 读取插桩代码文件
    size_t instrument_code_size;
    unsigned char *instrument_code = read_instrumentation_code(argv[3], &instrument_code_size);
    if (!instrument_code) {
        fprintf(stderr, "Failed to read instrumentation code from %s\n", argv[3]);
        return 1;
    }

    printf("Loaded instrumentation code: %zu bytes from %s\n", instrument_code_size, argv[3]);
    printf("Hook address: 0x%lx\n", hook_addr);

    // 备份
    char backup_cmd[256];
    snprintf(backup_cmd, sizeof(backup_cmd), "cp %s %s.bak", argv[1], argv[1]);
    system(backup_cmd);

    FILE *f = fopen(argv[1], "r+");
    if (!f) { perror("fopen"); free(instrument_code); return 1; }

    Elf64_Ehdr ehdr;
    fread(&ehdr, sizeof(ehdr), 1, f);
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        fprintf(stderr, "Not a 64-bit ELF file\n");
        fclose(f); free(instrument_code); return 1;
    }

    // 读取程序头
    fseek(f, ehdr.e_phoff, SEEK_SET);
    Elf64_Phdr *phdr = malloc(ehdr.e_phentsize * ehdr.e_phnum);
    fread(phdr, ehdr.e_phentsize, ehdr.e_phnum, f);

    // 找到最后一个可执行LOAD段
    Elf64_Phdr *last_exec_load = NULL;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            if (!last_exec_load || phdr[i].p_vaddr > last_exec_load->p_vaddr)
                last_exec_load = &phdr[i];
        }
    }
    if (!last_exec_load) { 
        fprintf(stderr, "No exec segment\n"); 
        free(phdr); free(instrument_code); fclose(f); return 1; 
    }

    // payload插入点
    unsigned long payload_offset = last_exec_load->p_offset + last_exec_load->p_filesz;
    unsigned long payload_vaddr  = last_exec_load->p_vaddr + last_exec_load->p_filesz;

    // 对齐到4字节
    if (payload_offset % 4 != 0) {
        payload_offset += 4 - (payload_offset % 4);
        payload_vaddr  += 4 - (payload_vaddr % 4);
    }

    // 找到hook_addr所在段及其文件偏移
    unsigned long hook_offset = 0;
    int found = 0;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            unsigned long seg_start = phdr[i].p_vaddr;
            unsigned long seg_end = phdr[i].p_vaddr + phdr[i].p_filesz;
            if (hook_addr >= seg_start && hook_addr < seg_end) {
                hook_offset = phdr[i].p_offset + (hook_addr - seg_start);
                found = 1;
                break;
            }
        }
    }
    if (!found) {
        fprintf(stderr, "Hook address 0x%lx not in executable segment\n", hook_addr);
        free(phdr); free(instrument_code); fclose(f); return 1;
    }

    // 读取hook_addr处MAX_ORIG_BYTES字节
    unsigned char orig_bytes[MAX_ORIG_BYTES];
    fseek(f, hook_offset, SEEK_SET);
    fread(orig_bytes, 1, MAX_ORIG_BYTES, f);

    // 用capstone反汇编，累计长度>=JMP_SIZE字节
    csh handle;
    cs_insn *insn;
    size_t count;
    if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) != CS_ERR_OK) {
        fprintf(stderr, "Failed to init capstone\n");
        free(phdr); free(instrument_code); fclose(f); return 1;
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    count = cs_disasm(handle, orig_bytes, MAX_ORIG_BYTES, hook_addr, 0, &insn);
    if (count == 0) {
        fprintf(stderr, "Disasm failed\n");
        cs_close(&handle); free(phdr); free(instrument_code); fclose(f); return 1;
    }

    // 生成payload
    size_t payload_buffer_size = MAX_PATCHED_BYTES + instrument_code_size + 1024; // 增加缓冲区大小
    unsigned char *payload = malloc(payload_buffer_size);
    if (!payload) {
        perror("malloc payload");
        cs_free(insn, count); cs_close(&handle); free(phdr); free(instrument_code); fclose(f); return 1;
    }
    
    size_t pos = 0;
    
    // 保存现场 (ARM64需要保存寄存器)
    // 使用Keystone生成保存/恢复指令序列
    ks_engine *ks;
    ks_err err = ks_open(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN, &ks);
    if (err != KS_ERR_OK) {
        fprintf(stderr, "Failed to init Keystone: %s\n", ks_strerror(err));
        cs_free(insn, count); cs_close(&handle); free(phdr); free(instrument_code); fclose(f); return 1;
    }

    // 构建保存寄存器的汇编文本
    const char *save_template =
    "stp x29, x30, [sp, #-16]!\n"
    "stp x0, x1, [sp, #-16]!\n"
    "stp x2, x3, [sp, #-16]!\n"
    "stp x4, x5, [sp, #-16]!\n"
    "stp x6, x7, [sp, #-16]!\n"
    "stp x8, x9, [sp, #-16]!\n"
    "stp x10, x11, [sp, #-16]!\n"
    "stp x12, x13, [sp, #-16]!\n"
    "stp x14, x15, [sp, #-16]!\n"
    "stp x16, x17, [sp, #-16]!\n"
    "stp x18, x19, [sp, #-16]!\n"
    "stp x20, x21, [sp, #-16]!\n"
    "stp x22, x23, [sp, #-16]!\n"
    "stp x24, x25, [sp, #-16]!\n"
    "stp x26, x27, [sp, #-16]!\n"
    "stp x28, x29, [sp, #-16]!\n";

    unsigned char *save_encoding = NULL;
    size_t save_size = 0;
    unsigned int save_count = 0;
    err = ks_asm(ks, save_template, 0, &save_encoding, &save_size, &save_count);
    if (err != KS_ERR_OK) {
        fprintf(stderr, "Keystone asm failed (save): %s\n", ks_strerror(err));
        ks_close(ks);
        cs_free(insn, count); cs_close(&handle); free(phdr); free(instrument_code); free(payload); fclose(f); return 1;
    }

    fprintf(stderr, "save_size: %zu\n", save_size);
    // 将保存编码拷贝到payload
    memcpy(payload + pos, save_encoding, save_size);
    pos += save_size;
    ks_free(save_encoding);

    // 用户提供的插桩代码
    size_t instrument_pos = pos;
    memcpy(payload + pos, instrument_code, instrument_code_size);
    pos += instrument_code_size;

    // 恢复现场
    const char *restore_template =
    "ldp x28, x29, [sp], #16\n"
    "ldp x26, x27, [sp], #16\n"
    "ldp x24, x25, [sp], #16\n"
    "ldp x22, x23, [sp], #16\n"
    "ldp x20, x21, [sp], #16\n"
    "ldp x18, x19, [sp], #16\n"
    "ldp x16, x17, [sp], #16\n"
    "ldp x14, x15, [sp], #16\n"
    "ldp x12, x13, [sp], #16\n"
    "ldp x10, x11, [sp], #16\n"
    "ldp x8, x9, [sp], #16\n"
    "ldp x6, x7, [sp], #16\n"
    "ldp x4, x5, [sp], #16\n"
    "ldp x2, x3, [sp], #16\n"
    "ldp x0, x1, [sp], #16\n"
    "ldp x29, x30, [sp], #16\n";

    unsigned char *restore_encoding = NULL;
    size_t restore_size = 0;
    unsigned int restore_count = 0;
    err = ks_asm(ks, restore_template, 0, &restore_encoding, &restore_size, &restore_count);
    if (err != KS_ERR_OK) {
        fprintf(stderr, "Keystone asm failed (restore): %s\n", ks_strerror(err));
        ks_close(ks);
        free(phdr); free(instrument_code); free(payload); fclose(f); return 1;
    }

    fprintf(stderr, "restore_size: %zu\n", restore_size);
    // 将恢复编码拷贝到payload
    memcpy(payload + pos, restore_encoding, restore_size);
    pos += restore_size;
    ks_free(restore_encoding);

    // 关闭keystone
    ks_close(ks);

    // 生成patched code
    unsigned char patched_code[MAX_PATCHED_BYTES];
    size_t patched_len = 0;
    size_t orig_covered = 0;
    
    for (size_t i = 0; i < count && orig_covered < JMP_SIZE; i++) {
        size_t ilen = insn[i].size;
        
        // 检查是否为相对跳转/调用
        if (is_rel_jump(&insn[i])) {
            int64_t orig_offset = get_branch_offset(&insn[i]);
            uint64_t orig_target = insn[i].address + orig_offset;
            
            // 重新计算相对偏移到新位置
            int64_t new_offset = orig_target - (payload_vaddr + pos + patched_len + ilen);
            
            // 根据指令类型处理不同的重定位方式
            switch (insn[i].id) {
                case ARM64_INS_B:
                case ARM64_INS_BL:
                    // B/BL 指令：imm26 字段
                    if (ilen == 4) {
                        uint32_t instr;
                        memcpy(&instr, insn[i].bytes, 4);
                        
                        // 清除原来的imm26
                        instr &= 0xFC000000;
                        
                        // 设置新的imm26（需要检查范围）
                        int32_t imm26 = (new_offset >> 2) & 0x03FFFFFF;
                        instr |= (imm26 & 0x03FFFFFF);
                        
                        memcpy(patched_code + patched_len, &instr, 4);
                        patched_len += 4;
                    } else {
                        memcpy(patched_code + patched_len, insn[i].bytes, ilen);
                        patched_len += ilen;
                    }
                    break;
                    
                default:
                    // 其他跳转指令暂时直接复制
                    memcpy(patched_code + patched_len, insn[i].bytes, ilen);
                    patched_len += ilen;
                    break;
            }
        } else {
            memcpy(patched_code + patched_len, insn[i].bytes, ilen);
            patched_len += ilen;
        }      
        orig_covered += ilen;
    }
    
    cs_free(insn, count);
    cs_close(&handle);

    // 被覆盖指令
    memcpy(payload + pos, patched_code, patched_len);
    pos += patched_len;
    fprintf(stderr, "count: %ld \n", count);
    fprintf(stderr, "patched_len: %zu \n", patched_len);
    fprintf(stderr, "patched_code: ");
    for (size_t i = 0; i < patched_len; i++) {
        fprintf(stderr, "%02x ", patched_code[i]);
    }
    fprintf(stderr, "\n");
    
    // br回hook_addr+orig_covered
    uint64_t return_addr = hook_addr + orig_covered;
    uint64_t current_addr = payload_vaddr + pos;
    int64_t offset = return_addr - current_addr;
    
    // 使用B指令跳转回去
    if (offset >= -0x8000000 && offset <= 0x7FFFFFF) {
        // 在B指令范围内
        uint32_t b_instr = 0x14000000; // B指令opcode
        int32_t imm26 = (offset >> 2) & 0x03FFFFFF;
        b_instr |= imm26;
        
        memcpy(payload + pos, &b_instr, 4);
        pos += 4;
    } else {
        // 超出范围，使用绝对跳转
        // mov x16, return_addr; br x16
        uint32_t mov_instr1 = 0xD2800000 | (((return_addr >> 0) & 0xFFFF) << 5) | 16;
        uint32_t mov_instr2 = 0xF2A00000 | (((return_addr >> 16) & 0xFFFF) << 5) | 16;
        uint32_t mov_instr3 = 0xF2C00000 | (((return_addr >> 32) & 0xFFFF) << 5) | 16;
        uint32_t mov_instr4 = 0xF2E00000 | (((return_addr >> 48) & 0xFFFF) << 5) | 16;
        uint32_t br_instr = 0xD61F0200 | (16 << 5);
        
        memcpy(payload + pos, &mov_instr1, 4); pos += 4;
        memcpy(payload + pos, &mov_instr2, 4); pos += 4;
        memcpy(payload + pos, &mov_instr3, 4); pos += 4;
        memcpy(payload + pos, &mov_instr4, 4); pos += 4;
        memcpy(payload + pos, &br_instr, 4); pos += 4;
    }

    // trampoline: b payload
    unsigned char trampoline[MAX_ORIG_BYTES];
    memset(trampoline, 0x1F, MAX_ORIG_BYTES); // NOP填充 (ARM64 NOP = 0xD503201F)
    
    // 生成B指令跳转到payload
    int64_t trampoline_offset = payload_vaddr - hook_addr;
    if (trampoline_offset >= -0x8000000 && trampoline_offset <= 0x7FFFFFF) {
        uint32_t b_instr = 0x14000000; // B指令opcode
        int32_t imm26 = (trampoline_offset >> 2) & 0x03FFFFFF;
        b_instr |= imm26;
        
        memcpy(trampoline, &b_instr, 4);
    } else {
        // 超出范围，使用绝对跳转
        fprintf(stderr, "Trampoline offset out of range\n");
        free(phdr); free(instrument_code); free(payload); fclose(f); return 1;
    }

    // trampoline长度为orig_covered
    fseek(f, hook_offset, SEEK_SET);
    fwrite(trampoline, 1, orig_covered, f);

    // 写payload到段末
    fseek(f, payload_offset, SEEK_SET);
    fwrite(payload, 1, pos, f);

    // 扩展LOAD段
    last_exec_load->p_filesz += pos;
    last_exec_load->p_memsz  += pos;

    // 写回段表
    fseek(f, ehdr.e_phoff, SEEK_SET);
    fwrite(phdr, ehdr.e_phentsize, ehdr.e_phnum, f);

    free(phdr);
    free(instrument_code);
    free(payload);
    fclose(f);

    printf("Trampoline injected successfully!\n");
    printf("Hook address: 0x%lx\n", hook_addr);
    printf("Payload address: 0x%lx\n", payload_vaddr);
    printf("Instrumentation code size: %zu bytes\n", instrument_code_size);
    return 0;
}