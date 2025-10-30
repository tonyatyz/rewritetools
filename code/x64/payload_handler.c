#include <capstone/capstone.h>
#include "payload_handler.h"
#include "error_handler.h"

// 读取.bin文件
void read_bin_file(const char *filename, elf_info_full_t *info) {
    struct stat st;
    int bin_fd;
    
    bin_fd = open(filename, O_RDONLY);
    if (bin_fd < 0) ERROR_WITH_CODE(filename, ERR_FILE_NOT_FOUND);
    
    if (fstat(bin_fd, &st) < 0) {
        close(bin_fd);
        ERROR_WITH_CODE("fstat failed for .bin file", ERR_FILE_NOT_FOUND);
    }
    
    info->bin_file_size = st.st_size;
    info->bin_data = malloc(info->bin_file_size);
    if (!info->bin_data) {
        close(bin_fd);
        ERROR_WITH_CODE("malloc failed for .bin data", ERR_MEMORY_ALLOCATION);
    }
    
    if (read(bin_fd, info->bin_data, info->bin_file_size) != info->bin_file_size) {
        close(bin_fd);
        free(info->bin_data);
        ERROR_WITH_CODE("read failed for .bin file", ERR_FILE_NOT_FOUND);
    }
    
    close(bin_fd);
}

// 新增函数：解析排除的寄存器列表
void parse_excluded_registers(elf_info_full_t *info) {
    // 如果为空，则没有排除的寄存器
    if (strlen(info->excluded_registers) == 0) {
        return;
    }
    
    // 简单的字符串分割和解析
    char *token = strtok(info->excluded_registers, ",");
    while (token != NULL) {
        // 去除前后空格
        while (*token == ' ') token++;
        char *end = token + strlen(token) - 1;
        while (end > token && *end == ' ') end--;
        *(end + 1) = '\0';
        token = strtok(NULL, ",");
    }
}

// 新增函数：检查寄存器是否在排除列表中
int is_register_excluded(elf_info_full_t *info, const char *reg_name) {
    if (strlen(info->excluded_registers) == 0) {
        return 0;
    }
    
    // 创建副本进行搜索
    char excluded_copy[256];
    strncpy(excluded_copy, info->excluded_registers, sizeof(excluded_copy) - 1);
    excluded_copy[sizeof(excluded_copy) - 1] = '\0';
    
    char *token = strtok(excluded_copy, ",");
    while (token != NULL) {
        // 去除前后空格
        while (*token == ' ') token++;
        char *end = token + strlen(token) - 1;
        while (end > token && *end == ' ') end--;
        *(end + 1) = '\0';
        
        if (strcasecmp(token, reg_name) == 0) {
            return 1;
        }
        token = strtok(NULL, ",");
    }
    
    return 0;
}

// 寄存器保存和恢复代码生成函数
size_t generate_save_code(elf_info_full_t *info, unsigned char *buffer) {
    size_t buf_pos = 0;
        
    // 根据排除列表生成保存代码
    if (!is_register_excluded(info, "rax")) {
        buffer[buf_pos++] = 0x50; // push rax
    }
    if (!is_register_excluded(info, "rcx")) {
        buffer[buf_pos++] = 0x51; // push rcx
    }
    if (!is_register_excluded(info, "rdx")) {
        buffer[buf_pos++] = 0x52; // push rdx
    }
    if (!is_register_excluded(info, "rbx")) {
        buffer[buf_pos++] = 0x53; // push rbx
    }
    if (!is_register_excluded(info, "rsi")) {
    buffer[buf_pos++] = 0x56; // push rsi
    }
    if (!is_register_excluded(info, "rdi")) {
        buffer[buf_pos++] = 0x57; // push rdi
    }
    if (!is_register_excluded(info, "r8")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x50; // push r8
    }
    if (!is_register_excluded(info, "r9")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x51; // push r9
    }
    if (!is_register_excluded(info, "r10")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x52; // push r10
    }
    if (!is_register_excluded(info, "r11")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x53; // push r11
    }
    if (!is_register_excluded(info, "r12")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x54; // push r12
    }
    if (!is_register_excluded(info, "r13")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x55; // push r13
    }
    if (!is_register_excluded(info, "r14")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x56; // push r14
    }
    if (!is_register_excluded(info, "r15")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x57; // push r15
    }
    if (!is_register_excluded(info, "rbp")) {
        buffer[buf_pos++] = 0x55; // push rbp
    }
    if (!is_register_excluded(info, "rflags")) {
        buffer[buf_pos++] = 0x9C; // pushfq
    }
    
    return buf_pos;
}

size_t generate_restore_code(elf_info_full_t *info, unsigned char *buffer) {
    size_t buf_pos = 0;
    
    // 根据排除列表生成恢复代码（逆序）
    if (!is_register_excluded(info, "rflags")) {
        buffer[buf_pos++] = 0x9D; // popfq
    }
    if (!is_register_excluded(info, "rbp")) {
        buffer[buf_pos++] = 0x5D; // pop rbp
    }
    if (!is_register_excluded(info, "r15")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x5F; // pop r15
    }
    if (!is_register_excluded(info, "r14")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x5E; // pop r14
    }
    if (!is_register_excluded(info, "r13")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x5D; // pop r13
    }
    if (!is_register_excluded(info, "r12")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x5C; // pop r12
    }
    if (!is_register_excluded(info, "r11")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x5B; // pop r11
    }
    if (!is_register_excluded(info, "r10")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x5A; // pop r10
    }
    if (!is_register_excluded(info, "r9")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x59; // pop r9
    }
    if (!is_register_excluded(info, "r8")) {
        buffer[buf_pos++] = 0x41; buffer[buf_pos++] = 0x58; // pop r8
    }
    if (!is_register_excluded(info, "rdi")) {
        buffer[buf_pos++] = 0x5F; // pop rdi
    }
    if (!is_register_excluded(info, "rsi")) {
        buffer[buf_pos++] = 0x5E; // pop rsi
    }
    if (!is_register_excluded(info, "rbx")) {
        buffer[buf_pos++] = 0x5B; // pop rbx
    }
    if (!is_register_excluded(info, "rdx")) {
        buffer[buf_pos++] = 0x5A; // pop rdx
    }
    if (!is_register_excluded(info, "rcx")) {
        buffer[buf_pos++] = 0x59; // pop rcx
    }
    if (!is_register_excluded(info, "rax")) {
        buffer[buf_pos++] = 0x58; // pop rax
    }
    
    return buf_pos;
}

// 创建包装后的.bin文件（根据hook时机调整执行顺序）
void create_wrapped_bin(elf_info_full_t *info, void *bin_segment_addr, Elf64_Addr bin_segment_vaddr) {
    unsigned char *payload = (unsigned char *)bin_segment_addr;
    size_t pos = 0;
    
    if (strcmp(info->hook_timing, "after") == 0) {
        // AFTER模式：先执行原始指令，再执行payload 
        
        // 1. 执行重定位后的原始指令
        unsigned char *relocated_code = payload + pos;
        memcpy(relocated_code, info->patched_code, info->patched_len);
        
        // 重新分析并修复跳转指令的相对偏移
        csh handle;
        cs_insn *insn;
        size_t count;
        
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK) {
            cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
            count = cs_disasm(handle, info->orig_bytes, MAX_ORIG_BYTES, info->hook_addr, 0, &insn);
            
            if (count > 0) {
                size_t code_pos = 0;
                size_t instr_covered = 0;
                
                for (size_t i = 0; i < count && instr_covered < info->orig_covered; i++) {
                    size_t ilen = insn[i].size;
                    
                    if (is_rel_jump(&insn[i])) {
                        if (ilen >= 5 && (insn[i].bytes[0] == 0xE8 || insn[i].bytes[0] == 0xE9)) {
                            // call/jmp rel32
                            int32_t orig_disp;
                            memcpy(&orig_disp, &insn[i].bytes[1], 4);
                            uint64_t orig_target = insn[i].address + ilen + (int64_t)orig_disp;
                            
                            // 重新计算相对偏移
                            uint64_t new_current_addr = bin_segment_vaddr + pos + code_pos;
                            int32_t new_disp = orig_target - (new_current_addr + 5);
                            
                            memcpy(relocated_code + code_pos + 1, &new_disp, 4);
                            code_pos += 5;
                            
                        } else if ((insn[i].bytes[0] & 0xF0) == 0x70 || insn[i].bytes[0] == 0xEB) {
                            // jcc rel8 / jmp rel8
                            int8_t orig_disp8 = insn[i].bytes[1];
                            uint64_t orig_target = insn[i].address + ilen + (int64_t)orig_disp8;
                            
                            if (insn[i].bytes[0] == 0xEB) {
                                // 无条件短跳转 -> 扩展为 rel32
                                uint64_t new_current_addr = bin_segment_vaddr + pos + code_pos;
                                int32_t new_disp = orig_target - (new_current_addr + 5);
                                
                                memcpy(relocated_code + code_pos + 1, &new_disp, 4);
                                code_pos += 5;
                            } else {
                                // 条件短跳转 -> 扩展为 rel32
                                uint64_t new_current_addr = bin_segment_vaddr + pos + code_pos;
                                int32_t new_disp = orig_target - (new_current_addr + 6);
                                
                                memcpy(relocated_code + code_pos + 2, &new_disp, 4);
                                code_pos += 6;
                            }
                        } else {
                            // 其他跳转指令，直接复制
                            code_pos += ilen;
                        }
                    } else {
                        // 非跳转指令，直接复制
                        code_pos += ilen;
                    }
                    instr_covered += ilen;
                }
                
                cs_free(insn, count);
            }
            cs_close(&handle);
        }
        
        pos += info->patched_len;        

        // 2. 保存现场
        unsigned char save_regs[24]; // 最大可能的大小
        size_t save_size = generate_save_code(info, save_regs);
        memcpy(payload + pos, save_regs, save_size);
        pos += save_size;
                
        // 3. 插入原始的.bin文件内容
        if (info->bin_data && info->bin_file_size > 0) {
            memcpy(payload + pos, info->bin_data, info->bin_file_size);
            pos += info->bin_file_size;
        }
        
        // 4. 恢复现场
        unsigned char restore_regs[24]; // 最大可能的大小
        size_t restore_size = generate_restore_code(info, restore_regs);
        memcpy(payload + pos, restore_regs, restore_size);
        pos += restore_size;
        
    } else {
        // BEFORE模式（默认）：先执行payload，再执行原始指令
        
        // 1. 保存现场
        unsigned char save_regs[24]; // 最大可能的大小
        size_t save_size = generate_save_code(info, save_regs);
        memcpy(payload + pos, save_regs, save_size);
        pos += save_size;
        
        // 2. 插入原始的.bin文件内容
        if (info->bin_data && info->bin_file_size > 0) {
            memcpy(payload + pos, info->bin_data, info->bin_file_size);
            pos += info->bin_file_size;
        }
        
        // 3. 恢复现场
        unsigned char restore_regs[24]; // 最大可能的大小
        size_t restore_size = generate_restore_code(info, restore_regs);
        memcpy(payload + pos, restore_regs, restore_size);
        pos += restore_size;
        
        // 4. 执行重定位后的原始指令
        unsigned char *relocated_code = payload + pos;
        memcpy(relocated_code, info->patched_code, info->patched_len);
        
        // 重新分析并修复跳转指令的相对偏移
        csh handle;
        cs_insn *insn;
        size_t count;
        
        if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) == CS_ERR_OK) {
            cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
            count = cs_disasm(handle, info->orig_bytes, MAX_ORIG_BYTES, info->hook_addr, 0, &insn);
            
            if (count > 0) {
                size_t code_pos = 0;
                size_t instr_covered = 0;
                
                for (size_t i = 0; i < count && instr_covered < info->orig_covered; i++) {
                    size_t ilen = insn[i].size;
                    
                    if (is_rel_jump(&insn[i])) {
                        if (ilen >= 5 && (insn[i].bytes[0] == 0xE8 || insn[i].bytes[0] == 0xE9)) {
                            // call/jmp rel32
                            int32_t orig_disp;
                            memcpy(&orig_disp, &insn[i].bytes[1], 4);
                            uint64_t orig_target = insn[i].address + ilen + (int64_t)orig_disp;
                            
                            // 重新计算相对偏移
                            uint64_t new_current_addr = bin_segment_vaddr + pos + code_pos;
                            int32_t new_disp = orig_target - (new_current_addr + 5);
                            
                            memcpy(relocated_code + code_pos + 1, &new_disp, 4);
                            code_pos += 5;
                            
                        } else if ((insn[i].bytes[0] & 0xF0) == 0x70 || insn[i].bytes[0] == 0xEB) {
                            // jcc rel8 / jmp rel8
                            int8_t orig_disp8 = insn[i].bytes[1];
                            uint64_t orig_target = insn[i].address + ilen + (int64_t)orig_disp8;
                            
                            if (insn[i].bytes[0] == 0xEB) {
                                // 无条件短跳转 -> 扩展为 rel32
                                uint64_t new_current_addr = bin_segment_vaddr + pos + code_pos;
                                int32_t new_disp = orig_target - (new_current_addr + 5);
                                
                                memcpy(relocated_code + code_pos + 1, &new_disp, 4);
                                code_pos += 5;
                            } else {
                                // 条件短跳转 -> 扩展为 rel32
                                uint64_t new_current_addr = bin_segment_vaddr + pos + code_pos;
                                int32_t new_disp = orig_target - (new_current_addr + 6);
                                
                                memcpy(relocated_code + code_pos + 2, &new_disp, 4);
                                code_pos += 6;
                            }
                        } else {
                            // 其他跳转指令，直接复制
                            code_pos += ilen;
                        }
                    } else {
                        // 非跳转指令，直接复制
                        code_pos += ilen;
                    }
                    instr_covered += ilen;
                }
                
                cs_free(insn, count);
            }
            cs_close(&handle);
        }
        
        pos += info->patched_len;
    }
    
    // 5. 跳转回原地址+覆盖的字节数
    payload[pos++] = 0xE9; // jmp
    
    // 正确的跳转回计算：
    // target_address - (current_instruction_address + instruction_length)
    uint64_t current_instruction_addr = bin_segment_vaddr + pos;
    uint64_t target_addr = info->hook_addr + info->orig_covered;
    int32_t jmp_back = target_addr - (current_instruction_addr + 4);
    
    memcpy(payload + pos, &jmp_back, 4);
    pos += 4;
}

// 在hook地址处插入跳转指令
void insert_hook_jump(elf_info_full_t *info) {
    // 找到hook_addr所在段及其文件偏移
    unsigned long hook_offset = 0;
    for (int i = 0; i < info->ehdr->e_phnum; i++) {
        if (info->phdr_table[i].p_type == PT_LOAD && (info->phdr_table[i].p_flags & PF_X)) {
            unsigned long seg_start = info->phdr_table[i].p_vaddr;
            unsigned long seg_end = info->phdr_table[i].p_vaddr + info->phdr_table[i].p_filesz;
            if (info->hook_addr >= seg_start && info->hook_addr < seg_end) {
                hook_offset = info->phdr_table[i].p_offset + (info->hook_addr - seg_start);
                break;
            }
        }
    }
    
    // 计算.bin段的虚拟地址（在最后一个LOAD段之后）
    Elf64_Addr bin_segment_vaddr = ALIGN_UP(
        info->last_load_segment->p_vaddr + info->last_load_segment->p_memsz, 
        PAGE_SIZE
    );
    
    // 创建跳转指令 - 修正偏移计算
    unsigned char trampoline[JMP_SIZE];
    trampoline[0] = 0xE9; // jmp
    
    // 正确的相对偏移计算：
    // jmp_target - (current_instruction_address + instruction_length)
    int32_t jmp_offset = bin_segment_vaddr - (info->hook_addr + JMP_SIZE);
    
    memcpy(&trampoline[1], &jmp_offset, 4);
    
    // 写入跳转指令
    memcpy(info->map_addr + hook_offset, trampoline, JMP_SIZE);
    
    // 如果覆盖的字节数大于5，用NOP填充剩余部分
    if (info->orig_covered > JMP_SIZE) {
        memset(info->map_addr + hook_offset + JMP_SIZE, 0x90, info->orig_covered - JMP_SIZE);
    }
}

// 验证hook时机参数
void validate_hook_timing(elf_info_full_t *info) {
    if (strcmp(info->hook_timing, "before") != 0 && 
        strcmp(info->hook_timing, "after") != 0) {
        fprintf(stderr, "Error: hook_timing must be 'before' or 'after', got '%s'\n", 
                info->hook_timing);
        exit(1);
    }
}