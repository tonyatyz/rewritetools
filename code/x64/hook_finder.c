#include "hook_finder.h"
#include "error_handler.h"

// 判断是否为相对跳转/调用指令
int is_rel_jump(const cs_insn *insn) {
    if (!insn->detail) return 0;
    for (size_t i = 0; i < insn->detail->groups_count; i++) {
        if (insn->detail->groups[i] == CS_GRP_JUMP || insn->detail->groups[i] == CS_GRP_CALL)
            return 1;
    }
    return 0;
}

// 查找符号表找到目标函数的地址
Elf64_Addr find_function_address(elf_info_complete_t *info, const char *func_name) {
    // 查找符号表和字符串表
    Elf64_Shdr *symtab = NULL, *dynsym = NULL;
    Elf64_Shdr *strtab = NULL, *dynstr = NULL;
    
    for (int i = 0; i < info->ehdr->e_shnum; i++) {
        const char *section_name = get_section_name((elf_info_complete_t*)info, i);
        
        if (strcmp(section_name, ".symtab") == 0) {
            symtab = &info->shdr_table[i];
        } else if (strcmp(section_name, ".dynsym") == 0) {
            dynsym = &info->shdr_table[i];
        } else if (strcmp(section_name, ".strtab") == 0) {
            strtab = &info->shdr_table[i];
        } else if (strcmp(section_name, ".dynstr") == 0) {
            dynstr = &info->shdr_table[i];
        }
    }
    
    // 在静态符号表中查找
    if (symtab && strtab) {
        int num_symbols = symtab->sh_size / sizeof(Elf64_Sym);
        Elf64_Sym *symbols = (Elf64_Sym *)(info->map_addr + symtab->sh_offset);
        const char *strtab_data = (const char *)(info->map_addr + strtab->sh_offset);
        
        for (int i = 0; i < num_symbols; i++) {
            Elf64_Sym *sym = &symbols[i];
            if (sym->st_name != 0) {
                const char *name = strtab_data + sym->st_name;
                if (strcmp(name, func_name) == 0) {
                    return sym->st_value;
                }
            }
        }
    }
    
    // 在动态符号表中查找
    if (dynsym && dynstr) {
        int num_symbols = dynsym->sh_size / sizeof(Elf64_Sym);
        Elf64_Sym *symbols = (Elf64_Sym *)(info->map_addr + dynsym->sh_offset);
        const char *dynstr_data = (const char *)(info->map_addr + dynstr->sh_offset);
        
        for (int i = 0; i < num_symbols; i++) {
            Elf64_Sym *sym = &symbols[i];
            if (sym->st_name != 0) {
                const char *name = dynstr_data + sym->st_name;
                if (strcmp(name, func_name) == 0) {
                    return sym->st_value;
                }
            }
        }
    }
    
    ERROR_WITH_CODE(func_name, ERR_SYMBOL_NOT_FOUND);
    return 0;
}

// 查找调用目标函数的CALL指令地址
unsigned long find_call_to_function(elf_info_complete_t *info, Elf64_Addr func_addr) {
    csh handle;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        ERROR_WITH_CODE("Capstone initialization failed", ERR_DISASSEMBLY_FAILED);
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    
    unsigned long found_addr = 0;
    
    // 遍历所有可执行段
    for (int seg_idx = 0; seg_idx < info->ehdr->e_phnum; seg_idx++) {
        if (info->phdr_table[seg_idx].p_type == PT_LOAD && 
            (info->phdr_table[seg_idx].p_flags & PF_X)) {
            
            Elf64_Phdr *segment = &info->phdr_table[seg_idx];
            unsigned long seg_start = segment->p_vaddr;
            unsigned long seg_end = seg_start + segment->p_filesz;
            unsigned long seg_offset = segment->p_offset;
            
            // 反汇编整个段
            void *segment_data = info->map_addr + seg_offset;
            size_t segment_size = segment->p_filesz;
            
            cs_insn *insn = NULL;
            size_t count = cs_disasm(handle, segment_data, segment_size, seg_start, 0, &insn);
            
            if (count > 0) {
                for (size_t i = 0; i < count; i++) {
                    // 检查是否为CALL指令
                    if (insn[i].id == X86_INS_CALL) {
                        // 计算CALL指令的目标地址
                        if (insn[i].size >= 5 && insn[i].bytes[0] == 0xE8) {
                            int32_t rel_offset;
                            memcpy(&rel_offset, &insn[i].bytes[1], 4);
                            Elf64_Addr call_target = insn[i].address + insn[i].size + rel_offset;
                            
                            // 检查是否调用目标函数
                            if (call_target == func_addr) {
                                found_addr = insn[i].address;
                                break;
                            }
                        }
                    }
                }
                // 立即释放当前段的指令内存
                if (insn) {
                    cs_free(insn, count);
                    insn = NULL;
                }
                
                // 如果找到了就退出循环
                if (found_addr != 0) {
                    break;
                }
            }
        }
    }
    
    cs_close(&handle);
    
    if (found_addr == 0) {
        ERROR_WITH_CODE("No CALL instruction found", ERR_SYMBOL_NOT_FOUND);
    }
    
    return found_addr;
}

// 通过函数名查找并设置hook地址
void find_and_set_hook_by_function(elf_info_complete_t *info) {
    // 1. 找到目标函数的地址
    Elf64_Addr func_addr = find_function_address(info, info->target_function);
    
    // 2. 找到调用该函数的CALL指令地址
    unsigned long call_addr = find_call_to_function(info, func_addr);
    
    // 3. 设置hook地址
    info->hook_addr = call_addr;
}

// 分析并保存hook地址的指令
void analyze_hook_instructions(elf_info_complete_t *info) {
    // 找到hook_addr所在段及其文件偏移
    unsigned long hook_offset = 0;
    int found = 0;
    for (int i = 0; i < info->ehdr->e_phnum; i++) {
        if (info->phdr_table[i].p_type == PT_LOAD && (info->phdr_table[i].p_flags & PF_X)) {
            unsigned long seg_start = info->phdr_table[i].p_vaddr;
            unsigned long seg_end = info->phdr_table[i].p_vaddr + info->phdr_table[i].p_filesz;
            if (info->hook_addr >= seg_start && info->hook_addr < seg_end) {
                hook_offset = info->phdr_table[i].p_offset + (info->hook_addr - seg_start);
                found = 1;
                break;
            }
        }
    }
    if (!found) {
        ERROR_WITH_CODE("Hook address not in executable segment", ERR_SEGMENT_NOT_FOUND);
    }
    
    // 读取hook_addr处的原始字节
    memcpy(info->orig_bytes, info->map_addr + hook_offset, MAX_ORIG_BYTES);
    
    // 用capstone反汇编，累计长度>=JMP_SIZE字节
    csh handle;
    cs_insn *insn;
    size_t count;
    
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        ERROR_WITH_CODE("Capstone initialization failed", ERR_DISASSEMBLY_FAILED);
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    
    count = cs_disasm(handle, info->orig_bytes, MAX_ORIG_BYTES, info->hook_addr, 0, &insn);
    if (count == 0) {
        cs_close(&handle);
        ERROR_WITH_CODE("Disassembly failed at hook address", ERR_DISASSEMBLY_FAILED);
    }
    
    // 生成重定位后的代码
    info->orig_covered = 0;
    info->patched_len = 0;
    
    for (size_t i = 0; i < count && info->orig_covered < JMP_SIZE; i++) {
        size_t ilen = insn[i].size;
        
        // 检查是否为相对跳转/调用
        if (is_rel_jump(&insn[i])) {
            int64_t orig_disp = 0;
            
            if (ilen >= 5 && (insn[i].bytes[0] == 0xE8 || insn[i].bytes[0] == 0xE9)) { // call/jmp rel32
                memcpy(&orig_disp, &insn[i].bytes[1], 4);
                uint64_t orig_target = insn[i].address + ilen + orig_disp;
                
                // 这里先不计算具体偏移，等知道payload位置后再计算
                // 暂时保存指令类型信息
                info->patched_code[info->patched_len] = insn[i].bytes[0];
                memcpy(&info->patched_code[info->patched_len + 1], &orig_disp, 4);
                info->patched_len += 5;
                
            } else if ((insn[i].bytes[0] & 0xF0) == 0x70 || insn[i].bytes[0] == 0xEB) { // jcc rel8/jmp rel8
                uint8_t opcode = insn[i].bytes[0];
                int8_t orig_disp8 = insn[i].bytes[1];
                int64_t orig_target = (int64_t)insn[i].address + (int64_t)ilen + (int64_t)orig_disp8;
                
                if (opcode == 0xEB) {
                    // 无条件短跳 -> E9 rel32 (5 bytes)
                    info->patched_code[info->patched_len] = 0xE9;
                    // 偏移将在知道payload位置后计算
                    info->patched_len += 5;
                } else {
                    // 条件短跳 0x70..0x7F -> 0x0F 0x8x rel32 (6 bytes)
                    uint8_t cc_low = opcode & 0x0F;
                    uint8_t new_op2 = 0x80 | cc_low;
                    info->patched_code[info->patched_len] = 0x0F;
                    info->patched_code[info->patched_len + 1] = new_op2;
                    info->patched_len += 6;
                }
            } else {
                // 其他跳转指令，直接复制
                memcpy(&info->patched_code[info->patched_len], insn[i].bytes, ilen);
                info->patched_len += ilen;
            }
        } else {
            // 非跳转指令，直接复制
            memcpy(&info->patched_code[info->patched_len], insn[i].bytes, ilen);
            info->patched_len += ilen;
        }
        info->orig_covered += ilen;
    }
    
    cs_free(insn, count);
    cs_close(&handle);
}