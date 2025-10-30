//a-ok
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <elf.h>
#include <unistd.h>
#include <capstone/capstone.h>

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

#define JMP_SIZE 5
#define MAX_ORIG_BYTES 16
#define MAX_PATCHED_BYTES 64

// 判断是否为相对跳转/调用指令
int is_rel_jump(const cs_insn *insn) {
    if (!insn->detail) return 0;
    for (size_t i = 0; i < insn->detail->groups_count; i++) {
        if (insn->detail->groups[i] == CS_GRP_JUMP || insn->detail->groups[i] == CS_GRP_CALL)
            return 1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <executable> <hook_address> <instrumentation_code_file>\n", argv[0]);
        fprintf(stderr, "Example: %s test 0x08048415 my_code.bin\n", argv[0]);
        return 1;
    }

    // 解析hook地址
    unsigned int hook_addr = strtoul(argv[2], NULL, 0);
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
    printf("Hook address: 0x%08x\n", hook_addr);

    // 备份
    char backup_cmd[256];
    snprintf(backup_cmd, sizeof(backup_cmd), "cp %s %s.bak", argv[1], argv[1]);
    system(backup_cmd);

    FILE *f = fopen(argv[1], "r+");
    if (!f) { perror("fopen"); free(instrument_code); return 1; }

    Elf32_Ehdr ehdr;
    fread(&ehdr, sizeof(ehdr), 1, f);
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS32) {
        fprintf(stderr, "Not a 32-bit ELF file\n");
        fclose(f); free(instrument_code); return 1;
    }

    // 读取程序头
    fseek(f, ehdr.e_phoff, SEEK_SET);
    Elf32_Phdr *phdr = malloc(ehdr.e_phentsize * ehdr.e_phnum);
    fread(phdr, ehdr.e_phentsize, ehdr.e_phnum, f);

    // 找到最后一个可执行LOAD段
    Elf32_Phdr *last_exec_load = NULL;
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
    unsigned int payload_offset = last_exec_load->p_offset + last_exec_load->p_filesz;
    unsigned int payload_vaddr  = last_exec_load->p_vaddr + last_exec_load->p_filesz;

    // 找到hook_addr所在段及其文件偏移
    unsigned int hook_offset = 0;
    int found = 0;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            unsigned int seg_start = phdr[i].p_vaddr;
            unsigned int seg_end = phdr[i].p_vaddr + phdr[i].p_filesz;
            if (hook_addr >= seg_start && hook_addr < seg_end) {
                hook_offset = phdr[i].p_offset + (hook_addr - seg_start);
                found = 1;
                break;
            }
        }
    }
    if (!found) {
        fprintf(stderr, "Hook address 0x%08x not in executable segment\n", hook_addr);
        free(phdr); free(instrument_code); fclose(f); return 1;
    }

    // 读取hook_addr处MAX_ORIG_BYTES字节
    unsigned char orig_bytes[MAX_ORIG_BYTES];
    fseek(f, hook_offset, SEEK_SET);
    fread(orig_bytes, 1, MAX_ORIG_BYTES, f);

    // 用capstone反汇编，累计长度>=5字节
    csh handle;
    cs_insn *insn;
    size_t count;
    if (cs_open(CS_ARCH_X86, CS_MODE_32, &handle) != CS_ERR_OK) {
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
    size_t payload_buffer_size = MAX_PATCHED_BYTES + instrument_code_size + 64;
    unsigned char *payload = malloc(payload_buffer_size);
    if (!payload) {
        perror("malloc payload");
        cs_close(&handle); free(phdr); free(instrument_code); fclose(f); return 1;
    }
    
    size_t pos = 0;
    // 保存现场
    payload[pos++] = 0x60; // pusha
    payload[pos++] = 0x9C; // pushf
    
    // 用户提供的插桩代码
    size_t instrument_pos = pos;
    if (pos + instrument_code_size > payload_buffer_size) {
        fprintf(stderr, "Instrumentation code too large for payload buffer\n");
        free(payload); cs_close(&handle); free(phdr); free(instrument_code); fclose(f); return 1;
    }
    memcpy(payload + pos, instrument_code, instrument_code_size);
    pos += instrument_code_size;
    
    // 恢复现场
    payload[pos++] = 0x9D; // popf
    payload[pos++] = 0x61; // popa

    // 生成patched code
    unsigned char patched_code[MAX_PATCHED_BYTES];
    size_t patched_len = 0;
    size_t orig_covered = 0;
    for (size_t i = 0; i < count && orig_covered < JMP_SIZE; i++) {
        size_t ilen = insn[i].size;
        // 检查是否为相对跳转/调用
        if (is_rel_jump(&insn[i])) {
            int32_t orig_disp = 0;
            if (ilen >= 2 && (insn[i].bytes[0] == 0xe8 || insn[i].bytes[0] == 0xe9)) { // call/jmp rel32
                memcpy(&orig_disp, &insn[i].bytes[1], 4);
                uint32_t orig_target = insn[i].address + ilen + orig_disp;
                int32_t new_disp = orig_target - (payload_vaddr + pos + patched_len + ilen);
                patched_code[patched_len] = insn[i].bytes[0];
                memcpy(&patched_code[patched_len+1], &new_disp, 4);
                patched_len += 5;
            } else if ((insn[i].bytes[0] & 0xf0) == 0x70 || insn[i].bytes[0] == 0xeb) { // jcc rel8/jmp rel8
                int8_t orig_disp8 = insn[i].bytes[1];
                uint32_t orig_target = insn[i].address + ilen + orig_disp8;
                int8_t new_disp8 = (int8_t)(orig_target - (payload_vaddr + pos + patched_len + ilen));
                patched_code[patched_len] = insn[i].bytes[0];
                patched_code[patched_len+1] = new_disp8;
                patched_len += 2;
            } else {
                memcpy(&patched_code[patched_len], insn[i].bytes, ilen);
                patched_len += ilen;
            }
        } else {
            memcpy(&patched_code[patched_len], insn[i].bytes, ilen);
            patched_len += ilen;
        }
        orig_covered += ilen;
    }
    cs_free(insn, count);
    cs_close(&handle);

    // 被覆盖指令
    memcpy(payload+pos, patched_code, patched_len);
    pos += patched_len;

    // jmp回hook_addr+orig_covered
    payload[pos++] = 0xe9;
    int32_t jmp_back = (hook_addr + orig_covered) - (payload_vaddr + pos + 4);
    memcpy(payload+pos, &jmp_back, 4);
    pos += 4;

    // trampoline: jmp payload
    unsigned char trampoline[MAX_ORIG_BYTES];
    memset(trampoline, 0x90, MAX_ORIG_BYTES); // NOP填充
    trampoline[0] = 0xe9;
    int32_t jmp_payload = payload_vaddr - (hook_addr + JMP_SIZE);
    memcpy(&trampoline[1], &jmp_payload, 4);
    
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
    
    fprintf(stderr, "Hook virtual address: 0x%08x\n", hook_addr);
    fprintf(stderr, "Payload virtual address: 0x%08x\n", payload_vaddr);
    fprintf(stderr, "Instrumentation code size: %zu bytes\n", instrument_code_size);
    printf("Trampoline injected successfully!\n");
    return 0;
}