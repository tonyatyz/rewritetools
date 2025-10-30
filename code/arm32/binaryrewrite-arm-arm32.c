// binaryrewrite_arm.c
// 将 Thumb-only 的 ARM32 插桩器改为 ARM 模式（ARMv7）版本。
// 依赖: capstone, keystone
// 编译: gcc binaryrewrite-arm-arm32.c -lcapstone -lkeystone -o binaryrewrite-arm

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <elf.h>
#include <unistd.h>
#include <capstone/capstone.h>
#include <keystone/keystone.h>
#include <stdint.h>

#define MAX_ORIG_BYTES 32
#define MAX_PAYLOAD 4096
#define HOOK_SIZE 4   // ARM 模式下我们覆盖 4 字节（一个 ARM 指令）
#define ARCH_CS CS_ARCH_ARM
#define MODE_CS CS_MODE_ARM
#define ARCH_KS KS_ARCH_ARM
#define MODE_KS KS_MODE_ARM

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

int is_rel_branch_arm(cs_insn *insn) {
    if (!insn->detail) return 0;
    for (size_t i = 0; i < insn->detail->groups_count; i++) {
        if (insn->detail->groups[i] == CS_GRP_JUMP || insn->detail->groups[i] == CS_GRP_CALL)
            return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <executable> <hook_address> <instrumentation_code_file>\n", argv[0]);
        fprintf(stderr, "Example: %s test 0x10340 my_code.bin\n", argv[0]);
        return 1;
    }

    // 解析hook地址
    uint32_t hook_addr = strtoul(argv[2], NULL, 0);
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
    char bakcmd[256];
    snprintf(bakcmd, sizeof(bakcmd), "cp %s %s.bak", argv[1], argv[1]);
    system(bakcmd);

    FILE *f = fopen(argv[1], "r+");
    if (!f) { perror("fopen"); free(instrument_code); return 1; }

    Elf32_Ehdr ehdr;
    fread(&ehdr, sizeof(ehdr), 1, f);
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 || ehdr.e_ident[EI_CLASS] != ELFCLASS32) {
        fprintf(stderr, "Not a 32-bit ELF\n");
        fclose(f); free(instrument_code); return 1;
    }

    // 读 program headers
    fseek(f, ehdr.e_phoff, SEEK_SET);
    Elf32_Phdr *phdr = malloc(ehdr.e_phentsize * ehdr.e_phnum);
    fread(phdr, ehdr.e_phentsize, ehdr.e_phnum, f);

    // 找最后一个可执行 LOAD 段
    Elf32_Phdr *last_exec = NULL;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            if (!last_exec || phdr[i].p_vaddr > last_exec->p_vaddr) last_exec = &phdr[i];
        }
    }
    if (!last_exec) { 
        fprintf(stderr, "No exec load segment\n"); 
        free(phdr); free(instrument_code); fclose(f); return 1; 
    }

    uint32_t payload_offset = last_exec->p_offset + last_exec->p_filesz;
    uint32_t payload_vaddr  = last_exec->p_vaddr  + last_exec->p_filesz;

    // 找 hook_addr 所在段并算出文件偏移
    uint32_t hook_offset = 0;
    int found = 0;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            uint32_t s = phdr[i].p_vaddr;
            uint32_t e = phdr[i].p_vaddr + phdr[i].p_filesz;
            if (hook_addr >= s && hook_addr < e) {
                hook_offset = phdr[i].p_offset + (hook_addr - s);
                found = 1; break;
            }
        }
    }
    if (!found) { 
        fprintf(stderr, "hook addr 0x%08x not in exec segment\n", hook_addr); 
        free(phdr); free(instrument_code); fclose(f); return 1; 
    }

    // 读取若干原始字节以反汇编
    unsigned char orig_buf[MAX_ORIG_BYTES];
    fseek(f, hook_offset, SEEK_SET);
    size_t got = fread(orig_buf, 1, MAX_ORIG_BYTES, f);
    if (got == 0) { fprintf(stderr,"read fail\n"); free(phdr); free(instrument_code); fclose(f); return 1; }

    // Capstone init (ARM mode)
    csh cs;
    if (cs_open(ARCH_CS, MODE_CS, &cs) != CS_ERR_OK) { 
        fprintf(stderr,"capstone open fail\n"); 
        free(phdr); free(instrument_code); fclose(f); return 1; 
    }
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);

    cs_insn *insn;
    size_t count = cs_disasm(cs, orig_buf, got, hook_addr, 0, &insn);
    if (count == 0) {
        fprintf(stderr, "disasm failed\n");
        cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
    }

    // 计算需要覆盖的原始指令字节数（至少 HOOK_SIZE）
    size_t orig_covered = 0;
    size_t insn_count_used = 0;
    for (size_t i = 0; i < count && orig_covered < HOOK_SIZE; i++) {
        orig_covered += insn[i].size;
        insn_count_used = i+1;
    }
    if (orig_covered < HOOK_SIZE) {
        fprintf(stderr, "Not enough bytes disassembled to cover hook size\n");
        cs_free(insn, count); cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
    }

    // 初始化 Keystone (ARM mode)
    ks_engine *ks;
    if (ks_open(ARCH_KS, MODE_KS, &ks) != KS_ERR_OK) {
        fprintf(stderr, "keystone open failed\n");
        cs_free(insn, count); cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
    }

    unsigned char payload[MAX_PAYLOAD];
    size_t pos = 0;

    // ================ 1) 生成 payload 的 prologue: 保存寄存器 ================
    // 使用 STMDB/LDMEA 保存/恢复 r0-r12, lr
    {
        unsigned char *encode = NULL;
        size_t size = 0, count_out = 0;
        const char *asm_pro = "stmdb sp!, {r0-r12, lr}\n"; // push all regs
        if (ks_asm(ks, asm_pro, payload_vaddr + pos, &encode, &size, &count_out) != KS_ERR_OK) {
            fprintf(stderr, "ks_asm prologue failed\n");
            ks_close(ks); cs_free(insn, count); cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
        }
        memcpy(payload+pos, encode, size);
        pos += size;
        ks_free(encode);
    }

    // ================ 2) 插入用户提供的插桩代码 ================
    size_t instrument_pos = pos;
    if (pos + instrument_code_size > MAX_PAYLOAD) {
        fprintf(stderr, "Instrumentation code too large for payload buffer\n");
        ks_close(ks); cs_free(insn, count); cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
    }
    memcpy(payload + pos, instrument_code, instrument_code_size);
    pos += instrument_code_size;

    // ================ 3) restore registers ================
    unsigned char *restore_enc = NULL;
    size_t restore_size = 0, restore_count = 0;
    const char *asm_restore = "ldmia sp!, {r0-r12, lr}\n";
    if (ks_asm(ks, asm_restore, payload_vaddr + pos, &restore_enc, &restore_size, &restore_count) != KS_ERR_OK) {
        fprintf(stderr, "ks_asm restore failed\n");
        ks_close(ks); cs_free(insn, count); cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
    }
    memcpy(payload+pos, restore_enc, restore_size);
    pos += restore_size;
    ks_free(restore_enc);

    // ================ 4) 把被覆盖的原始指令搬到 payload 中（并对相对分支做重定位） ================
    size_t patched_start = pos;
    for (size_t i = 0; i < insn_count_used; i++) {
        cs_insn *ci = &insn[i];
        if (is_rel_branch_arm(ci)) {
            int has_imm = 0;
            int64_t target = 0;
            if (ci->detail && ci->detail->arm.op_count > 0) {
                for (int k = 0; k < ci->detail->arm.op_count; k++) {
                    cs_arm_op op = ci->detail->arm.operands[k];
                    if (op.type == ARM_OP_IMM) {
                        has_imm = 1;
                        target = op.imm;
                        break;
                    }
                }
            }
            if (!has_imm) {
                memcpy(payload+pos, ci->bytes, ci->size);
                pos += ci->size;
            } else {
                char asm_branch[128] = {0};
                if (strncmp((char*)ci->mnemonic, "bl", 2) == 0) {
                    snprintf(asm_branch, sizeof(asm_branch), "bl 0x%llx\n", (unsigned long long)target);
                } else if (strncmp((char*)ci->mnemonic, "b", 1) == 0) {
                    snprintf(asm_branch, sizeof(asm_branch), "%s 0x%llx\n", ci->mnemonic, (unsigned long long)target);
                } else {
                    memcpy(payload+pos, ci->bytes, ci->size);
                    pos += ci->size;
                    continue;
                }
                unsigned char *enc = NULL;
                size_t sz = 0, cnt = 0;
                uint64_t asm_addr = (uint64_t)(payload_vaddr + pos);
                if (ks_asm(ks, asm_branch, asm_addr, &enc, &sz, &cnt) != KS_ERR_OK) {
                    memcpy(payload+pos, ci->bytes, ci->size);
                    pos += ci->size;
                } else {
                    memcpy(payload+pos, enc, sz);
                    pos += sz;
                    ks_free(enc);
                }
            }
        } else {
            memcpy(payload+pos, ci->bytes, ci->size);
            pos += ci->size;
        }
    }
    size_t patched_len = pos - patched_start;

    // ================ 5) 在 payload 末尾做跳回原位置 (hook_addr + orig_covered) ================
    {
        char asm_back[128];
        uint32_t back_target = hook_addr + orig_covered;
        snprintf(asm_back, sizeof(asm_back), "b 0x%08x\n", back_target);
        unsigned char *enc = NULL;
        size_t sz = 0, cnt = 0;
        uint64_t asm_addr = payload_vaddr + pos;
        if (ks_asm(ks, asm_back, asm_addr, &enc, &sz, &cnt) != KS_ERR_OK) {
            fprintf(stderr, "ks_asm back branch failed\n");
            ks_close(ks); cs_free(insn, count); cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
        }
        memcpy(payload+pos, enc, sz);
        pos += sz;
        ks_free(enc);
    }

    // ================ 6) 写回 trampoline (hook 处) + 写 payload 到段末，更新 phdr ================
    unsigned char tramp[32];
    memset(tramp, 0x00, sizeof(tramp));
    {
        char asm_tramp[64];
        snprintf(asm_tramp, sizeof(asm_tramp), "b 0x%08x\n", payload_vaddr);
        unsigned char *enc = NULL;
        size_t s=0,c=0;
        if (ks_asm(ks, asm_tramp, hook_addr, &enc, &s, &c) != KS_ERR_OK) {
            fprintf(stderr, "ks_asm trampoline failed\n");
            ks_close(ks); cs_free(insn, count); cs_close(&cs); free(phdr); free(instrument_code); fclose(f); return 1;
        }
        size_t copy_len = s;
        if (copy_len > sizeof(tramp)) copy_len = sizeof(tramp);
        memcpy(tramp, enc, copy_len);
        // 填充 NOPs：ARM 下常用的 NOP 为 "mov r0,r0" -> 0xE1A00000 (little-endian bytes 0x00 0x00 0xA0 0xE1)
        for (size_t i = copy_len; i < orig_covered; i += 4) {
            if (i + 4 <= sizeof(tramp)) {
                tramp[i + 0] = 0x00;
                tramp[i + 1] = 0x00;
                tramp[i + 2] = 0xA0;
                tramp[i + 3] = 0xE1;
            }
        }
        ks_free(enc);
    }

    // 写 trampoline 到 hook_offset (覆盖 orig_covered 字节)
    fseek(f, hook_offset, SEEK_SET);
    fwrite(tramp, 1, orig_covered, f);

    // 写 payload 到段末
    fseek(f, payload_offset, SEEK_SET);
    fwrite(payload, 1, pos, f);

    // 扩展段表
    last_exec->p_filesz += pos;
    last_exec->p_memsz  += pos;

    // 写回 phdr
    fseek(f, ehdr.e_phoff, SEEK_SET);
    fwrite(phdr, ehdr.e_phentsize, ehdr.e_phnum, f);

    // cleanup
    ks_close(ks);
    cs_free(insn, count);
    cs_close(&cs);
    free(phdr);
    free(instrument_code);
    fclose(f);

    printf("Injected payload at 0x%08x, trampoline at 0x%08x, covered %zu bytes\n",
           payload_vaddr, hook_addr, orig_covered);
    printf("Instrumentation code size: %zu bytes\n", instrument_code_size);
    printf("NOTE: This implementation handles branch relocation for simple B/BL instructions.\n");
    printf("      For LDR (literal) and other PC-relative data accesses you may need\n");
    printf("      to migrate literal pools or rewrite those instructions explicitly.\n");

    return 0;
}