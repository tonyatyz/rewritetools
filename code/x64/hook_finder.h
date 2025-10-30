#ifndef HOOK_FINDER_H
#define HOOK_FINDER_H

#include <capstone/capstone.h>
#include "elf_parser.h"

// #define JMP_SIZE 5  // x64 相对跳转需要5字节
// #define MAX_ORIG_BYTES 32
// #define MAX_PATCHED_BYTES 128

// // 扩展ELF信息结构体
// typedef struct {
//     // 基础ELF信息
//     int fd;
//     size_t file_size;
//     void *map_addr;
    
//     Elf64_Ehdr *ehdr;
//     Elf64_Phdr *phdr_table;
//     Elf64_Shdr *shdr_table;
    
//     // 函数名信息
//     char target_function[256];   
//     char hook_timing[16];
//     char excluded_registers[256];
    
//     // Hook信息
//     unsigned long hook_addr;
//     unsigned char orig_bytes[MAX_ORIG_BYTES];
//     size_t orig_covered;
//     unsigned char patched_code[MAX_PATCHED_BYTES];
//     size_t patched_len;
    
// } elf_info_complete_t;

// 函数声明
Elf64_Addr find_function_address(elf_info_complete_t *info, const char *func_name);
unsigned long find_call_to_function(elf_info_complete_t *info, Elf64_Addr func_addr);
void find_and_set_hook_by_function(elf_info_complete_t *info);
void analyze_hook_instructions(elf_info_complete_t *info);
int is_rel_jump(const cs_insn *insn);

#endif