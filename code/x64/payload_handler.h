#ifndef PAYLOAD_HANDLER_H
#define PAYLOAD_HANDLER_H

#include "elf_parser.h"
#include "hook_finder.h"

// 扩展ELF信息结构体 - 包含所有必要字段
typedef struct {
    // 基础ELF信息
    int fd;
    size_t file_size;
    void *map_addr;
    
    Elf64_Ehdr *ehdr;
    Elf64_Phdr *phdr_table;
    Elf64_Shdr *shdr_table;
    
    // 新程序头表位置和大小
    Elf64_Off new_phdr_table_offset;
    Elf64_Addr new_phdr_vaddr;
    size_t new_phdr_table_size;
    
    // 新LOAD段信息（用于程序头表）
    Elf64_Off new_load_segment_offset;
    Elf64_Addr new_load_segment_vaddr;
    size_t new_load_segment_size;
    
    // 原始最后一个LOAD段信息
    Elf64_Phdr *last_load_segment;
    
    // .bin文件信息
    size_t bin_file_size;
    void *bin_data;
    
    // Hook信息
    unsigned long hook_addr;
    unsigned char orig_bytes[MAX_ORIG_BYTES];
    size_t orig_covered;
    unsigned char patched_code[MAX_PATCHED_BYTES];
    size_t patched_len;

    // 函数名信息
    char target_function[256];   
    char hook_timing[16];  // "before" 或 "after"
    // 不需要保存的寄存器列表
    char excluded_registers[256];
    
} elf_info_full_t;

// 函数声明
void read_bin_file(const char *filename, elf_info_full_t *info);
void parse_excluded_registers(elf_info_full_t *info);
int is_register_excluded(elf_info_full_t *info, const char *reg_name);
size_t generate_save_code(elf_info_full_t *info, unsigned char *buffer);
size_t generate_restore_code(elf_info_full_t *info, unsigned char *buffer);
void create_wrapped_bin(elf_info_full_t *info, void *bin_segment_addr, Elf64_Addr bin_segment_vaddr);
void insert_hook_jump(elf_info_full_t *info);
void validate_hook_timing(elf_info_full_t *info);

#endif