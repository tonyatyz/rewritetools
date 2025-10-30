#ifndef SEGMENT_MANAGER_H
#define SEGMENT_MANAGER_H

#include "elf_parser.h"
#include "hook_finder.h"
#include "payload_handler.h"

// 扩展ELF信息结构体 - 包含所有字段
// typedef struct {
//     // 基础ELF信息
//     int fd;
//     size_t file_size;
//     void *map_addr;
    
//     Elf64_Ehdr *ehdr;
//     Elf64_Phdr *phdr_table;
//     Elf64_Shdr *shdr_table;
    
//     // 新程序头表位置和大小
//     Elf64_Off new_phdr_table_offset;
//     Elf64_Addr new_phdr_vaddr;
//     size_t new_phdr_table_size;
    
//     // 新LOAD段信息（用于程序头表）
//     Elf64_Off new_load_segment_offset;
//     Elf64_Addr new_load_segment_vaddr;
//     size_t new_load_segment_size;
    
//     // 原始最后一个LOAD段信息
//     Elf64_Phdr *last_load_segment;
    
//     // .bin文件信息
//     size_t bin_file_size;
//     void *bin_data;
    
//     // Hook信息
//     unsigned long hook_addr;
//     unsigned char orig_bytes[MAX_ORIG_BYTES];
//     size_t orig_covered;
//     unsigned char patched_code[MAX_PATCHED_BYTES];
//     size_t patched_len;

//     // 函数名信息
//     char target_function[256];   
//     char hook_timing[16];  // "before" 或 "after"
//     // 不需要保存的寄存器列表
//     char excluded_registers[256];
    
// } elf_info_complete_t;

// 函数声明
void find_last_load_segment(elf_info_complete_t *info);
void calculate_new_layout(elf_info_complete_t *info);
void insert_bin_and_create_segments(elf_info_complete_t *info);
void move_phdr_and_add_new_segments(elf_info_complete_t *info);
void update_phdr_segment(elf_info_complete_t *info);
void overwrite_original_phdr(elf_info_complete_t *info);
void update_elf_header(elf_info_complete_t *info);

#endif