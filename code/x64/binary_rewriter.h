#ifndef BINARY_REWRITER_H
#define BINARY_REWRITER_H

#include "elf_parser.h"
#include "hook_locator.h"
#include "payload_manager.h"

// 重写布局信息
typedef struct {
    // 新程序头表位置和大小
    Elf64_Off new_phdr_table_offset;
    Elf64_Addr new_phdr_vaddr;
    size_t new_phdr_table_size;
    
    // 新LOAD段信息（用于程序头表）
    Elf64_Off new_load_segment_offset;
    Elf64_Addr new_load_segment_vaddr;
    size_t new_load_segment_size;
} rewrite_layout_t;

// 二进制重写函数声明
void find_last_load_segment(elf_info_complete_t *info);
void calculate_new_layout(elf_info_complete_t *info, rewrite_layout_t *layout, 
                         size_t bin_file_size, size_t patched_len);
void insert_hook_jump(elf_info_complete_t *info, hook_info_t *hook_info);
void create_wrapped_bin(elf_info_complete_t *info, hook_info_t *hook_info, 
                       payload_info_t *payload_info,
                       void *bin_segment_addr, Elf64_Addr bin_segment_vaddr);
void insert_bin_and_create_segments(elf_info_complete_t *info, hook_info_t *hook_info,
                                   payload_info_t *payload_info,
                                   rewrite_layout_t *layout);
void move_phdr_and_add_new_segments(elf_info_complete_t *info, rewrite_layout_t *layout,
                                   hook_info_t *hook_info, payload_info_t *payload_info);
void update_phdr_segment(elf_info_complete_t *info, rewrite_layout_t *layout);
void overwrite_original_phdr(elf_info_complete_t *info);
void update_elf_header(elf_info_complete_t *info, rewrite_layout_t *layout);

#endif