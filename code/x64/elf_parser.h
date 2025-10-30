#ifndef ELF_PARSER_H
#define ELF_PARSER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <elf.h>
#include "error_handler.h"

#define PAGE_SIZE 0x1000
#define JMP_SIZE 5  // x64 相对跳转需要5字节
#define MAX_ORIG_BYTES 32
#define MAX_PATCHED_BYTES 128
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
    
} elf_info_complete_t;

// 对齐计算宏
#define ALIGN_UP(addr, align) (((addr) + (align) - 1) & ~((align) - 1))
#define ALIGN_DOWN(addr, align) ((addr) & ~((align) - 1))

// 函数声明
void parse_elf_file(const char *filename, elf_info_complete_t *info);
const char *get_section_name(elf_info_complete_t *info, int index);
void cleanup(elf_info_complete_t *info);

#endif