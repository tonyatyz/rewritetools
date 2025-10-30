#include "segment_manager.h"
#include "error_handler.h"

// 找到最后一个LOAD段
void find_last_load_segment(elf_info_complete_t *info) {
    info->last_load_segment = NULL;
    
    for (int i = 0; i < info->ehdr->e_phnum; i++) {
        if (info->phdr_table[i].p_type == PT_LOAD) {
            if (info->last_load_segment == NULL || 
                info->phdr_table[i].p_vaddr > info->last_load_segment->p_vaddr) {
                info->last_load_segment = &info->phdr_table[i];
            }
        }
    }
    
    if (info->last_load_segment == NULL) {
        fprintf(stderr, "Error: No LOAD segment found\n"); \
        exit(1);
    }
}

// 计算新布局（包含.bin文件和新程序头表LOAD段）
void calculate_new_layout(elf_info_complete_t *info) {
    // 找到文件的末尾
    Elf64_Off max_offset = 0;
    
    // 检查所有程序段的结束位置
    for (int i = 0; i < info->ehdr->e_phnum; i++) {
        Elf64_Off segment_end = info->phdr_table[i].p_offset + info->phdr_table[i].p_filesz;
        if (segment_end > max_offset) {
            max_offset = segment_end;
        }
    }
    
    // 检查所有节头的结束位置
    Elf64_Off shdr_table_end = info->ehdr->e_shoff + (info->ehdr->e_shnum * sizeof(Elf64_Shdr));
    if (shdr_table_end > max_offset) {
        max_offset = shdr_table_end;
    }
    
    // .bin文件的LOAD段位于文件末尾，并进行页对齐
    Elf64_Off bin_segment_offset = ALIGN_UP(max_offset, PAGE_SIZE);
    
    // 计算包装后的.bin文件大小（包含寄存器保存/恢复代码和重定位指令）
    size_t wrapper_size = 0;
    
    // 寄存器保存代码大小
    wrapper_size += 24; // push指令序列
    
    // .bin文件本身
    wrapper_size += info->bin_file_size;
    
    // 寄存器恢复代码大小  
    wrapper_size += 24; // pop指令序列
    
    // 重定位的原始指令
    wrapper_size += info->patched_len;
    
    // 跳转回原地址的指令
    wrapper_size += 5; // jmp指令
    
    size_t bin_segment_size = ALIGN_UP(wrapper_size, PAGE_SIZE);
    
    // 计算.bin文件的虚拟地址（在最后一个LOAD段之后）
    Elf64_Addr bin_segment_vaddr = ALIGN_UP(
        info->last_load_segment->p_vaddr + info->last_load_segment->p_memsz, 
        PAGE_SIZE
    );
    
    // 程序头表的LOAD段在.bin文件之后
    info->new_load_segment_offset = bin_segment_offset + bin_segment_size;
    
    // 计算新程序头表大小（增加2个条目：.bin段 + 程序头表段）
    info->new_phdr_table_size = (info->ehdr->e_phnum + 2) * sizeof(Elf64_Phdr);
    
    // 程序头表LOAD段大小
    info->new_load_segment_size = ALIGN_UP(info->new_phdr_table_size, 8);
    
    // 新程序头表在程序头表LOAD段内的偏移为0
    info->new_phdr_table_offset = info->new_load_segment_offset;
    
    // 程序头表LOAD段的虚拟地址在.bin段之后
    info->new_load_segment_vaddr = bin_segment_vaddr + bin_segment_size;
}

// 扩展文件并插入.bin文件和新LOAD段
void insert_bin_and_create_segments(elf_info_complete_t *info) {
    // 计算.bin段的位置和大小
    Elf64_Off bin_segment_offset = ALIGN_UP(info->file_size, PAGE_SIZE);
    
    // 计算包装后的.bin文件大小
    size_t wrapper_size = 24 + info->bin_file_size + 24 + info->patched_len + 5;
    size_t bin_segment_size = ALIGN_UP(wrapper_size, PAGE_SIZE);
    
    // 计算新文件大小（包含.bin段和程序头表段）
    size_t new_total_size = bin_segment_offset + bin_segment_size + info->new_load_segment_size;
    
    // 扩展文件
    if (ftruncate(info->fd, new_total_size) < 0) {
        fprintf(stderr, "Error: Failed to extend file\n");  
        exit(1);
    }
    
    // 重新映射文件
    munmap(info->map_addr, info->file_size);
    info->file_size = new_total_size;
    info->map_addr = mmap(NULL, info->file_size, PROT_READ | PROT_WRITE, MAP_SHARED, info->fd, 0);
    if (info->map_addr == MAP_FAILED) {
        fprintf(stderr, "Error: Failed to remap file\n");  
        exit(1);
    }
    
    // 更新指针
    info->ehdr = (Elf64_Ehdr *)info->map_addr;
    info->phdr_table = (Elf64_Phdr *)(info->map_addr + info->ehdr->e_phoff);
    info->shdr_table = (Elf64_Shdr *)(info->map_addr + info->ehdr->e_shoff);
    
    // 重新找到最后一个LOAD段（因为内存映射可能改变了）
    find_last_load_segment(info);
    
    // 计算.bin段的虚拟地址
    Elf64_Addr bin_segment_vaddr = ALIGN_UP(
        info->last_load_segment->p_vaddr + info->last_load_segment->p_memsz, 
        PAGE_SIZE
    );
    
    // 创建包装后的.bin文件
    void *bin_segment_addr = info->map_addr + bin_segment_offset;
    memset(bin_segment_addr, 0, bin_segment_size); // 初始化为0
    create_wrapped_bin(info, bin_segment_addr, bin_segment_vaddr);
    
    // 初始化程序头表LOAD段为0
    void *phdr_segment_addr = info->map_addr + info->new_load_segment_offset;
    memset(phdr_segment_addr, 0, info->new_load_segment_size);
    
    // 在hook地址插入跳转指令
    insert_hook_jump(info);
    
    // 更新最后一个LOAD段的大小以包含我们的payload
    info->last_load_segment->p_filesz += bin_segment_size;
    info->last_load_segment->p_memsz += bin_segment_size;
}

// 将原有程序头表移动到新位置并添加新段信息
void move_phdr_and_add_new_segments(elf_info_complete_t *info) {
    // 获取新程序头表位置
    Elf64_Phdr *new_phdr_table = (Elf64_Phdr *)(info->map_addr + info->new_phdr_table_offset);
    
    // 复制原有的程序头到新位置
    size_t original_phdr_size = info->ehdr->e_phnum * sizeof(Elf64_Phdr);
    memcpy(new_phdr_table, info->phdr_table, original_phdr_size);
    
    // 计算.bin段的位置（在程序头表段之前）
    Elf64_Off bin_segment_offset = info->new_load_segment_offset - ALIGN_UP(info->bin_file_size + 24 + 24 + info->patched_len + 5, PAGE_SIZE);
    Elf64_Addr bin_segment_vaddr = info->new_load_segment_vaddr - ALIGN_UP(info->bin_file_size + 24 + 24 + info->patched_len + 5, PAGE_SIZE);
    size_t bin_segment_size = ALIGN_UP(info->bin_file_size + 24 + 24 + info->patched_len + 5, PAGE_SIZE);
    
    // 添加.bin文件的LOAD段程序头
    Elf64_Phdr *bin_segment_phdr = &new_phdr_table[info->ehdr->e_phnum];
    memset(bin_segment_phdr, 0, sizeof(Elf64_Phdr));
    bin_segment_phdr->p_type = PT_LOAD;
    bin_segment_phdr->p_flags = PF_R | PF_X;  // 可读可执行
    bin_segment_phdr->p_offset = bin_segment_offset;
    bin_segment_phdr->p_vaddr = bin_segment_vaddr;
    bin_segment_phdr->p_paddr = bin_segment_vaddr;
    bin_segment_phdr->p_filesz = info->bin_file_size + 24 + 24 + info->patched_len + 5;
    bin_segment_phdr->p_memsz = bin_segment_size;
    bin_segment_phdr->p_align = PAGE_SIZE;
    
    // 添加程序头表LOAD段的程序头
    Elf64_Phdr *phdr_segment_phdr = &new_phdr_table[info->ehdr->e_phnum + 1];
    memset(phdr_segment_phdr, 0, sizeof(Elf64_Phdr));
    phdr_segment_phdr->p_type = PT_LOAD;
    phdr_segment_phdr->p_flags = PF_R | PF_W;  // 可读可写
    phdr_segment_phdr->p_offset = info->new_load_segment_offset;
    phdr_segment_phdr->p_vaddr = info->new_load_segment_vaddr;
    phdr_segment_phdr->p_paddr = info->new_load_segment_vaddr;
    phdr_segment_phdr->p_filesz = info->new_phdr_table_size;
    phdr_segment_phdr->p_memsz = info->new_load_segment_size;
    phdr_segment_phdr->p_align = 8;
}

// 更新PT_PHDR段（如果存在）指向新位置
void update_phdr_segment(elf_info_complete_t *info) {
    Elf64_Phdr *new_phdr_table = (Elf64_Phdr *)(info->map_addr + info->new_phdr_table_offset);
    
    for (int i = 0; i < info->ehdr->e_phnum; i++) {
        if (new_phdr_table[i].p_type == PT_PHDR) {
            // 更新PT_PHDR段指向新的程序头表位置
            new_phdr_table[i].p_vaddr = info->new_load_segment_vaddr;
            new_phdr_table[i].p_paddr = info->new_load_segment_vaddr;
            new_phdr_table[i].p_offset = info->new_phdr_table_offset;
            new_phdr_table[i].p_filesz = info->new_phdr_table_size;
            new_phdr_table[i].p_memsz = info->new_phdr_table_size;
            return;
        }
    }
}

// 用"0000"覆盖原有的程序头表
void overwrite_original_phdr(elf_info_complete_t *info) {
    // 计算原有程序头表的大小
    size_t original_phdr_size = info->ehdr->e_phnum * sizeof(Elf64_Phdr);
    
    // 用"0000"模式覆盖原有程序头表
    char *original_phdr_addr = (char *)(info->map_addr + info->ehdr->e_phoff);
    
    for (size_t i = 0; i < original_phdr_size; i += 4) {
        if (i + 4 <= original_phdr_size) {
            memcpy(original_phdr_addr + i, "0000", 4);
        } else {
            // 处理剩余字节
            memset(original_phdr_addr + i, '0', original_phdr_size - i);
        }
    }
}

// 更新ELF文件头
void update_elf_header(elf_info_complete_t *info) {
    // 保存原始值用于调试
    Elf64_Off original_phoff = info->ehdr->e_phoff;
    uint16_t original_phnum = info->ehdr->e_phnum;
    
    // 更新ELF文件头
    info->ehdr->e_phoff = info->new_phdr_table_offset;
    info->ehdr->e_phnum += 2;  // 增加了两个新的程序头（.bin段 + 程序头表段）
}