#include "elf_parser.h"

// 错误处理宏
#define ERROR_WITH_CODE(msg, code) do { \
    set_error(code, msg); \
    exit(code); \
} while(0)

void parse_elf_file(const char *filename, elf_info_complete_t *info) {
    struct stat st;
    
    // 打开并映射文件
    info->fd = open(filename, O_RDWR);
    if (info->fd < 0) ERROR_WITH_CODE(filename, ERR_FILE_NOT_FOUND);
    
    if (fstat(info->fd, &st) < 0) ERROR_WITH_CODE("fstat failed", ERR_FILE_NOT_FOUND);
    info->file_size = st.st_size;
    
    info->map_addr = mmap(NULL, info->file_size, PROT_READ | PROT_WRITE, MAP_SHARED, info->fd, 0);
    if (info->map_addr == MAP_FAILED) ERROR_WITH_CODE("mmap failed", ERR_MEMORY_ALLOCATION);
    
    // 解析ELF头
    info->ehdr = (Elf64_Ehdr *)info->map_addr;
    
    // 验证ELF文件
    if (info->ehdr->e_ident[EI_MAG0] != ELFMAG0 ||
        info->ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
        info->ehdr->e_ident[EI_MAG2] != ELFMAG2 ||
        info->ehdr->e_ident[EI_MAG3] != ELFMAG3) {
        ERROR_WITH_CODE("ELF magic mismatch", ERR_INVALID_ELF);
    }
    
    if (info->ehdr->e_ident[EI_CLASS] != ELFCLASS64) ERROR_WITH_CODE("Only 64-bit ELF supported", ERR_ARCH_NOT_SUPPORTED);
    
    // 获取程序头表和节头表
    info->phdr_table = (Elf64_Phdr *)(info->map_addr + info->ehdr->e_phoff);
    info->shdr_table = (Elf64_Shdr *)(info->map_addr + info->ehdr->e_shoff);
}

// 获取节名称
const char *get_section_name(elf_info_complete_t *info, int index) {
    if (index == SHN_UNDEF) return "UNDEF";
    
    Elf64_Shdr *shstrtab = &info->shdr_table[info->ehdr->e_shstrndx];
    const char *shstrtab_data = (const char *)(info->map_addr + shstrtab->sh_offset);
    
    return shstrtab_data + info->shdr_table[index].sh_name;
}

// 清理资源
void cleanup(elf_info_complete_t *info) {
    if (info->map_addr != MAP_FAILED) {
        munmap(info->map_addr, info->file_size);
    }
    if (info->fd >= 0) close(info->fd);
}