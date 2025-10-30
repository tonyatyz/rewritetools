#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include "config_parser.h"
#include "elf_parser.h"
#include "hook_finder.h"
#include "payload_handler.h"
#include "segment_manager.h"
#include "error_handler.h"

// 扩展的清理函数
void cleanup_extended(elf_info_complete_t *info) {
    if (info->map_addr != MAP_FAILED) {
        munmap(info->map_addr, info->file_size);
    }
    if (info->fd >= 0) close(info->fd);
    if (info->bin_data) free(info->bin_data);
}

int main(int argc, char *argv[]) {
    config_t config;
    reset_error();

    // 解析命令行参数或配置文件
    int parse_result = parse_command_line(argc, argv, &config);
    if (parse_result != 0) {
        if (parse_result == 1) {
            return REWRITE_SUCCESS; // 显示帮助信息后正常退出
        }
        return get_last_error(); // 解析错误
    }
    
    // 使用配置初始化elf_info_complete_t结构
    elf_info_complete_t info = {0};
    strncpy(info.target_function, config.function_name, sizeof(info.target_function) - 1);
    info.target_function[sizeof(info.target_function) - 1] = '\0';
    strncpy(info.hook_timing, config.insert_type, sizeof(info.hook_timing) - 1);
    info.hook_timing[sizeof(info.hook_timing) - 1] = '\0';
    strncpy(info.excluded_registers, config.excluded_registers, sizeof(info.excluded_registers) - 1);
    info.excluded_registers[sizeof(info.excluded_registers) - 1] = '\0';
    
    printf("ELF Binary Rewriter with Multiple Interfaces\n");
    printf("============================================\n");
    printf("Target binary: %s\n", config.target_binary);
    printf("Function name: %s\n", info.target_function);
    printf("Payload file: %s\n", config.payload_file);
    printf("Hook timing: %s\n", info.hook_timing);
    printf("Excluded registers: %s\n", info.excluded_registers);
    printf("Output file: %s\n", config.output_file);
    
    // 验证hook时机参数
    validate_hook_timing(&info);
    
    // 解析排除的寄存器
    parse_excluded_registers(&info);
    
    // 复制原始文件到输出文件
    char command[1024];
    snprintf(command, sizeof(command), "cp \"%s\" \"%s\"", config.target_binary, config.output_file);
    if (system(command) != 0) {
        ERROR_WITH_CODE("Failed to copy target file", ERR_FILE_NOT_FOUND);
        cleanup_extended(&info);
        return get_last_error();
    }
    
    // 解析ELF文件
    parse_elf_file(config.output_file, &info);
    
    // 通过函数名查找hook地址
    find_and_set_hook_by_function(&info);
    
    // 分析hook地址的指令
    analyze_hook_instructions(&info);
    
    // 读取.bin文件
    read_bin_file(config.payload_file, &info);
    
    // 计算新布局
    find_last_load_segment(&info);
    calculate_new_layout(&info);
    
    // 执行操作
    insert_bin_and_create_segments(&info);
    move_phdr_and_add_new_segments(&info);
    update_phdr_segment(&info);
    overwrite_original_phdr(&info);
    update_elf_header(&info);
    
    // 同步文件到磁盘
    if (msync(info.map_addr, info.file_size, MS_SYNC) < 0) {
        perror("msync");
        fprintf(stderr, "Warning: Failed to sync file to disk\n");
    }
    
    printf("\nHook injection completed successfully!\n");
    
    cleanup_extended(&info);
    
    return REWRITE_SUCCESS;
}