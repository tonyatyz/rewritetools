#include <stdio.h>
#include <string.h>
#include "error_handler.h"

// 全局错误代码
static rewrite_error_t current_error = REWRITE_SUCCESS;

// 错误消息映射
const char* error_messages[] = {
    "Success",                              // REWRITE_SUCCESS
    "File not found",                       // ERR_FILE_NOT_FOUND
    "Symbol not found",                     // ERR_SYMBOL_NOT_FOUND
    "Invalid ELF file",                     // ERR_INVALID_ELF
    "Architecture not supported",           // ERR_ARCH_NOT_SUPPORTED
    "Memory allocation failed",             // ERR_MEMORY_ALLOCATION
    "Invalid configuration",                // ERR_INVALID_CONFIG
    "Hook injection failed",                // ERR_HOOK_FAILED
    "Segment not found",                    // ERR_SEGMENT_NOT_FOUND
    "Disassembly failed"                    // ERR_DISASSEMBLY_FAILED
};

// 设置错误代码并输出错误信息
void set_error(rewrite_error_t error_code, const char* context) {
    current_error = error_code;
    if (error_code != REWRITE_SUCCESS) {
        fprintf(stderr, "Error %d: %s", error_code, error_messages[error_code]);
        if (context && strlen(context) > 0) {
            fprintf(stderr, " (%s)", context);
        }
        fprintf(stderr, "\n");
    }
}

// 获取当前错误代码
rewrite_error_t get_last_error(void) {
    return current_error;
}

// 重置错误代码
void reset_error(void) {
    current_error = REWRITE_SUCCESS;
}