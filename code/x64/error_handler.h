#ifndef ERROR_HANDLER_H
#define ERROR_HANDLER_H

// 错误代码枚举
typedef enum {
    REWRITE_SUCCESS = 0,           // Success
    ERR_FILE_NOT_FOUND = 1,        // No file found
    ERR_SYMBOL_NOT_FOUND = 2,      // No function found
    ERR_INVALID_ELF = 3,           // Invalid ELF file
    ERR_ARCH_NOT_SUPPORTED = 4,    // Not supported arch
    ERR_MEMORY_ALLOCATION = 5,     // Memory allocation failed
    ERR_INVALID_CONFIG = 6,        // Invalid configuration
    ERR_HOOK_FAILED = 7,           // Hook injection failed
    ERR_SEGMENT_NOT_FOUND = 8,     // Segment not found
    ERR_DISASSEMBLY_FAILED = 9     // Disassembly failed
} rewrite_error_t;

// 错误处理函数声明
void set_error(rewrite_error_t error_code, const char* context);
rewrite_error_t get_last_error(void);
void reset_error(void);

// 错误消息
extern const char* error_messages[];

// 错误处理宏
#define ERROR_WITH_CODE(msg, code) do { \
    set_error(code, msg); \
    exit(code); \
} while(0)

#endif