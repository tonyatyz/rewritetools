#ifndef CONFIG_PARSER_H
#define CONFIG_PARSER_H

#include <getopt.h>
#include <json-c/json.h>

// 配置结构体
typedef struct {
    char target_binary[256];
    char function_name[256];
    char payload_file[256];
    char insert_type[16];
    char excluded_registers[256];
    char output_file[256];
} config_t;

// 函数声明
int parse_command_line(int argc, char *argv[], config_t *config);
int parse_config_file(const char *config_file, config_t *config);
void print_usage(const char *program_name);

#endif