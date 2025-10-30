#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "config_parser.h"
#include "error_handler.h"

// 错误处理宏
#define ERROR_WITH_CODE(msg, code) do { \
    set_error(code, msg); \
    exit(code); \
} while(0)

// 解析命令行参数
int parse_command_line(int argc, char *argv[], config_t *config) {
    // 初始化配置
    memset(config, 0, sizeof(config_t));
    
    // 默认值
    strcpy(config->insert_type, "before");
    strcpy(config->excluded_registers, "");
    
    // 定义长选项
    static struct option long_options[] = {
        {"function", required_argument, 0, 'f'},
        {"payload", required_argument, 0, 'p'},
        {"type", required_argument, 0, 't'},
        {"register", required_argument, 0, 'r'},
        {"output", required_argument, 0, 'o'},
        {"help", no_argument, 0, 'h'},
        {"config", required_argument, 0, 'c'},
        {0, 0, 0, 0}
    };
    
    int opt;
    int option_index = 0;
    
    while ((opt = getopt_long(argc, argv, "f:p:t:r:o:hc:", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'f':
                strncpy(config->function_name, optarg, sizeof(config->function_name) - 1);
                break;
            case 'p':
                strncpy(config->payload_file, optarg, sizeof(config->payload_file) - 1);
                break;
            case 't':
                if (strcmp(optarg, "before") == 0 || strcmp(optarg, "after") == 0) {
                    strncpy(config->insert_type, optarg, sizeof(config->insert_type) - 1);
                } else {
                    fprintf(stderr, "Error: insert type must be 'before' or 'after'\n");
                    return -1;
                }
                break;
            case 'r':
                strncpy(config->excluded_registers, optarg, sizeof(config->excluded_registers) - 1);
                break;
            case 'o':
                strncpy(config->output_file, optarg, sizeof(config->output_file) - 1);
                break;
            case 'c':
                // 配置文件模式
                return parse_config_file(optarg, config);
            case 'h':
                print_usage(argv[0]);
                return 1;
            default:
                print_usage(argv[0]);
                return -1;
        }
    }
    
    // 剩余参数是目标二进制文件
    if (optind < argc) {
        strncpy(config->target_binary, argv[optind], sizeof(config->target_binary) - 1);
    } else {
        fprintf(stderr, "Error: target binary file is required\n");
        print_usage(argv[0]);
        return -1;
    }
    
    // 验证必需参数
    if (strlen(config->function_name) == 0) {
        ERROR_WITH_CODE("Function name is required",ERR_INVALID_CONFIG );
        return -1;
    }
    if (strlen(config->payload_file) == 0) {
        ERROR_WITH_CODE("Payload file is required", ERR_INVALID_CONFIG);
        return -1;
    }
    if (strlen(config->output_file) == 0) {
        ERROR_WITH_CODE("Output file is required", ERR_INVALID_CONFIG);
        return -1;
    }
    
    return 0;
}

// 解析JSON配置文件
int parse_config_file(const char *config_file, config_t *config) {
    printf("Parsing configuration file: %s\n", config_file);
    
    FILE *file = fopen(config_file, "r");
    if (!file) {
        fprintf(stderr, "Error: cannot open config file %s\n", config_file);
        return -1;
    }
    
    fseek(file, 0, SEEK_END);
    long file_size = ftell(file);
    fseek(file, 0, SEEK_SET);
    
    char *json_data = malloc(file_size + 1);
    if (!json_data) {
        fclose(file);
        fprintf(stderr, "Error: memory allocation failed\n");
        return -1;
    }
    
    size_t read_size = fread(json_data, 1, file_size, file);
    json_data[read_size] = '\0';
    fclose(file);
    
    // 解析JSON
    json_object *root = json_tokener_parse(json_data);
    free(json_data);
    
    if (!root) {
        fprintf(stderr, "Error: invalid JSON format\n");
        return -1;
    }
    
    // 解析目标二进制文件
    json_object *target_binary_obj;
    if (json_object_object_get_ex(root, "target_binary", &target_binary_obj)) {
        strncpy(config->target_binary, json_object_get_string(target_binary_obj), 
                sizeof(config->target_binary) - 1);
    } else {
        fprintf(stderr, "Error: target_binary not found in config\n");
        json_object_put(root);
        return -1;
    }
    
    // 解析重写规则数组
    json_object *rewrite_rules_obj;
    if (json_object_object_get_ex(root, "rewrite_rules", &rewrite_rules_obj)) {
        int array_len = json_object_array_length(rewrite_rules_obj);
        if (array_len == 0) {
            fprintf(stderr, "Error: rewrite_rules array is empty\n");
            json_object_put(root);
            return -1;
        }
        
        // 只处理第一个规则（可以扩展为处理多个）
        json_object *rule_obj = json_object_array_get_idx(rewrite_rules_obj, 0);
        
        // 解析函数名
        json_object *function_name_obj;
        if (json_object_object_get_ex(rule_obj, "function_name", &function_name_obj)) {
            strncpy(config->function_name, json_object_get_string(function_name_obj),
                    sizeof(config->function_name) - 1);
        } else {
            fprintf(stderr, "Error: function_name not found in rewrite rule\n");
            json_object_put(root);
            return -1;
        }
        
        // 解析payload文件
        json_object *payload_file_obj;
        if (json_object_object_get_ex(rule_obj, "payload_file", &payload_file_obj)) {
            strncpy(config->payload_file, json_object_get_string(payload_file_obj),
                    sizeof(config->payload_file) - 1);
        } else {
            fprintf(stderr, "Error: payload_file not found in rewrite rule\n");
            json_object_put(root);
            return -1;
        }
        
        // 解析插入类型
        json_object *insert_type_obj;
        if (json_object_object_get_ex(rule_obj, "insert_type", &insert_type_obj)) {
            strncpy(config->insert_type, json_object_get_string(insert_type_obj),
                    sizeof(config->insert_type) - 1);
        } else {
            strcpy(config->insert_type, "before"); // 默认值
        }
        
        // 解析不保存的寄存器列表
        json_object *register_no_preserve_obj;
        if (json_object_object_get_ex(rule_obj, "register_no_preserve", &register_no_preserve_obj)) {
            int reg_array_len = json_object_array_length(register_no_preserve_obj);
            if (reg_array_len > 0) {
                // 构建逗号分隔的寄存器列表
                char reg_list[256] = "";
                for (int i = 0; i < reg_array_len; i++) {
                    json_object *reg_obj = json_object_array_get_idx(register_no_preserve_obj, i);
                    const char *reg_name = json_object_get_string(reg_obj);
                    
                    if (i > 0) {
                        strcat(reg_list, ",");
                    }
                    strcat(reg_list, reg_name);
                }
                strncpy(config->excluded_registers, reg_list, sizeof(config->excluded_registers) - 1);
            }
        }
    } else {
        fprintf(stderr, "Error: rewrite_rules not found in config\n");
        json_object_put(root);
        return -1;
    }
    
    // 解析输出文件
    json_object *output_file_obj;
    if (json_object_object_get_ex(root, "output_file", &output_file_obj)) {
        strncpy(config->output_file, json_object_get_string(output_file_obj),
                sizeof(config->output_file) - 1);
    } else {
        fprintf(stderr, "Error: output_file not found in config\n");
        json_object_put(root);
        return -1;
    }
    
    json_object_put(root);
    
    printf("Configuration loaded successfully:\n");
    printf("  Target binary: %s\n", config->target_binary);
    printf("  Function name: %s\n", config->function_name);
    printf("  Payload file: %s\n", config->payload_file);
    printf("  Insert type: %s\n", config->insert_type);
    printf("  Excluded registers: %s\n", config->excluded_registers);
    printf("  Output file: %s\n", config->output_file);
    
    return 0;
}

// 打印使用说明
void print_usage(const char *program_name) {
    printf("ELF Binary Rewriter with Multiple Interfaces\n");
    printf("============================================\n");
    printf("Usage:\n");
    printf("  %s <target_binary> [OPTIONS]\n", program_name);
    printf("  %s -c <config_file>\n", program_name);
    printf("\nOptions:\n");
    printf("  -f, --function <name>        Target function name (required)\n");
    printf("  -p, --payload <file>         Payload code file (required)\n");
    printf("  -t, --type <before|after>    Insert type (default: before)\n");
    printf("  -r, --register <registers>   Comma-separated excluded registers\n");
    printf("  -o, --output <file>          Output file (required)\n");
    printf("  -c, --config <file>          Use JSON configuration file\n");
    printf("  -h, --help                   Show this help message\n");
    printf("\nConfiguration File Format (JSON):\n");
    printf("{\n");
    printf("  \"target_binary\": \"target\",\n");
    printf("  \"rewrite_rules\": [\n");
    printf("    {\n");
    printf("      \"function_name\": \"add\",\n");
    printf("      \"payload_file\": \"payload.bin\",\n");
    printf("      \"insert_type\": \"before\",\n");
    printf("      \"register_no_preserve\": [\"rax\"]\n");
    printf("    }\n");
    printf("  ],\n");
    printf("  \"output_file\": \"target_rewrite\"\n");
    printf("}\n");
    printf("\nExamples:\n");
    printf("  %s target -f add -p payload.bin -t before -r rax,rcx -o target_rewritten\n", program_name);
    printf("  %s -c config.json\n", program_name);
}