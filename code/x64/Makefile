CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -g
LIBS = -lcapstone -ljson-c

SRCS = main.c config_parser.c elf_parser.c hook_finder.c payload_handler.c segment_manager.c error_handler.c
OBJS = $(SRCS:.c=.o)
TARGET = binary_rewriter

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

install-deps:
	# Ubuntu/Debian
	sudo apt-get install libcapstone-dev libjson-c-dev
	# CentOS/RHEL
	# sudo yum install capstone-devel json-c-devel