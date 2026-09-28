CLANG      := clang
CC         := gcc

BPF_CFLAGS := -O2 -g -target bpf -D__BPF__ -Wall
USER_CFLAGS := -O2 -g -Wall -Wextra

LIBS := -lbpf -lelf -lz

BPF_DIR    := agent/bpf
LOADER_DIR := agent/loader
INC_DIR    := agent/include

# Shared header every target depends on (prevents stale object builds).
EVENTS_HDR := $(INC_DIR)/events.h
VMLINUX_HDR := $(BPF_DIR)/vmlinux.h

BPF_OBJS := $(BPF_DIR)/file.bpf.o $(BPF_DIR)/process.bpf.o
LOADERS  := $(LOADER_DIR)/loader $(LOADER_DIR)/file_event_loader

all: $(BPF_OBJS) $(LOADERS)

$(BPF_DIR)/file.bpf.o: $(BPF_DIR)/file.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR)
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(BPF_DIR)/process.bpf.o: $(BPF_DIR)/process.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR)
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(LOADER_DIR)/loader: $(LOADER_DIR)/loader.c $(EVENTS_HDR)
	$(CC) $(USER_CFLAGS) \
		-o $@ $< $(LIBS)

$(LOADER_DIR)/file_event_loader: $(LOADER_DIR)/file_event_loader.c $(EVENTS_HDR)
	$(CC) $(USER_CFLAGS) \
		-o $@ $< $(LIBS)

clean:
	rm -f $(BPF_DIR)/*.o
	rm -f $(LOADERS)

.PHONY: all clean
