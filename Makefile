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

BPF_OBJS := $(BPF_DIR)/file.bpf.o $(BPF_DIR)/process.bpf.o $(BPF_DIR)/network.bpf.o
LOADERS  := $(LOADER_DIR)/loader

all: $(BPF_OBJS) $(LOADERS)

$(BPF_DIR)/file.bpf.o: $(BPF_DIR)/file.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR)
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(BPF_DIR)/process.bpf.o: $(BPF_DIR)/process.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR) $(INC_DIR)/exec_policy.h
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(BPF_DIR)/network.bpf.o: $(BPF_DIR)/network.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR)
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(LOADER_DIR)/loader: $(LOADER_DIR)/loader.c $(EVENTS_HDR) $(LOADER_DIR)/output.h $(LOADER_DIR)/normalize.h $(LOADER_DIR)/alerts.c $(LOADER_DIR)/alerts.h $(LOADER_DIR)/enrichment.c $(LOADER_DIR)/enrichment.h $(LOADER_DIR)/detection.c $(LOADER_DIR)/detection.h $(LOADER_DIR)/file_events.c $(LOADER_DIR)/file_events.h $(LOADER_DIR)/network_events.c $(LOADER_DIR)/network_events.h
	$(CC) $(USER_CFLAGS) \
		-o $@ $< $(LOADER_DIR)/alerts.c $(LOADER_DIR)/detection.c $(LOADER_DIR)/enrichment.c $(LOADER_DIR)/file_events.c $(LOADER_DIR)/network_events.c $(LIBS)

clean:
	rm -f $(BPF_DIR)/*.o
	rm -f $(LOADERS)

.PHONY: all clean
