CLANG      := clang
CC         := gcc

BPF_CFLAGS := -O2 -g -target bpf
USER_CFLAGS := -O2 -g

LIBS := -lbpf -lelf -lz

BPF_DIR := agent/bpf
LOADER_DIR := agent/loader

all: $(BPF_DIR)/file.bpf.o $(BPF_DIR)/process.bpf.o $(LOADER_DIR)/loader

$(BPF_DIR)/file.bpf.o: $(BPF_DIR)/file.bpf.c
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(BPF_DIR)/process.bpf.o: $(BPF_DIR)/process.bpf.c
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@


$(LOADER_DIR)/loader: $(LOADER_DIR)/loader.c
	$(CC) $(USER_CFLAGS) \
		-o $@ $< $(LIBS)

clean:
	rm -f $(BPF_DIR)/*.o
	rm -f $(LOADER_DIR)/loader

.PHONY: all clean
