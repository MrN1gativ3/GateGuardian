CLANG      := clang
CC         := gcc

BPF_CFLAGS := -O2 -g -target bpf -D__BPF__ -Wall
USER_CFLAGS := -O2 -g -Wall -Wextra

LIBS := -lbpf -lelf -lz

BPF_DIR    := agent/bpf
LOADER_DIR := agent/loader
INC_DIR    := agent/include
RULES_DIR  := agent/rules
RULE_SOURCE := $(if $(wildcard rules/custom/active.ggr),rules/custom/active.ggr,rules/default.ggr)
EMBEDDED_RULES := $(RULES_DIR)/embedded_rules.c

ifeq ($(SANITIZE),1)
TEST_CFLAGS := -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
TEST_LDFLAGS := -fsanitize=address,undefined
else
TEST_CFLAGS := -O2 -g -Wall -Wextra -Werror
TEST_LDFLAGS :=
endif

# Shared header every target depends on (prevents stale object builds).
EVENTS_HDR := $(INC_DIR)/events.h
VMLINUX_HDR := $(BPF_DIR)/vmlinux.h

BPF_OBJS := $(BPF_DIR)/file.bpf.o $(BPF_DIR)/process.bpf.o $(BPF_DIR)/network.bpf.o
LOADERS  := $(LOADER_DIR)/loader
RULE_TOOLS := $(RULES_DIR)/ggrcheck $(RULES_DIR)/ggrpack

all: $(BPF_OBJS) $(LOADERS) $(RULE_TOOLS)

$(EMBEDDED_RULES): $(RULE_SOURCE) tools/embed_rule_source.py $(RULES_DIR)/embedded_rules.h
	python3 tools/embed_rule_source.py $(RULE_SOURCE) $@

$(BPF_DIR)/file.bpf.o: $(BPF_DIR)/file.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR)
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(BPF_DIR)/process.bpf.o: $(BPF_DIR)/process.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR) $(INC_DIR)/exec_policy.h $(INC_DIR)/ggr_exec_policy.h
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(BPF_DIR)/network.bpf.o: $(BPF_DIR)/network.bpf.c $(EVENTS_HDR) $(VMLINUX_HDR)
	$(CLANG) $(BPF_CFLAGS) \
		-I$(BPF_DIR) \
		-c $< -o $@

$(LOADER_DIR)/loader: $(LOADER_DIR)/loader.c $(EVENTS_HDR) $(INC_DIR)/ggr_exec_policy.h $(LOADER_DIR)/output.h $(LOADER_DIR)/normalize.h $(LOADER_DIR)/alerts.c $(LOADER_DIR)/alerts.h $(LOADER_DIR)/enrichment.c $(LOADER_DIR)/enrichment.h $(LOADER_DIR)/file_events.c $(LOADER_DIR)/file_events.h $(LOADER_DIR)/network_events.c $(LOADER_DIR)/network_events.h $(LOADER_DIR)/rule_files.c $(LOADER_DIR)/rule_files.h $(LOADER_DIR)/link_health.c $(LOADER_DIR)/link_health.h $(RULES_DIR)/rule_runtime.c $(RULES_DIR)/rule_runtime.h $(RULES_DIR)/rule_pack.c $(RULES_DIR)/rule_parse.c $(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c $(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c $(EMBEDDED_RULES) $(RULES_DIR)/embedded_rules.h
	$(CC) $(USER_CFLAGS) \
		-I$(RULES_DIR) -o $@ $< $(LOADER_DIR)/alerts.c \
		$(LOADER_DIR)/enrichment.c $(LOADER_DIR)/file_events.c \
		$(LOADER_DIR)/network_events.c $(LOADER_DIR)/rule_files.c \
		$(LOADER_DIR)/link_health.c \
		$(RULES_DIR)/rule_runtime.c \
		$(RULES_DIR)/rule_pack.c $(RULES_DIR)/rule_parse.c \
		$(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c \
		$(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c \
		$(EMBEDDED_RULES) $(LIBS) -lcrypto

$(RULES_DIR)/ggrcheck: $(RULES_DIR)/ggrcheck.c $(RULES_DIR)/rule_parse.c $(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c $(RULES_DIR)/rules.h $(RULES_DIR)/rules_internal.h
	$(CC) $(USER_CFLAGS) -I$(RULES_DIR) -o $@ \
		$(RULES_DIR)/ggrcheck.c $(RULES_DIR)/rule_parse.c \
		$(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c

$(RULES_DIR)/ggrpack: $(RULES_DIR)/ggrpack.c $(LOADER_DIR)/rule_files.c $(RULES_DIR)/rule_pack.c $(RULES_DIR)/rule_parse.c $(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c $(RULES_DIR)/rules.h $(RULES_DIR)/rules_internal.h
	$(CC) $(USER_CFLAGS) -I$(RULES_DIR) -I$(LOADER_DIR) -o $@ \
		$(RULES_DIR)/ggrpack.c $(LOADER_DIR)/rule_files.c \
		$(RULES_DIR)/rule_pack.c $(RULES_DIR)/rule_parse.c \
		$(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c -lcrypto

clean:
	rm -f $(BPF_DIR)/*.o
	rm -f $(LOADERS)
	rm -f $(RULES_DIR)/rule_parse_test
	rm -f $(RULES_DIR)/rule_compile_test
	rm -f $(RULES_DIR)/rule_engine_test
	rm -f $(RULES_DIR)/rule_sequence_test
	rm -f $(RULES_DIR)/rule_pack_test
	rm -f $(RULES_DIR)/rule_parity_test
	rm -f $(RULES_DIR)/rule_runtime_test
	rm -f $(RULE_TOOLS)
	rm -f $(LOADER_DIR)/alerts_test
	rm -f $(LOADER_DIR)/rule_files_test
	rm -f $(LOADER_DIR)/link_health_test
	rm -f $(EMBEDDED_RULES)

rule-parse-test: $(RULES_DIR)/rule_parse_test
	./$(RULES_DIR)/rule_parse_test

rule-compile-test: $(RULES_DIR)/rule_compile_test
	./$(RULES_DIR)/rule_compile_test

rule-tests: rule-parse-test rule-compile-test

rule-engine-test: $(RULES_DIR)/rule_engine_test
	./$(RULES_DIR)/rule_engine_test

rule-tests: rule-engine-test

rule-sequence-test: $(RULES_DIR)/rule_sequence_test
	./$(RULES_DIR)/rule_sequence_test

rule-tests: rule-sequence-test

rule-pack-test: $(RULES_DIR)/rule_pack_test
	./$(RULES_DIR)/rule_pack_test

rule-tests: rule-pack-test

rule-parity-test: $(RULES_DIR)/rule_parity_test
	./$(RULES_DIR)/rule_parity_test

rule-tests: rule-parity-test

rule-runtime-test: $(RULES_DIR)/rule_runtime_test
	./$(RULES_DIR)/rule_runtime_test

rule-tests: rule-runtime-test

alert-test: $(LOADER_DIR)/alerts_test
	./$(LOADER_DIR)/alerts_test

rule-tests: alert-test

rule-files-test: $(LOADER_DIR)/rule_files_test
	./$(LOADER_DIR)/rule_files_test

rule-tests: rule-files-test

link-health-test: $(LOADER_DIR)/link_health_test
	./$(LOADER_DIR)/link_health_test

rule-tests: link-health-test

ggrpack-cli-test: $(RULES_DIR)/ggrpack
	python3 tests/ggrpack_cli.py

rule-tests: ggrpack-cli-test

$(LOADER_DIR)/rule_files_test: $(LOADER_DIR)/rule_files_test.c $(LOADER_DIR)/rule_files.c $(LOADER_DIR)/rule_files.h
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -I$(LOADER_DIR) -o $@ \
		$(LOADER_DIR)/rule_files_test.c $(LOADER_DIR)/rule_files.c $(TEST_LDFLAGS)

$(LOADER_DIR)/link_health_test: $(LOADER_DIR)/link_health_test.c $(LOADER_DIR)/link_health.c $(LOADER_DIR)/link_health.h
	$(CC) $(TEST_CFLAGS) -I$(LOADER_DIR) -o $@ \
		$(LOADER_DIR)/link_health_test.c $(LOADER_DIR)/link_health.c $(TEST_LDFLAGS)

$(LOADER_DIR)/alerts_test: $(LOADER_DIR)/alerts_test.c $(LOADER_DIR)/alerts.c
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -I$(INC_DIR) -I$(LOADER_DIR) \
		-o $@ $(LOADER_DIR)/alerts_test.c $(LOADER_DIR)/alerts.c $(TEST_LDFLAGS)

$(RULES_DIR)/rule_runtime_test: $(RULES_DIR)/rule_runtime_test.c
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -I$(INC_DIR) -I$(LOADER_DIR) \
		-o $@ $(RULES_DIR)/rule_runtime_test.c $(RULES_DIR)/rule_runtime.c \
		$(RULES_DIR)/rule_pack.c $(RULES_DIR)/rule_parse.c \
		$(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c \
		$(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c \
		$(TEST_LDFLAGS) -lcrypto

$(RULES_DIR)/rule_parity_test: $(RULES_DIR)/rule_parity_test.c $(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -I$(INC_DIR) -I$(LOADER_DIR) \
		-o $@ $(RULES_DIR)/rule_parity_test.c $(RULES_DIR)/rule_parse.c \
		$(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c \
		$(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c $(TEST_LDFLAGS)

$(RULES_DIR)/rule_pack_test: $(RULES_DIR)/rule_pack_test.c
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -o $@ \
		$(RULES_DIR)/rule_pack_test.c $(RULES_DIR)/rule_pack.c \
		$(RULES_DIR)/rule_parse.c $(RULES_DIR)/rule_schema.c \
		$(RULES_DIR)/rule_compile.c $(TEST_LDFLAGS) -lcrypto

$(RULES_DIR)/rule_sequence_test: $(RULES_DIR)/rule_sequence_test.c $(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -I$(INC_DIR) -I$(LOADER_DIR) \
		-o $@ $(RULES_DIR)/rule_sequence_test.c $(RULES_DIR)/rule_parse.c \
		$(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c \
		$(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c $(TEST_LDFLAGS)

$(RULES_DIR)/rule_engine_test: $(RULES_DIR)/rule_engine_test.c $(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -I$(INC_DIR) -I$(LOADER_DIR) \
		-o $@ $(RULES_DIR)/rule_engine_test.c $(RULES_DIR)/rule_parse.c \
		$(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c \
		$(RULES_DIR)/rule_event.c $(RULES_DIR)/rule_engine.c $(TEST_LDFLAGS)

$(RULES_DIR)/rule_parse_test: $(RULES_DIR)/rule_parse_test.c $(RULES_DIR)/rule_parse.c $(RULES_DIR)/rules.h $(RULES_DIR)/rules_internal.h
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -o $@ $(RULES_DIR)/rule_parse_test.c $(RULES_DIR)/rule_parse.c $(TEST_LDFLAGS)

$(RULES_DIR)/rule_compile_test: $(RULES_DIR)/rule_compile_test.c $(RULES_DIR)/rule_parse.c $(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c $(RULES_DIR)/rules.h $(RULES_DIR)/rules_internal.h
	$(CC) $(TEST_CFLAGS) -I$(RULES_DIR) -o $@ $(RULES_DIR)/rule_compile_test.c $(RULES_DIR)/rule_parse.c $(RULES_DIR)/rule_schema.c $(RULES_DIR)/rule_compile.c $(TEST_LDFLAGS)

.PHONY: all clean rule-parse-test rule-compile-test rule-engine-test \
	rule-sequence-test rule-pack-test rule-parity-test rule-runtime-test \
	alert-test rule-files-test link-health-test ggrpack-cli-test rule-tests
