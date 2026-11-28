# Makefile for the hardened gateway message-assembly layer.
#
#   make            strict + sanitized build, run unit/differential tests
#   make test       same as above
#   make bench      throughput comparison (sanitizers off)
#   make poc        run the vulnerable-vs-hardened PoC (expect legacy abort
#                   under ASan; run `make poc-plain` for the canary view)
#   make all-targets build every binary without running
#   make clean

CC      ?= clang
PYTHON  ?= python3
STD      = -std=c99
WARN     = -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion \
           -Wcast-align -Wstrict-prototypes -Wmissing-prototypes \
           -Wpointer-arith -Wformat=2
OPT      = -O2
SAN      = -fsanitize=address,undefined -fno-omit-frame-pointer
INCLUDES = -Iinclude -Idemo
CFLAGS  ?= $(STD) $(WARN) $(OPT) $(SAN) -g

BUILD = build
LIB_SRC   = src/msgbuf.c
DEMO_SRC  = demo/report_proto.c demo/legacy_builder.c demo/safe_builder.c
TEST_SRC  = tests/test_msgbuf.c
BENCH_SRC = tests/bench.c

.PHONY: all test clean bench poc poc-plain all-targets

all: test

$(BUILD):
	mkdir -p $(BUILD)

# Unit + differential tests (the default gate). Links the legacy reference
# for byte-equivalence checks; the vulnerable builders are never invoked by
# the fuzz/differential tests, only by the separate PoC binary.
$(BUILD)/test_msgbuf: $(LIB_SRC) $(TEST_SRC) demo/report_proto.c \
                      demo/safe_builder.c demo/legacy_builder.c | $(BUILD)
	$(CC) $(CFLAGS) $(INCLUDES) $^ -o $@

test: $(BUILD)/test_msgbuf
	@echo "== running tests under $(CC) with ASan+UBSan =="
	ASAN_OPTIONS=detect_leaks=0 ./$(BUILD)/test_msgbuf
	@echo "== running static pattern scanner self-test =="
	$(PYTHON) -I tools/test_scanner.py

# PoC: hardened path is clean; vulnerable path is expected to trip ASan.
$(BUILD)/poc: $(LIB_SRC) demo/poc_main.c $(DEMO_SRC) | $(BUILD)
	$(CC) $(CFLAGS) $(INCLUDES) $^ -o $@

poc: $(BUILD)/poc
	-./$(BUILD)/poc

# PoC without sanitizers: observe canary corruption without an abort.
$(BUILD)/poc-plain: $(LIB_SRC) demo/poc_main.c $(DEMO_SRC) | $(BUILD)
	$(CC) $(STD) $(WARN) -O0 -g $(INCLUDES) $^ -o $@

poc-plain: $(BUILD)/poc-plain
	./$(BUILD)/poc-plain

# Throughput benchmark, sanitizers off.
$(BUILD)/bench: $(LIB_SRC) $(BENCH_SRC) demo/report_proto.c \
                demo/safe_builder.c demo/legacy_builder.c | $(BUILD)
	$(CC) $(STD) $(WARN) -O2 $(INCLUDES) $^ -o $@

bench: $(BUILD)/bench
	./$(BUILD)/bench

# Per-bug-class ASan evidence: run `make poc-asan CASE=b1` (b1|b2|b3|safe).
$(BUILD)/poc_asan: $(LIB_SRC) demo/poc_asan.c demo/report_proto.c \
                   demo/legacy_builder.c demo/safe_builder.c | $(BUILD)
	$(CC) $(CFLAGS) $(INCLUDES) $(LIB_SRC) demo/poc_asan.c \
	      demo/report_proto.c demo/legacy_builder.c demo/safe_builder.c -o $@

POC_CASE ?= safe
poc-asan: $(BUILD)/poc_asan
	-ASAN_OPTIONS=detect_leaks=0 ./$(BUILD)/poc_asan "$(POC_CASE)"

all-targets: $(BUILD)/test_msgbuf $(BUILD)/poc $(BUILD)/poc-plain \
             $(BUILD)/poc_asan $(BUILD)/bench

clean:
	rm -rf $(BUILD)
