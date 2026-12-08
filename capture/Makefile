CC := gcc
CFLAGS := -Wall -Wextra -O2
LDLIBS := -lpcap -lm

CAPTURE_SOURCES := sniff.c features.c flow_table.c time_utils.c
TEST_BINARY := tests/test_capture
TEST_SOURCES := tests/test_capture.c flow_table.c time_utils.c features.c

.PHONY: all sniffer test clean

all: sniffer

sniffer: $(CAPTURE_SOURCES)
	$(CC) $(CFLAGS) $(CAPTURE_SOURCES) $(LDLIBS) -o sniffer

test:
	mkdir -p tests
	$(CC) $(CFLAGS) $(TEST_SOURCES) -lm -o $(TEST_BINARY)
	./$(TEST_BINARY)

clean:
	rm -f sniffer $(TEST_BINARY)
