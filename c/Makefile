CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L
SRCS := $(wildcard src/*.c)
BIN := usbguardian
LIBS :=

ifeq ($(OS),Windows_NT)
  BIN := usbguardian.exe
  LIBS := -lsetupapi -lcfgmgr32 -lgdi32 -luser32 -ladvapi32 -liphlpapi -lnetapi32
endif

.PHONY: all test clean

all: $(BIN)

$(BIN): $(SRCS) src/ug.h
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LIBS)

test: $(BIN)
	./$(BIN) self-test

clean:
	rm -f usbguardian usbguardian.exe
