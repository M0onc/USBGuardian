CLANG ?= clang
ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
INCLUDES := -I/usr/include -I/usr/include/bpf

all: usb_guard.bpf.o ug-ebpf

usb_guard.bpf.o: usb_guard.bpf.c
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) $(INCLUDES) -c $< -o $@

ug-ebpf: loader.c
	$(CC) -O2 -Wall -Wextra -o $@ loader.c -lbpf

clean:
	rm -f usb_guard.bpf.o ug-ebpf

.PHONY: all clean
