# Build: make MPY_DIR=/path/to/micropython-v1.29.0 CFLAGS_EXTRA="-I../p2/stubs -ffreestanding -Os"   (-O2: the same speed, 4.4 KB more)
MPY_DIR ?= ../../../micropython
MOD = lsp
SRC = lsp.c
ARCH = armv6m
LINK_RUNTIME = 1
include $(MPY_DIR)/py/dynruntime.mk
