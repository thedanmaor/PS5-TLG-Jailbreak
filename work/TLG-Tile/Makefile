VERSION := $(shell cat VERSION)
BUILD := build
DIST := dist
PYTHON ?= python3

ifndef PS5_PAYLOAD_SDK
$(error PS5_PAYLOAD_SDK is undefined; set it to a ps5-payload-sdk checkout/toolchain)
endif

TARGET := ps5
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

CC := $(PS5_PAYLOAD_SDK)/bin/prospero-clang
STRIP := $(PS5_PAYLOAD_SDK)/bin/prospero-strip
CFLAGS := -O2 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -I$(BUILD)/gen -Isrc -DTLG_VERSION=\"$(VERSION)\"
LDLIBS := -lSceUserService -lSceSystemService -lSceAppInstUtil

PAGE_SRC := $(shell find page -type f) VERSION
GEN := $(BUILD)/gen/page_assets.c $(BUILD)/gen/icon0.c
SRC := src/main.c src/http.c src/manifest.c src/log.c src/tile.c src/util.c
OBJ := $(patsubst src/%.c,$(BUILD)/obj/%.o,$(SRC)) $(BUILD)/obj/gen/page_assets.o $(BUILD)/obj/gen/icon0.o

CRT_DIR := third_party/sdk-crt
CRT_NAMES := crt syscall klog nid kernel rtld rtld_so rtld_sprx rtld_payload rtld_dlfcn mdbg patch kernel_procio kernel_iommu _start
CRT_OBJ := $(addprefix $(BUILD)/crt/,$(addsuffix .o,$(CRT_NAMES)))
CRT1 := $(BUILD)/crt/crt1.o
CRT_CC := $(PS5_PAYLOAD_SDK)/bin/clang
CRT_LD := $(shell $(PS5_PAYLOAD_SDK)/bin/prospero-llvm-config --bindir 2>/dev/null)/ld.lld
CRT_CFLAGS := -ffreestanding -fno-builtin -nostdlib -fPIC -target x86_64-sie-ps5 -fno-plt -fno-stack-protector \
              -fvisibility-nodllstorageclass=default -Wall -fms-extensions -Wno-microsoft-anon-tag -O1

ELF := $(BUILD)/tlg-tile-installer.elf

.PHONY: all clean page

all: $(DIST)/tlg-tile-installer.elf

page: $(BUILD)/page/cache.appcache

$(BUILD)/page/cache.appcache: $(PAGE_SRC) tools/gen_page.py
	$(PYTHON) tools/gen_page.py

$(BUILD)/gen/page_assets.c: $(BUILD)/page/cache.appcache tools/gen_assets.py
	$(PYTHON) tools/gen_assets.py $(BUILD)/page $@ g_page_assets

$(BUILD)/gen/icon0.c: assets/icon0.png tools/gen_icon.py
	$(PYTHON) tools/gen_icon.py assets/icon0.png $@

$(BUILD)/obj/%.o: src/%.c $(wildcard src/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD)/obj/gen/%.o: $(BUILD)/gen/%.c $(wildcard src/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c -o $@ $<

$(CRT1): $(CRT_OBJ)
	$(CRT_LD) -m elf_x86_64 -r -o $@ $^

$(BUILD)/crt/%.o: $(CRT_DIR)/%.c $(wildcard $(CRT_DIR)/*.h)
	@mkdir -p $(dir $@)
	$(CRT_CC) -c $(CRT_CFLAGS) -o $@ $<

$(BUILD)/crt/%.o: $(CRT_DIR)/%.S $(wildcard $(CRT_DIR)/*.h)
	@mkdir -p $(dir $@)
	$(CRT_CC) -c $(CRT_CFLAGS) -masm=intel -o $@ $<

$(ELF): $(OBJ) $(CRT1)
	$(CC) $(CFLAGS) -nostartfiles -o $@ $(OBJ) $(CRT1) $(LDLIBS)

$(DIST)/tlg-tile-installer.elf: $(ELF)
	@mkdir -p $(DIST)
	cp $< $@
	$(STRIP) $@

clean:
	rm -rf $(BUILD) $(DIST)
