# Builds each kernel module. Run it through build.sh, which has the toolchain.
ARCHES = tv6m
MODULES = call fault selftest threshold

CC = arm-none-eabi-gcc
CFLAGS = -Os -std=c99 -Wall -Wextra -Werror -ffreestanding -fno-common -fno-builtin \
	-fno-exceptions -fno-unwind-tables -fno-asynchronous-unwind-tables \
	-ffunction-sections -fdata-sections -mthumb -mword-relocations -mfloat-abi=soft \
	-Iinclude
LDFLAGS = -nostdlib -nostartfiles -Wl,-q -Wl,--gc-sections -T kernel.ld
FLAGS_tv6m = -mcpu=cortex-m0plus

OMMS = $(foreach a,$(ARCHES),$(foreach m,$(MODULES),build/$(m)-$(a).omm))

all: $(OMMS)

define KERNEL
build/$(1)-$(2).elf: src/$(1).c $(wildcard include/*.h) kernel.ld | build
	$$(CC) $$(CFLAGS) $$(FLAGS_$(2)) $$(LDFLAGS) -o $$@ src/$(1).c -lgcc

build/$(1)-$(2).omm: build/$(1)-$(2).elf ../tools/ommod.py
	python3 ../tools/ommod.py $(2)=build/$(1)-$(2).elf $$@
endef
$(foreach a,$(ARCHES),$(foreach m,$(MODULES),$(eval $(call KERNEL,$(m),$(a)))))

build:
	mkdir -p build

.PRECIOUS: build/%.elf
.PHONY: all
