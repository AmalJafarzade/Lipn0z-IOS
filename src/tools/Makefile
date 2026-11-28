CC_FOR_BUILD ?= cc
CFLAGS_FOR_BUILD ?= -Wall -Wextra -std=c99 -pedantic-errors -O2

C_SRC = $(filter-out timeout_patcher.c,$(wildcard *.c))
C_OBJS = $(patsubst %,$(OBJDIR)/%,$(C_SRC:.c=.c.o))

PWD != pwd

OBJDIR = $(PWD)/obj
GENDIR = $(PWD)/gen

C_OBJS += $(GENDIR)/gen-payload-t7000.c.o $(GENDIR)/gen-payload-t8011.c.o $(GENDIR)/gen-payload-t8012.c.o

all: dirs checkra1npatcher timeout_patcher

dirs:
	mkdir -p $(OBJDIR) $(GENDIR)

$(OBJDIR)/%.c.o: %.c
	$(CC_FOR_BUILD) $(CFLAGS_FOR_BUILD) -c -o $@ $<

checkra1npatcher: $(C_OBJS) $(wildcard *.h)
	$(CC_FOR_BUILD) $(CFLAGS_FOR_BUILD) $(C_OBJS) $(S_OBJS) -o $@

$(GENDIR)/gen-payload-%.c: payloads/%.bin
	echo '#include <stdint.h>' > $@
	cd payloads && xxd -iC $$(echo $< | cut -d/ -f2) | sed -e 's/unsigned int/uint32_t/' -e 's/unsigned char/uint8_t/' >> $@

$(GENDIR)/gen-payload-%.c.o: $(GENDIR)/gen-payload-%.c
	$(CC_FOR_BUILD) $(CFLAGS_FOR_BUILD) -c -o $@ $<

timeout_patcher: $(OBJDIR)/timeout_patcher.c.o
	$(CC_FOR_BUILD) $(CFLAGS_FOR_BUILD) $< -o $@

clean:
	rm -f $(OBJDIR)/*.o $(GENDIR)/*.* checkra1npatcher timeout_patcher

.PHONY: dirs
