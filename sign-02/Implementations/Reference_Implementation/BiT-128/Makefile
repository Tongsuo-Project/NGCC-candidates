# Copyright (c) 2026 Hang Zhang.

IMPLEMENTATION := ref
PARAMETER_SET := 128
include ../../common/build.mk

.PHONY: precompcheck precomp-clean
check: precompcheck
precompcheck: test/test_precomp.c $(OBJS)
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(OBJS) -Wl,--wrap=get_random_number $(LDLIBS) -o $@
	$(RUNNER) ./precompcheck
precomp-clean:
	rm -f precompcheck
clean: precomp-clean
