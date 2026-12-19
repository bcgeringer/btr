PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
MANDIR  ?= $(PREFIX)/share/man/man8
DESTDIR ?=

CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wshadow -Wformat=2
LDLIBS  += -lpthread -lm

SRC := $(wildcard src/*.c)
OBJ := $(SRC:.c=.o)

btr: $(OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

src/%.o: src/%.c src/btr.h src/probe.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

install: btr
	install -Dm755 btr $(DESTDIR)$(BINDIR)/btr
	install -Dm644 btr.8 $(DESTDIR)$(MANDIR)/btr.8

# Optional: lets btr use raw sockets on systems whose ping_group_range
# forbids unprivileged ICMP. Not needed on current Debian/Ubuntu/Arch.
setcap:
	setcap cap_net_raw+ep $(DESTDIR)$(BINDIR)/btr

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/btr $(DESTDIR)$(MANDIR)/btr.8

check: btr
	sh tests/smoke.sh ./btr

clean:
	rm -f btr $(OBJ)

.PHONY: install setcap uninstall check clean
