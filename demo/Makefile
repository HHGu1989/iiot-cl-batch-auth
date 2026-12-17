CC ?= cc
CFLAGS = -O2 -Wall -Wextra -Wno-deprecated-declarations -std=c11

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  OPENSSL_PREFIX := $(shell brew --prefix openssl@3 2>/dev/null || echo /opt/homebrew/opt/openssl@3)
  CPPFLAGS += -I$(OPENSSL_PREFIX)/include
  LDFLAGS  += -L$(OPENSSL_PREFIX)/lib
endif

LIBS = -lcrypto -lm

all: demo_gateway demo_device

demo_gateway: demo_gateway.c proto_common.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ demo_gateway.c $(LDFLAGS) $(LIBS)

demo_device: demo_device.c proto_common.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ demo_device.c $(LDFLAGS) $(LIBS)

clean:
	rm -f demo_gateway demo_device

.PHONY: all clean
