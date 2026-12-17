UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  CC = cc
  CFLAGS = -O2 -std=c11 -Wall -Wno-deprecated-declarations \
           -I/opt/homebrew/opt/openssl@3/include \
           -I/opt/homebrew/include \
           -I/opt/homebrew/opt/gmp/include
  LDFLAGS = -L/opt/homebrew/opt/openssl@3/lib \
            -L/opt/homebrew/lib \
            -L/opt/homebrew/opt/gmp/lib \
            -lcrypto -lpbc -lgmp -lm
else
  CC = gcc
  CFLAGS = -O2 -std=c11 -Wall -Wno-deprecated-declarations \
           -I/usr/local/include
  LDFLAGS = -L/usr/local/lib -Wl,-rpath,/usr/local/lib \
            -lcrypto -lpbc -lgmp -lm
endif

all: bench_device_all bench_gateway_all bench_r2_experiments

bench_device_all: bench_device_all.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

bench_gateway_all: bench_gateway_all.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

bench_r2_experiments: bench_r2_experiments.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f bench_device_all bench_gateway_all bench_r2_experiments
