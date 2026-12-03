CC ?= gcc

CPPFLAGS = -D_FILE_OFFSET_BITS=64 -DFUSE_USE_VERSION=31 \
           -include sys/types.h -include stddef.h -include shim.h
CFLAGS = -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -Wno-attributes -O2
FUSE_CFLAGS = $(shell pkg-config fuse3 --cflags)
FUSE_LIBS = $(shell pkg-config fuse3 --libs)

CRYPTO_SOURCES = aes.c cipher.c entropy.c hmac.c kdf.c sha2.c
CRYPTO_HEADERS = aes.h cipher.h entropy.h hmac.h kdf.h sha2.h shim.h

CFS_SOURCES = cfs.c $(CRYPTO_SOURCES)
CFS_HEADERS = cfs.h $(CRYPTO_HEADERS)
TEST_SOURCES = main.c $(CRYPTO_SOURCES)


DIR_CIFRADO ?= .pasta_oculta
MOUNT_POINT ?= mnt

.PHONY: all clean mount unmount

all: cfs teste

cfs: $(CFS_SOURCES) $(CFS_HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(FUSE_CFLAGS) $(CFS_SOURCES) -o $@ $(FUSE_LIBS)

teste: $(TEST_SOURCES) $(CRYPTO_HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(TEST_SOURCES) -o $@

clean:
	rm -f cfs teste

mount: cfs
	mkdir -p $(DIR_CIFRADO)
	mkdir -p $(MOUNT_POINT)
	./cfs $(DIR_CIFRADO) $(MOUNT_POINT) -f -o max_threads=10

unmount:
	fusermount3 -u $(MOUNT_POINT) 2>/dev/null || fusermount -u $(MOUNT_POINT) 2>/dev/null || true
