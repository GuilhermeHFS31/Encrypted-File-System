#ifndef CFS_H
#define CFS_H

#ifndef FUSE_USE_VERSION
#define FUSE_USE_VERSION 31
#endif

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <fuse.h>

#include "cipher.h"
#include "hmac.h"

#define CFS_SALT_SIZE 32
#define CFS_FILE_METADATA_SIZE \
    (CFS_SALT_SIZE + AES_CTR_IV_LENGTH + HMAC_SHA512_HASH_LENGTH)

#endif /* CFS_H */
