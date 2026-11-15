#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <string.h>

#include "kdf.h"
#include "entropy.h"
#include "sha2.h"



int key_derivation_function(const char *password, size_t password_len, 
                   const uint8_t *salt, 
                   uint8_t *key_aes, uint8_t *key_hmac)
{
    SHA2_CTX ctx;
    uint8_t final_hash[64];

    SHA512Init(&ctx);

    SHA512Update(&ctx, (const uint8_t*) password, password_len);
    SHA512Update(&ctx, salt, 32);

    SHA512Final(final_hash, &ctx);
    memcpy(key_aes, final_hash, 32);
    memcpy(key_hmac, final_hash + 32, 32);


    memset(final_hash, 0, sizeof(final_hash));
    return 0;
}

