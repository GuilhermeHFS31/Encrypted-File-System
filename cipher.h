#ifndef CIPHER_H
#define CIPHER_H

#include <stddef.h>
#include <stdint.h>

#define AES256_KEY_LENGTH 32
#define AES_CTR_IV_LENGTH 16

extern uint8_t key_aes_name[32];
extern uint8_t key_hmac_name[32];

void crypto_encrypt_aes256_ctr(const uint8_t *key_aes,
                               const uint8_t *iv,
                               uint8_t *buffer,
                               size_t size);

void crypto_decrypt_aes256_ctr(const uint8_t *key_aes,
                               const uint8_t *iv,
                               uint8_t *buffer,
                               size_t size);

int cipher_name(const char *name, char *out_hex);

int decipher_name(const char* in_hex, char* name);

void name_key_derivation(const char *password);

void bin_to_hex(const uint8_t *in, size_t len, char *out);

int hex_to_bin(const char *in, uint8_t *out, size_t *out_len);

#endif
