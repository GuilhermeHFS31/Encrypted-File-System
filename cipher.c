#include "cipher.h"
#include <string.h>
#include "aes.h"
#include "sha2.h"
#include "kdf.h"
#include "entropy.h"
#include "hmac.h"
#include <stdio.h>

uint8_t key_aes_name[32];
uint8_t key_hmac_name[32];

void crypto_encrypt_aes256_ctr(const uint8_t *key_aes,
                               const uint8_t *iv,
                               uint8_t *buffer,
                               size_t size)
{
    struct AES_ctx ctx;

    AES_init_ctx_iv(&ctx, key_aes, iv);

    AES_CTR_xcrypt_buffer(&ctx, buffer, size);

    memset(&ctx, 0, sizeof(ctx));

}


void crypto_decrypt_aes256_ctr(const uint8_t *key_aes,
                               const uint8_t *iv,
                               uint8_t *buffer,
                               size_t size)
{
    // No CTR, o encrypt e o decrypt são iguais
    crypto_encrypt_aes256_ctr(key_aes, iv, buffer, size);
}

void bin_to_hex(const uint8_t *in, size_t len, char *out)
{
    for (size_t i = 0; i < len; i++){
        sprintf(out + (i * 2), "%02x", in[i]);
    }
    out[len * 2] = '\0';
}

int hex_to_bin(const char *in, uint8_t *out, size_t *out_len){
    size_t len = strlen(in);
    if (len % 2 != 0) return -1;

    *out_len = len /2;
    for (size_t i = 0; i< *out_len; i++){
        sscanf(in + (i * 2), "%02hhx", &out[i]);
    }
    return 0;
}

int cipher_name(const char *name, char *out_hex){
    if (!name || !out_hex){
        return -1;
    }
    
    size_t len = strlen(name);
    if (len == 0){
        return -1;
    }

    uint8_t hmac_full[64];
    hmac_sha512(key_hmac_name, 32, (const uint8_t*) name, len, hmac_full);
    
    uint8_t iv_siv[16];
    memcpy(iv_siv, hmac_full, 16);

    uint8_t encrypted_buffer[len];
    memcpy(encrypted_buffer, name, len);
    crypto_encrypt_aes256_ctr(key_aes_name, iv_siv, encrypted_buffer, len);


    bin_to_hex(iv_siv, 16, out_hex);
    bin_to_hex(encrypted_buffer, len, out_hex + 32);

    out_hex[32 + (len * 2)] = '\0';
    return 0;
}

int decipher_name(const char* in_hex, char* name){
    if (!in_hex || !name){
        return -1;
    }

    size_t hex_len = strlen(in_hex);
    if (hex_len < 32 || hex_len % 2!= 0){
        printf("[DEBUG decipher] Tamanho Hex invalido: %zu\\n", hex_len);
        return -1;
    }

    // uint8_t hmac_full[16];
    // hmac_sha512(key_hmac_name, 32, (const uint8_t*) name, len, hmac_full);
    
    uint8_t iv_siv[16];
    size_t iv_len = 0;
    char hex_iv[33];
    strncpy(hex_iv, in_hex, 32);
    hex_iv[32] = '\0';

    if (hex_to_bin(hex_iv, iv_siv, &iv_len) != 0 || iv_len != 16)
    {
        printf("[DEBUG decipher] Falha ao converter IV Hex para binario\n");
        return -1;
    }

    size_t cipher_hex_len = hex_len -32;
    size_t cipher_bin_len = cipher_hex_len / 2;
    uint8_t encrypted_buffer[cipher_bin_len];
    size_t parsed_len = 0;

    if (hex_to_bin(in_hex + 32, encrypted_buffer, &parsed_len) != 0)
    {
        return -1;
    }

    crypto_decrypt_aes256_ctr(key_aes_name, iv_siv, encrypted_buffer, cipher_bin_len);

    memcpy(name, encrypted_buffer, cipher_bin_len);
    name[cipher_bin_len] = '\0';

    uint8_t hmac_check[64];
    hmac_sha512(key_hmac_name, 32, (const uint8_t*) name, cipher_bin_len, hmac_check);

    if (!constant_time_compare(iv_siv, hmac_check, 16)) {
        printf("[DEBUG decipher] HMAC invalido! Esperado pelo IV vs Recalculado\n");
        return -1;
    }

    return 0;
}

void name_key_derivation(const char *password){
    SHA2_CTX ctx;
    uint8_t hash[64];
    const char *salt_fixo = "CryptoFUSE-Filename-Domain-Salt-512";

    SHA512Init(&ctx);
    SHA512Update(&ctx, (const uint8_t *) password, strlen(password));
    SHA512Update(&ctx, (const uint8_t *) salt_fixo, strlen(salt_fixo));
    SHA512Final(hash, &ctx);

    memcpy(key_aes_name, hash, 32);
    memcpy(key_hmac_name, hash + 32, 32);

    memset(hash, 0, sizeof(hash));
}

