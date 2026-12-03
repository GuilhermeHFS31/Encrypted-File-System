// #define _GNU_SOURCE

#include "cfs.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <limits.h>
#include <linux/limits.h>

#include "entropy.h"
#include "kdf.h"

#define MAX_PASS_LEN 256
static char pasta_oculta[PATH_MAX] = {0};
static  char senha_global[MAX_PASS_LEN] = {0};
// static const char *senha_global = "senhasupersecreta"; // temporario

void get_real_path(const char* virtual_path, char * real_path){
    snprintf(real_path, PATH_MAX, "%s", pasta_oculta);

    if(strcmp(virtual_path, "/") == 0){
        return;
    }
    
    char tmp_path[PATH_MAX];
    strncpy(tmp_path, virtual_path, sizeof(tmp_path) -1);
    tmp_path[sizeof(tmp_path) -1] = '\0';

    char *saveptr = NULL;
    char *token = strtok_r(tmp_path, "/", &saveptr);
    while (token != NULL) {
        char encrypted_name_hex[PATH_MAX];

        if (strcmp(token, ".") == 0 || strcmp(token, "..") == 0) {
            strncat(real_path, "/", PATH_MAX - strlen(real_path) - 1);
            strncat(real_path, token, PATH_MAX - strlen(real_path) - 1);
        } else {
            cipher_name(token, encrypted_name_hex);
            strncat(real_path, "/", PATH_MAX - strlen(real_path) - 1);
            strncat(real_path, encrypted_name_hex, PATH_MAX - strlen(real_path) - 1);
        }
        token = strtok_r(NULL, "/", &saveptr);
    }

}


static int cfs_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    (void) fi;
    char real_path[PATH_MAX];
    int res;

    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);

    res = lstat(real_path, stbuf);

  
    if (res == -1) { // quais erros são tratados aqui no geral?
        return -errno; 
    }

    if (S_ISREG(stbuf->st_mode))
    {
        if (stbuf->st_size >= CFS_FILE_METADATA_SIZE)
        {
            stbuf->st_size -= CFS_FILE_METADATA_SIZE;
        }
        else
        {
            stbuf->st_size = 0;
        }
    }

    return 0; 
}
// tabela de correspondencia
static int cfs_readdir(const char *path, void *buf, fuse_fill_dir_t filler, off_t offset, struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
    (void) fi;
    (void) offset;
    (void) flags;

    DIR *dir;
    struct dirent *aux;
    char real_path[PATH_MAX];

    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);

    if ((dir = opendir(real_path)) == NULL)
    {
        return -errno;
    }


    while ((aux = readdir(dir)) != NULL)
    {
        if(strcmp(aux->d_name, ".") == 0 || strcmp(aux->d_name, "..") == 0){
            filler(buf, aux->d_name, NULL, 0, 0);
            continue;
        }
        
        char name[PATH_MAX];
        int res = decipher_name(aux->d_name, name);
        if (res == 0){
            filler(buf, name, NULL, 0, 0);
        } else {
            printf("[DEBUG readdir] Erro ao decifrar '%s': codigo %d\n", aux->d_name, res);
        }
    }
    
    closedir(dir);
    return 0;
}

static int cfs_open(const char *path, struct fuse_file_info *fi) {
    (void) fi;
    char real_path[PATH_MAX];
    // struct stat finfo;
    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);
    // if (stat(real_path, &finfo) != 0) 
    // { 
    //     return -errno;
    // }

    int file_descriptor = open(real_path, fi->flags);
    if (file_descriptor == -1) 
    { 
        return -errno; 
    }
    
    close(file_descriptor);
    return 0;
}


static int cfs_build_authenticated_data(
    const uint8_t *salt,
    const uint8_t *iv,
    const uint8_t *ciphertext,
    size_t ciphertext_len,
    uint8_t **out,
    size_t *out_len)
{
    const size_t metadata_len = CFS_SALT_SIZE + AES_CTR_IV_LENGTH;

    if (ciphertext_len > SIZE_MAX - metadata_len) {
        return -EOVERFLOW;
    }

    *out_len = metadata_len + ciphertext_len;
    *out = malloc(*out_len == 0 ? 1 : *out_len);
    if (*out == NULL) {
        return -ENOMEM;
    }

    memcpy(*out, salt, CFS_SALT_SIZE);
    memcpy(*out + CFS_SALT_SIZE, iv, AES_CTR_IV_LENGTH);
    memcpy(*out + metadata_len, ciphertext, ciphertext_len);

    return 0;
}


static int cfs_read_aux(char * path, uint8_t **ciphertext, size_t *ciphertext_len, uint8_t *salt)
{
    
    FILE* file;
    struct stat finfo;
    int rc = 0;
    file = fopen(path, "rb");

    uint8_t IV[AES_CTR_IV_LENGTH];
    uint8_t hmac_stored[HMAC_SHA512_HASH_LENGTH];
    uint8_t key_aes[AES256_KEY_LENGTH];
    uint8_t key_hmac[AES256_KEY_LENGTH];


    if (!file)
    {
        return -errno;
    }


    if (fstat(fileno(file), &finfo) != 0)
    {
        fclose(file);
        return -EIO;
    }

    off_t filesize = finfo.st_size;

    if (filesize < CFS_FILE_METADATA_SIZE)
    {
        fclose(file);
        return 0; //vazio ou corrompido - EOF
    }

    *ciphertext_len = (size_t) filesize - CFS_FILE_METADATA_SIZE;
    *ciphertext = malloc(sizeof(uint8_t) * (*ciphertext_len));

    if (!*ciphertext){ 
        fclose(file);
        return -ENOMEM;
    }

    if (fread(salt, sizeof(uint8_t), CFS_SALT_SIZE, file) != CFS_SALT_SIZE ||
        fread(IV, sizeof(uint8_t), AES_CTR_IV_LENGTH, file) != AES_CTR_IV_LENGTH ||
        fread(*ciphertext, sizeof(uint8_t), *ciphertext_len, file) != *ciphertext_len ||
        fread(hmac_stored, sizeof(uint8_t), HMAC_SHA512_HASH_LENGTH, file) != HMAC_SHA512_HASH_LENGTH)
    {
        fclose(file);
        memset(*ciphertext, 0, *ciphertext_len);
        free(*ciphertext);
        *ciphertext = NULL;
        return -EIO;
    }

    fclose(file);

    if (key_derivation_function(senha_global, strlen(senha_global), salt, key_aes, key_hmac) != 0)
    {
        memset(*ciphertext, 0, *ciphertext_len);
        free(*ciphertext);
        return -EIO;
    }


    uint8_t *authenticated_data = NULL;
    size_t authenticated_len = 0;

    rc = cfs_build_authenticated_data(
        salt, IV, *ciphertext, *ciphertext_len,
        &authenticated_data, &authenticated_len);
    if (rc != 0) {
        memset(*ciphertext, 0, *ciphertext_len);
        free(*ciphertext);
        memset(key_aes, 0, sizeof(key_aes));
        memset(key_hmac, 0, sizeof(key_hmac));
        return rc;
    }

    if(verify_hmac(key_hmac, AES256_KEY_LENGTH, authenticated_data, authenticated_len, hmac_stored) == 0)
    {
        memset(authenticated_data, 0, authenticated_len);
        free(authenticated_data);
        free(*ciphertext);
        memset(key_aes, 0, sizeof(key_aes));
        memset(key_hmac, 0, sizeof(key_hmac));
        return -EIO;
    }
    memset(authenticated_data, 0, authenticated_len);
    free(authenticated_data);

    crypto_decrypt_aes256_ctr(key_aes, IV, *ciphertext, *ciphertext_len);

    memset(key_aes, 0, sizeof(key_aes));
    memset(key_hmac, 0, sizeof(key_hmac));

    return 0;
}



static int cfs_read(const char *path, char *buf, size_t size, off_t offset, struct fuse_file_info *fi)
{
    (void) fi;
    char real_path[PATH_MAX];

    uint8_t kdf_salt[CFS_SALT_SIZE];
    uint8_t *ciphertext = NULL;
    size_t ciphertext_len;
    int rc = 0;

    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);
    
    rc = cfs_read_aux(real_path, &ciphertext, &ciphertext_len, kdf_salt);

    if (rc != 0)
    {
        return rc; // erro
    }

    size_t bytes_to_read = 0;

    if ((size_t) offset < ciphertext_len)
    {
        if (offset + size > ciphertext_len) 
        {
            bytes_to_read = ciphertext_len - offset;
        }
        else
        {
            bytes_to_read = size;
        }
        memcpy(buf, ciphertext + offset, bytes_to_read);
    }


    memset(ciphertext, 0, ciphertext_len);
    free(ciphertext);

    return (int) bytes_to_read;
}


static int cfs_write(const char *path, const char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    (void) fi;
    char real_path[PATH_MAX];
    FILE* file;
    int rc = 0;
    struct stat finfo;

    uint8_t kdf_salt[CFS_SALT_SIZE];
    uint8_t IV[AES_CTR_IV_LENGTH];
    uint8_t hmac_stored[HMAC_SHA512_HASH_LENGTH];

    uint8_t key_aes[AES256_KEY_LENGTH];
    uint8_t key_hmac[AES256_KEY_LENGTH];

    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);

    if (generate_random_bytes(IV, AES_CTR_IV_LENGTH) !=0)
    {
        return -EIO;
    }   

    off_t filesize = 0; 
    if (stat(real_path, &finfo) == 0)
    {
        filesize = finfo.st_size; 
    }

    uint8_t *write_buffer = NULL;
    size_t write_len = 0;

    size_t alloc_size = (size == 0) ? 1 : size;
    uint8_t *plaintext = malloc(sizeof(uint8_t) * (alloc_size));
    
    if (!plaintext)
    { 
        return -ENOMEM;
    }

    if (size > 0 && buf)
    {
        memcpy(plaintext, buf, size);
    }

    if (filesize < CFS_FILE_METADATA_SIZE) //new file
    {

        if(generate_random_bytes(kdf_salt, CFS_SALT_SIZE) !=0)
        {
            memset(plaintext, 0, size);
            free(plaintext);
            return -EIO;
        }


        if(key_derivation_function(senha_global, strlen(senha_global), kdf_salt, key_aes, key_hmac) != 0)
        {
            memset(plaintext, 0, size);
            free(plaintext);
            return -EIO;
        }


        crypto_encrypt_aes256_ctr(key_aes, IV, plaintext, size);

        // hmac_sha512(key_hmac, AES256_KEY_LENGTH, plaintext, size, hmac_stored);

        write_buffer = plaintext;
        write_len = size;
    }
    else
    {
        uint8_t *old_plaintext = NULL;
        size_t old_plaintext_len;
        size_t new_plaintext_len;

        rc = cfs_read_aux(real_path, &old_plaintext, &old_plaintext_len, kdf_salt);
        if (rc != 0)
        {
            memset(plaintext, 0, size);
            free(plaintext);
            return rc; // erro
        }
       
        if (offset + size > old_plaintext_len) 
        {
            new_plaintext_len = offset + size;
        }
        else
        {
            new_plaintext_len = old_plaintext_len;
        }
        
        uint8_t *plaintext_join = malloc(sizeof(uint8_t) * (new_plaintext_len));
        if (!plaintext_join)
        { 
            memset(old_plaintext, 0, old_plaintext_len);
            free(old_plaintext);
            memset(plaintext, 0, size);
            free(plaintext);
            return -ENOMEM;
        }
        
        memcpy(plaintext_join, old_plaintext, old_plaintext_len);
        
        if ((size_t) offset > old_plaintext_len)
        {
            memset(plaintext_join + old_plaintext_len, 0, offset - old_plaintext_len);
        }
        
        memcpy(plaintext_join + offset, plaintext, size);

        //gerar um novo salt (talvez) ? por enquanto, deixar o antigo
        if (key_derivation_function(senha_global, strlen(senha_global), kdf_salt, key_aes, key_hmac) != 0)
        {   memset(old_plaintext, 0, old_plaintext_len);
            free(old_plaintext);
            memset(plaintext, 0, size);
            free(plaintext);
            memset(plaintext_join, 0, new_plaintext_len);
            free(plaintext_join);
            return -EIO;
        }

        crypto_encrypt_aes256_ctr(key_aes, IV, plaintext_join, new_plaintext_len);

        // AAAhmac_sha512(key_hmac, AES256_KEY_LENGTH, plaintext_join, new_plaintext_len, hmac_stored);

        write_buffer = plaintext_join;
        write_len = new_plaintext_len;
        memset(old_plaintext, 0, old_plaintext_len);
        free(old_plaintext);
    
    }

    uint8_t *authenticated_data = NULL;
    size_t authenticated_len = 0;

    rc = cfs_build_authenticated_data(
        kdf_salt, IV, write_buffer, write_len,
        &authenticated_data, &authenticated_len);
    if (rc != 0) {
        if (write_buffer != plaintext)
        {
            memset(write_buffer, 0, write_len);
            free(write_buffer);
        }
        memset(plaintext, 0, size);
        free(plaintext);
        memset(key_aes, 0, sizeof(key_aes));
        memset(key_hmac, 0, sizeof(key_hmac));
        return rc;
    }

    hmac_sha512(key_hmac, AES256_KEY_LENGTH, authenticated_data, authenticated_len, hmac_stored);

    memset(authenticated_data, 0, authenticated_len);
    free(authenticated_data);



    file = fopen(real_path, "wb");
    if (!file)
    {
        
        if (write_buffer != plaintext)
        {
            memset(write_buffer, 0, write_len);
            free(write_buffer);
        }
        memset(plaintext, 0, size);
        free(plaintext);
        memset(key_aes, 0, sizeof(key_aes));
        memset(key_hmac, 0, sizeof(key_hmac));
        return -errno;
    }

    //TODO VERIFICAR
    fwrite(kdf_salt, 1, CFS_SALT_SIZE, file);
    fwrite(IV, 1, AES_CTR_IV_LENGTH, file);
    fwrite(write_buffer, 1, write_len, file);
    fwrite(hmac_stored, 1, HMAC_SHA512_HASH_LENGTH, file);
    fclose(file);

    if (write_buffer != plaintext)
    {
        memset(write_buffer, 0, write_len);
        free(write_buffer);
    }

    memset(plaintext, 0, size);
    free(plaintext);
    memset(key_aes, 0, sizeof(key_aes));
    memset(key_hmac, 0, sizeof(key_hmac));

    return (int) size;
}


static int cfs_create(const char* path, mode_t mode, struct fuse_file_info *fi)
{
    (void) fi;
    char real_path[PATH_MAX];
    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);

    int fd = open(real_path, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (fd == -1)
    {
        return -errno;
    }

    close(fd);
    return 0;
}

static int cfs_truncate(const char *path, off_t size, struct fuse_file_info *fi)
{
    (void) fi;
    char real_path[PATH_MAX];
    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);

    if (size == 0)
    {
        int res = truncate(real_path, 0);
        if (res == -1){
            return -errno;
        }
        return 0;
    }

    uint8_t *old_plaintext = NULL;
    size_t old_plaintext_len = 0;
    uint8_t kdf_salt[CFS_SALT_SIZE];

    int rc = cfs_read_aux(real_path, &old_plaintext, &old_plaintext_len, kdf_salt);
    if (rc != 0)
    {
        return rc;
    }

    uint8_t *new_plaintext = malloc(size);
    if (!new_plaintext)
    {
        memset(old_plaintext, 0, old_plaintext_len);
        free(old_plaintext);
        return -ENOMEM;
    }

    if ((size_t)size <= old_plaintext_len)
    {
        memcpy(new_plaintext, old_plaintext, size);
    }
    else
    {
        memcpy(new_plaintext, old_plaintext, old_plaintext_len);
        memset(new_plaintext + old_plaintext_len, 0, size - old_plaintext_len);
    }

    uint8_t IV[AES_CTR_IV_LENGTH];
    uint8_t key_aes[AES256_KEY_LENGTH], key_hmac[AES256_KEY_LENGTH];
    uint8_t hmac_stored[HMAC_SHA512_HASH_LENGTH];

    if (generate_random_bytes(IV, AES_CTR_IV_LENGTH) != 0 ||
        key_derivation_function(senha_global, strlen(senha_global), kdf_salt, key_aes, key_hmac) != 0)
    {
        memset(old_plaintext, 0, old_plaintext_len);
        free(old_plaintext);
        memset(new_plaintext, 0, size);
        free(new_plaintext);
        return -EIO;
    }

    crypto_encrypt_aes256_ctr(key_aes, IV, new_plaintext, size);

    uint8_t *authenticated_data = NULL;
    size_t authenticated_len = 0;

    rc = cfs_build_authenticated_data(
        kdf_salt, IV, new_plaintext, size,
        &authenticated_data, &authenticated_len);
    if (rc != 0)
    {
        memset(old_plaintext, 0, old_plaintext_len);
        free(old_plaintext);
        memset(new_plaintext, 0, size);
        free(new_plaintext);
        memset(key_aes, 0, sizeof(key_aes));
        memset(key_hmac, 0, sizeof(key_hmac));
        return rc;
    }

    hmac_sha512(key_hmac, AES256_KEY_LENGTH, authenticated_data, authenticated_len, hmac_stored);

    memset(authenticated_data, 0, authenticated_len);
    free(authenticated_data);

    // AAAAhmac_sha512(key_hmac, AES256_KEY_LENGTH, new_plaintext, size, hmac_stored);

    FILE *file = fopen(real_path, "wb");
    if (!file)
    {
        memset(old_plaintext, 0, old_plaintext_len);
        free(old_plaintext);
        memset(new_plaintext, 0, size);
        free(new_plaintext);
        memset(key_aes, 0, sizeof(key_aes));
        memset(key_hmac, 0, sizeof(key_hmac));
        return -errno;
    }
    // TODO VERIFICAR
    fwrite(kdf_salt, 1, CFS_SALT_SIZE, file);
    fwrite(IV, 1, AES_CTR_IV_LENGTH, file);
    fwrite(new_plaintext, 1, size, file);
    fwrite(hmac_stored, 1, HMAC_SHA512_HASH_LENGTH, file);
    fclose(file);

    memset(old_plaintext, 0, old_plaintext_len);
    free(old_plaintext);
    memset(new_plaintext, 0, size);
    free(new_plaintext);
    memset(key_aes, 0, sizeof(key_aes));
    memset(key_hmac, 0, sizeof(key_hmac));

    return 0;
}

static int cfs_unlink(const char *path)
{
    char real_path[PATH_MAX];

    // snprintf(real_path, sizeof(real_path), "%s%s", pasta_oculta, path);
    get_real_path(path, real_path);

    if (unlink(real_path) == -1)
    {
        return -errno;
    }

    return 0;
}

static int cfs_rename(const char* from, const char *to, unsigned int flags )
{
    char real_from[PATH_MAX];
    char real_to[PATH_MAX];

    // snprintf(real_from, sizeof(real_from), "%s%s", pasta_oculta, from);
    get_real_path(from, real_from);

    // snprintf(real_to, sizeof(real_to), "%s%s", pasta_oculta, to);
    get_real_path(to, real_to);

    int res;
    if (flags == 0)
    {
        res = rename(real_from, real_to);
    }
    else
    {
        res = renameat2(AT_FDCWD, real_from, AT_FDCWD, real_to, flags);
    }

    if (res == -1)
    {
        return -errno;
    }

    return 0;
}

static int cfs_mkdir(const char *path, mode_t mode) {
    char real_path[PATH_MAX];
    get_real_path(path, real_path);

    int res = mkdir(real_path, mode);
    if (res == -1) {
        return -errno;
    }

    return 0;
}

static int cfs_rmdir(const char *path) {
    char real_path[PATH_MAX];
    get_real_path(path, real_path);

    int res = rmdir(real_path);
    if (res == -1) {
        return -errno;
    }

    return 0;
}

static int cfs_utimens(const char *path, const struct timespec tv[2], struct fuse_file_info *fi)
{
    (void) fi;
    char real_path[PATH_MAX];
    get_real_path(path, real_path);

    if (utimensat(AT_FDCWD, real_path, tv, AT_SYMLINK_NOFOLLOW) == -1) {
        return -errno;
    }
    return 0;
}


static const struct fuse_operations cfs_oper = {
    .getattr    = cfs_getattr,
    .readdir    = cfs_readdir,
    .open       = cfs_open,
    .read       = cfs_read,
    .write      = cfs_write,
    .create     = cfs_create,
    .truncate   = cfs_truncate,
    .unlink     = cfs_unlink,
    .rename     = cfs_rename,
    .mkdir      = cfs_mkdir,
    .rmdir      = cfs_rmdir,
    .utimens    = cfs_utimens
    //TODO CFS_APAGAR
};

int main(int argc, char *argv[]) {
    
    if (argc < 3)
    {
        printf("Passagem incorreta dos parâmetros");
        return EXIT_FAILURE;
    }

    // snprintf(pasta_oculta, sizeof(pasta_oculta), "%s", argv[1]);

    char *dir_cifrado = argv[1];
    char *mount_point = argv[2];


    struct stat st = {0};
    if (stat(dir_cifrado, &st) == -1)
    {
        if (errno == ENOENT)
        {
            if(mkdir(dir_cifrado, 0700) !=0)
            {
                perror("Erro para criar pasta cifrada");
                return EXIT_FAILURE;
            }
        }
        else
        {
            perror("Erro ao acessar pasta cifrada.");
            return EXIT_FAILURE;
        }
    }

    if (stat(mount_point, &st) == -1)
    {
        if (errno == ENOENT)
        {
            if(mkdir(mount_point, 0755) !=0)
            {
                perror("Erro para criar ponto de montagem");
                return EXIT_FAILURE;
            }
        }
        else
        {
            perror("Erro ao acessar ponto de montagem.");
            return EXIT_FAILURE;
        }
    }


    char abs_path[PATH_MAX];
    if (realpath(dir_cifrado, abs_path) == NULL)
    {
        perror("Erro ao resolver caminho abs da pasta cifrada.");
        return EXIT_FAILURE;
    }
    snprintf(pasta_oculta, sizeof(pasta_oculta), "%s", abs_path);


    char *input_password = getpass("[CFS] Digite a senha: ");
    if (!input_password || strlen(input_password) == 0)
    {
        fprintf(stderr, "A senha não pode ser vazia.\n");
        return EXIT_FAILURE;
    }

    strncpy(senha_global, input_password, sizeof(senha_global) - 1);

    name_key_derivation(senha_global);

    memset(input_password, 0, strlen(input_password));

    int fuse_argc = argc - 1;
    char *fuse_argv[fuse_argc];

    fuse_argv[0] = argv[0];
    for (int i = 2; i < argc; i++)
    {
        fuse_argv[i - 1] = argv[i];
    }

    printf("Montando sistema em '%s'.\n", fuse_argv[1]);
    fflush(stdout);

    int ret = fuse_main(fuse_argc, fuse_argv, &cfs_oper, NULL);

    memset(senha_global, 0, sizeof(senha_global));
    memset(key_aes_name, 0, sizeof(key_aes_name));
    memset(key_hmac_name, 0, sizeof(key_hmac_name));

    return ret;


    // return fuse_main(argc, argv, &cfs_oper, NULL);
}
//TODO IMPEDIR MONTAR COM A SENHA ERRADA