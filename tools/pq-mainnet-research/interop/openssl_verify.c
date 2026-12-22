/* Independent OpenSSL public-fixture verification adapter. Offline only. */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>

enum { PK_BYTES = 1952, SIG_BYTES = 3309, MAX_MSG = 8192, MAX_CTX = 255 };
static int read_bounded(const char *path, unsigned char *out, size_t capacity, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    *n = fread(out, 1, capacity, f);
    int ok = !ferror(f) && (*n < capacity || (fgetc(f) == EOF && !ferror(f)));
    ok = fclose(f) == 0 && ok;
    return ok;
}

int main(int argc, char **argv) {
    unsigned char pk[PK_BYTES], sig[SIG_BYTES], msg[MAX_MSG], context[MAX_CTX];
    size_t pn = 0, sn = 0, mn = 0, cn = 0;
    if (argc != 5) return 2;
    if (!read_bounded(argv[1], pk, sizeof pk, &pn) || pn != sizeof pk
        || !read_bounded(argv[2], sig, sizeof sig, &sn) || sn != sizeof sig
        || !read_bounded(argv[3], msg, sizeof msg, &mn)
        || !read_bounded(argv[4], context, sizeof context, &cn)) {
        fputs("fixture input error\n", stderr);
        return 2;
    }
    OSSL_PARAM key_params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pk, sizeof pk),
        OSSL_PARAM_construct_end(),
    };
    OSSL_PARAM verify_params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, cn),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *import = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", "provider=default");
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int rc = 2;
    if (import && ctx && EVP_PKEY_fromdata_init(import) == 1
        && EVP_PKEY_fromdata(import, &key, EVP_PKEY_PUBLIC_KEY, key_params) == 1
        && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, "provider=default", key, verify_params) == 1) {
        int verified = EVP_DigestVerify(ctx, sig, sn, msg, mn);
        rc = verified == 1 ? 0 : (verified == 0 ? 1 : 2);
    }
    if (rc == 2) fputs("provider/verifier operational error\n", stderr);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(import);
    return rc;
}
