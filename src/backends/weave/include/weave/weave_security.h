/** Primitives sécurité + vault mdp pour FAPs, API v4, secrets jamais hors Flipper */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define WEAVE_SECURITY_API_VERSION 4U
#define WEAVE_SECURITY_KEY_SIZE 32U
#define WEAVE_SECURITY_SALT_SIZE 16U
#define WEAVE_SECURITY_NONCE_SIZE 12U
#define WEAVE_SECURITY_TAG_SIZE 16U
#define WEAVE_SECRET_MAX_SIZE 2048U
/* Limite vault/keystore par ID loader, octets disque (2 slots journal) bornés */
#define WEAVE_VAULT_APP_QUOTA_BYTES (64U * 1024U)
#define WEAVE_VAULT_APP_QUOTA_FILES 64U

typedef enum {
    WeaveSecurityOk = 0,
    WeaveSecurityInvalid,
    WeaveSecurityCryptoError,
    WeaveSecurityStorageError,
    WeaveSecurityNotFound,
    WeaveSecurityAuthenticationFailed,
    WeaveSecurityBufferTooSmall,
    WeaveSecurityDenied,
    WeaveSecurityQuotaExceeded,
} WeaveSecurityResult;

/* Aucun état RNG exporté ; entropie via furi_hal_random */
bool weave_security_random(uint8_t* out, size_t size);
void weave_security_wipe(void* data, size_t size);
bool weave_security_equal(const uint8_t* a, const uint8_t* b, size_t size);
bool weave_security_sha256(const uint8_t* data, size_t size, uint8_t out[32]);
bool weave_security_hmac_sha256(
    const uint8_t* key, size_t key_len, const uint8_t* data, size_t size, uint8_t out[32]);
/* Contexte HMAC-SHA256 réutilisable (API v4), pads précalculés, effacer avant libération */
typedef struct {
    uint32_t inner[8], outer[8];
    uint32_t ready;
} WeaveSecurityHmacSha256Context;
bool weave_security_hmac_sha256_init(WeaveSecurityHmacSha256Context* ctx,
    const uint8_t* key, size_t key_size);
bool weave_security_hmac_sha256_compute(const WeaveSecurityHmacSha256Context* ctx,
    const uint8_t* data, size_t size, uint8_t out[32]);
void weave_security_hmac_sha256_clear(WeaveSecurityHmacSha256Context* ctx);
/* HKDF SHA-256 RFC 5869 ; salt/info NULL seulement si taille 0 */
bool weave_security_hkdf_sha256(
    const uint8_t* key, size_t key_size, const uint8_t* salt, size_t salt_size,
    const uint8_t* info, size_t info_size, uint8_t* out, size_t out_size);
/* PBKDF2 HMAC SHA-256 ; caller choisit iterations >= 10000 */
bool weave_security_pbkdf2_sha256(
    const uint8_t* password, size_t password_size, const uint8_t* salt,
    size_t salt_size, uint32_t iterations, uint8_t* out, size_t out_size);
/* Jobs coopératifs API v4 ; begin, step borné, puis result ou cancel */
typedef enum {
    WeaveSecurityJobInvalid = 0,
    WeaveSecurityJobRunning,
    WeaveSecurityJobDone,
    WeaveSecurityJobCancelled,
} WeaveSecurityJobState;
typedef struct {
    uint32_t state[8];
    uint64_t bytes;
    uint8_t buffer[64];
    size_t used;
} WeaveSecuritySha256State;
typedef struct {
    uint32_t inner[8], outer[8], u[8], acc[8];
    uint8_t salt[64];
    uint32_t salt_size, iterations, block, round;
} WeaveSecurityKdfState;
typedef struct {
    WeaveSecuritySha256State hash;
    uint32_t outer[8];
    const uint8_t* input;
    size_t size, processed;
} WeaveSecurityHashJobState;
typedef enum {
    WeaveSecurityJobNone = 0,
    WeaveSecurityJobPbkdf2,
    WeaveSecurityJobSha256,
    WeaveSecurityJobHmacSha256,
} WeaveSecurityJobKind;
typedef struct {
    union {
        WeaveSecurityKdfState kdf;
        WeaveSecurityHashJobState hash;
    } work;
    uint8_t result[64];
    uint64_t completed, total;
    uint32_t out_size;
    WeaveSecurityJobKind kind;
    WeaveSecurityJobState state;
} WeaveSecurityJob;
uint32_t weave_security_api_version(void);
bool weave_security_job_begin_pbkdf2(
    WeaveSecurityJob* job, const uint8_t* password, size_t password_size,
    const uint8_t* salt, size_t salt_size, uint32_t iterations, size_t out_size);
/* Buffer emprunté jusqu'à fin ; budget en octets, PBKDF2 en itérations PRF */
bool weave_security_job_begin_sha256(
    WeaveSecurityJob* job, const uint8_t* data, size_t size);
bool weave_security_job_begin_hmac_sha256(
    WeaveSecurityJob* job, const uint8_t* key, size_t key_size,
    const uint8_t* data, size_t size);
WeaveSecurityJobState weave_security_job_step(WeaveSecurityJob* job, uint32_t budget);
bool weave_security_job_progress(const WeaveSecurityJob* job, uint64_t* done, uint64_t* total);
bool weave_security_job_result(WeaveSecurityJob* job, uint8_t* out, size_t size);
void weave_security_job_cancel(WeaveSecurityJob* job);

/* AES-256-GCM, nonce jamais réutilisé, clair effacé si auth KO */
bool weave_security_aead_encrypt(
    const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad,
    size_t aad_size, const uint8_t* plaintext, size_t size, uint8_t* ciphertext,
    uint8_t tag[16]);
bool weave_security_aead_decrypt(
    const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad,
    size_t aad_size, const uint8_t* ciphertext, size_t size,
    const uint8_t tag[16], uint8_t* plaintext);
/* Backend AES-GCM matériel (API v4), pas de fallback après échec auth */
bool weave_security_aead_hw_selftest(void);
bool weave_security_aead_encrypt_hw(
    const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad,
    size_t aad_size, const uint8_t* plaintext, size_t size, uint8_t* ciphertext,
    uint8_t tag[16]);
bool weave_security_aead_decrypt_hw(
    const uint8_t key[32], const uint8_t nonce[12], const uint8_t* aad,
    size_t aad_size, const uint8_t* ciphertext, size_t size,
    const uint8_t tag[16], uint8_t* plaintext);
/* Crypto générique API v2, synchrone ; SHA-1 seulement interop legacy (HOTP) */
typedef enum {
    WeaveDigestSha1 = 1,
    WeaveDigestSha256 = 2,
    WeaveDigestSha384 = 3,
    WeaveDigestSha512 = 4,
} WeaveDigest;

size_t weave_security_digest_size(WeaveDigest digest);
bool weave_security_digest(
    WeaveDigest digest, const uint8_t* data, size_t size, uint8_t* out, size_t out_size);
bool weave_security_hmac(
    WeaveDigest digest, const uint8_t* key, size_t key_size, const uint8_t* data,
    size_t size, uint8_t* out, size_t out_size);

/* CBC brut sans padding ni auth ; clé 16/24/32 o, IV 16 o */
bool weave_security_aes_cbc(
    bool encrypt, const uint8_t* key, size_t key_size, const uint8_t* iv,
    const uint8_t* input, size_t size, uint8_t* output, size_t output_size);

/* 1 bloc AES brut, seulement pour opés définies par protocole (ex challenge PIV) */
bool weave_security_aes_ecb(
    bool encrypt, const uint8_t* key, size_t key_size,
    const uint8_t* input, uint8_t* output);

typedef enum {
    WeaveCurveP256 = 1,
    WeaveCurveP384 = 2,
    WeaveCurveX25519 = 3,
} WeaveCurve;

/* Scalaire P-256/P-384 big-endian, clé SEC1 non compressée, X25519 little-endian */
bool weave_security_ec_generate(
    WeaveCurve curve, uint8_t* private_key, size_t private_size,
    uint8_t* public_key, size_t public_size);
bool weave_security_ec_public(
    WeaveCurve curve, const uint8_t* private_key, size_t private_size,
    uint8_t* public_key, size_t public_size);
bool weave_security_ecdsa_sign(
    WeaveCurve curve, const uint8_t* private_key, size_t private_size,
    const uint8_t* hash, size_t hash_size, uint8_t* signature, size_t signature_size);
bool weave_security_ecdsa_verify(
    WeaveCurve curve, const uint8_t* public_key, size_t public_size,
    const uint8_t* hash, size_t hash_size, const uint8_t* signature, size_t signature_size);
bool weave_security_ecdh(
    WeaveCurve curve, const uint8_t* private_key, size_t private_size,
    const uint8_t* peer_key, size_t peer_size, uint8_t* secret, size_t secret_size);

/* RSA 2048/3072, exposant 65537, génération lourde ; worker seul */
bool weave_security_rsa_generate(
    uint16_t bits, uint8_t* private_key, size_t private_size,
    uint8_t* public_key, size_t public_size);
bool weave_security_rsa_public(
    const uint8_t* private_key, size_t private_size, uint8_t* public_key, size_t public_size);
bool weave_security_rsa_sign(
    bool pss, WeaveDigest digest, const uint8_t* private_key, size_t private_size,
    const uint8_t* hash, size_t hash_size, uint8_t* signature, size_t signature_size);
bool weave_security_rsa_verify(
    bool pss, WeaveDigest digest, const uint8_t* public_key, size_t public_size,
    const uint8_t* hash, size_t hash_size, const uint8_t* signature, size_t signature_size);
/* Primitive RSA privée brute, pas signature ni chiffrement ; anti-oracle du caller */
bool weave_security_rsa_private_block(
    const uint8_t* private_key, size_t private_size, const uint8_t* input,
    size_t input_size, uint8_t* output, size_t output_size);
/* RSA-OAEP SHA-256 seul, label optionnel ; échec jamais exposé (oracle) */
bool weave_security_rsa_oaep_encrypt(
    const uint8_t* public_key, size_t public_size, const uint8_t* label, size_t label_size,
    const uint8_t* input, size_t input_size, uint8_t* output, size_t output_size);
bool weave_security_rsa_oaep_decrypt(
    const uint8_t* private_key, size_t private_size, const uint8_t* label, size_t label_size,
    const uint8_t* input, size_t input_size, uint8_t* output, size_t output_capacity,
    size_t* output_size);

/* Ed25519 RFC 8032 (seed 32 o, signature 64 o), signe le message brut */
#define WEAVE_ED25519_SEED_SIZE 32U
#define WEAVE_ED25519_PUBLIC_SIZE 32U
#define WEAVE_ED25519_SIGNATURE_SIZE 64U

bool weave_security_ed25519_generate(
    uint8_t* seed, size_t seed_size, uint8_t* public_key, size_t public_size);
bool weave_security_ed25519_public(
    const uint8_t* seed, size_t seed_size, uint8_t* public_key, size_t public_size);
bool weave_security_ed25519_sign(
    const uint8_t* seed, size_t seed_size, const uint8_t* message,
    size_t message_size, uint8_t* signature, size_t signature_size);
bool weave_security_ed25519_verify(
    const uint8_t* public_key, size_t public_size, const uint8_t* message,
    size_t message_size, const uint8_t* signature, size_t signature_size);
bool weave_security_ed25519ph_sign(
    const uint8_t* seed, size_t seed_size, const uint8_t* digest,
    size_t digest_size, uint8_t* signature, size_t signature_size);
bool weave_security_ed25519ph_verify(
    const uint8_t* public_key, size_t public_size, const uint8_t* digest,
    size_t digest_size, const uint8_t* signature, size_t signature_size);

/* Valeurs salées, chiffrées et authentifiées ; mdp jamais stocké ; pas anti-rollback */
WeaveSecurityResult weave_secret_store(
    const char* namespace_id, const char* name, const uint8_t* password,
    size_t password_size, const uint8_t* value, size_t value_size);
WeaveSecurityResult weave_secret_load(
    const char* namespace_id, const char* name, const uint8_t* password,
    size_t password_size, uint8_t* output, size_t capacity, size_t* output_size);
WeaveSecurityResult weave_secret_delete(const char* namespace_id, const char* name);
#ifdef __cplusplus
}
#endif
