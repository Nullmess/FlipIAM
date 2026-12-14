#pragma once
#include "call.h"
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
/* SHA/HMAC portables + PBKDF2 RFC 8018 ; n° algo = IDs de format */
enum { FI_SHA1=1, FI_SHA256=2, FI_SHA512=3 };
FI_SHORT_CALL bool fi_crypto_selftest(void);
FI_SHORT_CALL void fi_wipe(void* p, size_t n);
FI_SHORT_CALL bool fi_equal(const void* a,const void* b,size_t n);
FI_SHORT_CALL size_t fi_digest_size(unsigned alg);
FI_SHORT_CALL bool fi_hash(unsigned alg,const uint8_t* msg,size_t n,uint8_t* out);
/* Hash d'un flux borné, sans alloc de l'objet complet */
typedef size_t (*FiHashReader)(void* context,uint8_t* out,size_t count);
FI_SHORT_CALL bool fi_sha256_read(FiHashReader reader,void* context,size_t length,uint8_t out[32]);
FI_SHORT_CALL bool fi_hmac(unsigned alg,const uint8_t* key,size_t kn,const uint8_t* msg,size_t mn,uint8_t* out);
typedef void (*FiKdfProgress)(void* context,uint32_t done,uint32_t total);
/* Provider optionnel, limité à 1 opé ; pas d'état backend global */
typedef bool (*FiKdfDerive)(void* provider,const char pin[6],const uint8_t salt[16],uint32_t rounds,uint8_t out[32],FiKdfProgress report,void* context);
typedef struct { FiKdfDerive derive; void* provider; } FiKdfBackend;
FI_SHORT_CALL bool fi_kdf_progress(const char pin[6],const uint8_t salt[16],uint32_t rounds,uint8_t out[32],FiKdfProgress report,void* context);
FI_SHORT_CALL bool fi_kdf(const char pin[6],const uint8_t salt[16],uint32_t rounds,uint8_t out[32]);
FI_SHORT_CALL bool fi_base32(const char* text,uint8_t* out,size_t cap,size_t* len);
FI_SHORT_CALL bool fi_otp(unsigned alg,const uint8_t* key,size_t n,uint64_t moving,unsigned digits,uint32_t* code);
