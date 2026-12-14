/** Keystore logiciel API v1, labels locaux, pas d'export privé ; pas un élément sécurisé */
#pragma once
#include "weave_security.h"
#ifdef __cplusplus
extern "C" {
#endif
#define WEAVE_KEYSTORE_API_VERSION 1U
typedef enum {
    WeaveKeyP256Sign = 1,
    WeaveKeyP384Sign,
    WeaveKeyEd25519,
    WeaveKeyRsa2048Sign,
    WeaveKeyRsa3072Sign,
    WeaveKeyP256Derive,
    WeaveKeyP384Derive,
    WeaveKeyX25519,
    WeaveKeyRsa2048Oaep,
    WeaveKeyRsa3072Oaep,
} WeaveKeyAlgorithm;
/* Génération seule, label existant jamais écrasé ; namespace/name max 48 o */
WeaveSecurityResult weave_keystore_generate(const char* ns, const char* name,
    WeaveKeyAlgorithm algorithm, const uint8_t* password, size_t password_size,
    uint8_t* public_key, size_t public_size);
WeaveSecurityResult weave_keystore_public(const char* ns, const char* name,
    WeaveKeyAlgorithm algorithm, const uint8_t* password, size_t password_size,
    uint8_t* public_key, size_t public_size);
/* ECDSA/RSA signent un digest, Ed25519 le message ; SHA-1 interdit */
WeaveSecurityResult weave_keystore_sign(const char* ns, const char* name,
    WeaveKeyAlgorithm algorithm, const uint8_t* password, size_t password_size,
    bool pss, WeaveDigest digest, const uint8_t* input, size_t input_size,
    uint8_t* signature, size_t signature_size);
/* Clés derive seulement ; secret ECDH brut, appliquer un KDF protocole */
WeaveSecurityResult weave_keystore_derive(const char* ns, const char* name,
    WeaveKeyAlgorithm algorithm, const uint8_t* password, size_t password_size,
    const uint8_t* peer, size_t peer_size, uint8_t* secret, size_t secret_size);
/* Clés OAEP seulement ; SHA-256/MGF1-SHA-256 */
WeaveSecurityResult weave_keystore_decrypt_oaep(const char* ns, const char* name,
    WeaveKeyAlgorithm algorithm, const uint8_t* password, size_t password_size,
    const uint8_t* label, size_t label_size, const uint8_t* input, size_t input_size,
    uint8_t* output, size_t capacity, size_t* output_size);
/* Suppression exige consent Keystore (pas mdp) ; pas d'effacement physique garanti */
WeaveSecurityResult weave_keystore_delete(const char* ns, const char* name);
#ifdef __cplusplus
}
#endif
