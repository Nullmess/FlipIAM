#pragma once
#include "call.h"
#include "store.h"
#include "backends/weave/backend.h"
#define FI_PKI_CSR_MAX 1024u
#define FI_CSR_DIR FI_EXT "/csr"
FI_SHORT_CALL bool fi_pki_available(const FiWeave* api);
/* Génération et signature dans le worker réauthentifié */
FI_SHORT_CALL bool fi_pki_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,char id[FI_ID]);
FI_SHORT_CALL bool fi_pki_csr(const FiWeave* api,const FiEntry* e,uint8_t out[FI_PKI_CSR_MAX],size_t* size);
FI_SHORT_CALL bool fi_pki_export_csr(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id,char output[FI_ID]);

FI_SHORT_CALL bool fi_pki_create_kind(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,char id[FI_ID]);

FI_SHORT_CALL bool fi_pki_create_role(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,char id[FI_ID]);

/* Match SPKI P-256 DER canonique ; binding de clé, pas validation CA */
FI_SHORT_CALL bool fi_pki_cert_matches(const FiWeave* api,const FiEntry* entry,const uint8_t* der,size_t n);
FI_SHORT_CALL bool fi_pki_import_cert(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id);
FI_SHORT_CALL bool fi_pki_export_cert(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id,char output[FI_ID]);

FI_SHORT_CALL bool fi_pgp_ed_available(const FiWeave* api);
FI_SHORT_CALL bool fi_pgp_ed_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t role,char id[FI_ID]);

FI_SHORT_CALL bool fi_pki_rsa_available(const FiWeave* api);
FI_SHORT_CALL bool fi_pki_rsa_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t algorithm,const uint32_t* cancelled,char id[FI_ID]);
FI_SHORT_CALL bool fi_pki_rsa_csr(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t out[FI_PKI_CSR_MAX],size_t* size);
FI_SHORT_CALL bool fi_pki_rsa_create_role(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,uint8_t algorithm,const uint32_t* cancelled,char id[FI_ID]);
/* Worker autorisé seul ; signatures PKCS#1 v1.5 SHA-256/384/512 */
FI_SHORT_CALL size_t fi_rsa_sign_digest(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t kind,uint8_t role,uint8_t algorithm,WeaveDigest digest,const uint8_t* hash,size_t hash_size,const uint32_t* cancelled,uint8_t signature[FI_RSA_MAX]);

/* PIV 9D seul ; host gère padding après auth locale fraîche */
FI_SHORT_CALL bool fi_piv_rsa_decrypt_available(const FiWeave* api);
FI_SHORT_CALL size_t fi_piv_rsa_private(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t algorithm,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t output[FI_RSA_MAX]);

/* Slot OpenPGP DEC autorisé seul ; renvoie clair sans padding ou zéro */
FI_SHORT_CALL size_t fi_pgp_rsa_decipher(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t algorithm,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t output[FI_RSA_MAX]);
