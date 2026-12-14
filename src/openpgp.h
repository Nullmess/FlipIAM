#pragma once
#include "call.h"
#include "ccid.h"
#include "store.h"
/* OpenPGP expérimental mono-rôle ; reset efface l'état de session seul */
#define FI_PGP_MESSAGE_MAX 1024u
#define FI_PGP_CHAIN_MS 15000u
typedef struct {
    bool selected,ed25519,chaining;
    uint8_t aid[16],public_key[FI_RSA_MAX],role,rsa_algorithm,rsa_digest,rsa_le,role_mask;
    /* Attributs algo publics, ordre SIG, DEC, AUT (ordre wire) */
    uint8_t attrs[3][10],attrs_size[3];
    uint8_t fingerprint[20],created[4],fingerprints[3][20],creation_dates[3][4];
    size_t response_size,response_offset;
    uint8_t response[FI_RSA_MAX+16];
    size_t input_size;
    union {uint8_t digest[32];uint8_t input[FI_PGP_MESSAGE_MAX];};
} FiOpenPgp;
FI_SHORT_CALL bool fi_openpgp_init(FiOpenPgp* p,const FiWeave* api,const FiEntry* entry);
FI_SHORT_CALL void fi_openpgp_reset(void* ctx);
FI_SHORT_CALL FiCardAction fi_openpgp_apdu(void* ctx,const uint8_t* apdu,size_t n,uint8_t* reply,size_t* reply_size);
FI_SHORT_CALL size_t fi_openpgp_operate(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,const uint8_t input[65],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]);
FI_SHORT_CALL size_t fi_openpgp_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]);

FI_SHORT_CALL void fi_openpgp_clear_input(FiOpenPgp* p);
FI_SHORT_CALL size_t fi_openpgp_operate_message(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,bool ed25519,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]);

FI_SHORT_CALL bool fi_openpgp_rsa_init(FiOpenPgp* p,Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e);
FI_SHORT_CALL void fi_openpgp_clear_response(FiOpenPgp* p);
FI_SHORT_CALL size_t fi_openpgp_rsa_reply(FiOpenPgp* p,const uint8_t* sig,size_t size,uint8_t le,uint8_t out[FI_CARD_APDU_MAX]);

/* Publier metadata publique de la carte profil choisie */
FI_SHORT_CALL void fi_openpgp_set_roles(FiOpenPgp* target,FiOpenPgp* const slots[3]);
