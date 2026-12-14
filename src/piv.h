#pragma once
#include "call.h"
#include "ccid.h"
#include "store.h"
/* Carte PIV P-256/RSA expérimentale par slot ; pas de PIN host ; auth locale/APDU */
#define FI_PIV_CHAIN_MS 15000u
#define FI_PIV_RSA_TLV_MAX (FI_RSA_MAX+10u)
typedef struct {
    bool selected,chaining;uint8_t role,rsa_algorithm,rsa_digest,rsa_le;
    union {uint8_t digest[32];uint8_t input[FI_RSA_MAX];};
    size_t cert_size,offset,chain_size,response_size,response_offset,input_size;
    uint8_t cert[FI_CERT_MAX+16],chain[FI_PIV_RSA_TLV_MAX],response[FI_PIV_RSA_TLV_MAX];
} FiPiv;
FI_SHORT_CALL void fi_piv_clear_input(FiPiv* p);
FI_SHORT_CALL void fi_piv_clear_response(FiPiv* p);
FI_SHORT_CALL size_t fi_piv_rsa_reply(FiPiv* p,const uint8_t* signature,size_t size,uint8_t le,uint8_t out[FI_CARD_APDU_MAX]);
/* Charger un cert authentifié profil déverrouillé */
FI_SHORT_CALL bool fi_piv_init(FiPiv* p,Storage* s,const char* profile,const char* id,const uint8_t master[32]);
FI_SHORT_CALL void fi_piv_reset(void* ctx);
FI_SHORT_CALL FiCardAction fi_piv_apdu(void* ctx,const uint8_t* apdu,size_t n,uint8_t* reply,size_t* reply_size);
FI_SHORT_CALL const char* fi_piv_role_name(uint8_t role);
FI_SHORT_CALL size_t fi_piv_operate(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,const uint8_t input[65],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]);
FI_SHORT_CALL size_t fi_piv_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]);

/* Lease signature seul explicite d'un credential PKI existant, pas une clé PIV */
FI_SHORT_CALL bool fi_pki_card_init(FiPiv* p,Storage* s,const char* profile,const char* id,const uint8_t master[32]);
FI_SHORT_CALL size_t fi_pki_card_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]);
