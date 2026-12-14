#pragma once
#include "call.h"
#include "store.h"
#include "backends/weave/backend.h"
/* CTAP2 ES256/EdDSA bornés, dont cmd CTAP2.1/2.2 choisies */
#define FI_FIDO_MAX_MSG 1024u
#define FI_FIDO_MAX_RP FI_FIDO_RP_MAX
#define FI_FIDO_MAX_IDS 8u
#define FI_FIDO_REPLY 1024u
#define FI_U2F_REPLY_LIMIT 640u
#define FI_FIDO_MAKE 1u
#define FI_FIDO_GET 2u
#define FI_FIDO_AGREEMENT 6u
#define FI_FIDO_CM 0x0au
#define FI_CM_METADATA 1u
#define FI_CM_RP_BEGIN 2u
#define FI_CM_RP_NEXT 3u
#define FI_CM_CRED_BEGIN 4u
#define FI_CM_CRED_NEXT 5u
#define FI_CM_DELETE 6u
#define FI_CM_UPDATE 7u
#define FI_CM_PERMISSION 4u
#define FI_FIDO_SELECT 0x0bu
#define FI_FIDO_UV_TOKEN 0x0du
#define FI_FIDO_UV_RETRIES 0x0eu
#define FI_FIDO_HMAC_ENABLED 0x48u
#define FI_U2F_REGISTER 0x11u
#define FI_U2F_AUTH 0x12u
#define FI_U2F_CHECK 0x17u
#define FI_CTAP_OK 0x00u
#define FI_CTAP_DENIED 0x27u
#define FI_CTAP_TIMEOUT 0x2fu
#define FI_CTAP_CANCEL 0x2du
#define FI_CTAP_OTHER 0x7fu
#define FI_CTAP_NO_CREDENTIALS 0x2eu
#define FI_CTAP_CHANNEL_BUSY 0x06u
#define FI_CTAP_UNSUPPORTED 0x01u
typedef struct {
    uint8_t kind,index,total; /* Prochaine page (base 0) ; kind zéro = inactif */
    uint8_t rp_hash[32],snapshot[32];
    char profile[FI_ID];
} FiCmCursor;
typedef struct {
    uint8_t command, count, algorithm, user_size;
    uint16_t response_limit; /* Budget transport local ; zéro = FI_FIDO_REPLY */
    uint8_t cred_protect, protocol, salt_size, salt_auth_size;
    bool hmac_secret, hmac_secret_mc, uv_option, cred_blob, cred_blob_fits;
    uint8_t cred_blob_size, cred_blob_data[FI_FIDO_BLOB_MAX];
    uint8_t large_op; /* 1 preferred ; 2 required ; 3 read ; 4 write */
    bool large_fits, large_write_allowed;
    uint16_t large_size;
    uint32_t large_original;
    uint8_t large_data[FI_FIDO_LARGE_MAX];
    uint8_t cm_sub;
    FiCmCursor cm_cursor;
    char account_name[FI_FIDO_TEXT_MAX+1],account_display[FI_FIDO_TEXT_MAX+1];
    uint8_t permissions,pin_protocol,pin_auth_size,pin_auth[32];
    char token_profile[FI_ID]; /* Rempli seulement après vérif token transport */
    uint8_t peer[65], salt_enc[80], salt_auth[32], agreement_key[32];
    bool resident, allow_list, user_selected; /* Dernier champ posé par broker local seul */
    uint8_t user[FI_FIDO_USER_MAX];
    char rp[FI_FIDO_MAX_RP+1], user_name[FI_NAME];
    uint8_t application_hash[32], client_hash[32], ids[FI_FIDO_MAX_IDS][32];
} FiFidoRequest;
/* Parser n'autorise jamais ; PIN local explicite avant fi_fido_execute */
FI_SHORT_CALL uint8_t fi_fido_parse_caps(const uint8_t* msg,size_t size,FiFidoRequest* req,bool ed25519);
FI_SHORT_CALL uint8_t fi_fido_parse(const uint8_t* msg,size_t size,FiFidoRequest* req);
FI_SHORT_CALL size_t fi_fido_info(uint8_t out[FI_FIDO_REPLY]);
FI_SHORT_CALL size_t fi_fido_info_limit(bool hmac_secret,bool ed25519,size_t max_message,uint8_t out[FI_FIDO_REPLY]);
FI_SHORT_CALL size_t fi_fido_info_caps(bool hmac_secret,bool ed25519,uint8_t out[FI_FIDO_REPLY]);
FI_SHORT_CALL size_t fi_fido_info_ex(bool hmac_secret,uint8_t out[FI_FIDO_REPLY]);
FI_SHORT_CALL bool fi_fido_hmac_available(const FiWeave* api);
FI_SHORT_CALL size_t fi_fido_agreement(const FiWeave* api,uint8_t private_key[32],uint8_t out[FI_FIDO_REPLY]);
/* Appeler seulement après PIN profil frais + consentement */
FI_SHORT_CALL size_t fi_fido_uv_token(const FiWeave* api,const FiFidoRequest* q,uint8_t token[32],uint8_t out[FI_FIDO_REPLY]);
FI_SHORT_CALL size_t fi_fido_execute(Storage* storage,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* req,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY]);
FI_SHORT_CALL size_t fi_fido_execute_created(Storage* storage,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* req,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY],char created[FI_ID]);

/* Curseur publié seulement après page approuvée localement */
FI_SHORT_CALL size_t fi_fido_cm_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY],FiCmCursor* cursor);
/* Parser APDU CTAP1 ; renvoie un status word (0 = pending) */
FI_SHORT_CALL uint16_t fi_u2f_parse(const uint8_t* apdu,size_t n,FiFidoRequest* request);
FI_SHORT_CALL size_t fi_u2f_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY]);
FI_SHORT_CALL size_t fi_u2f_execute_created(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY],char created[FI_ID]);
