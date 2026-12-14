#pragma once
#include "call.h"
#include "fido.h"
#define FI_HID_REQUEST_TIMEOUT_MS 120000u
/* 1 transaction, 4 channels, buffers bornés ; pas de ptr app ds callback transport */
typedef struct {
    uint32_t channels[4],cid,tx_cid,rx_at,request_at,keep_at,lock_cid,lock_at;
    uint16_t rx_size,rx_used,tx_size,tx_used;
    uint8_t rx_cmd,rx_seq,tx_cmd,tx_seq,channel_slot,lock_seconds;
    bool rx,tx,tx_first,pending,connected,hmac_available,ed25519_available,agreement_valid;
    uint32_t agreement_cid,agreement_at;
    uint8_t agreement_protocol,agreement_key[32];
    bool token_valid;uint32_t token_cid,token_at;
    uint8_t token[32],token_protocol,token_permissions;
    char token_rp[FI_FIDO_MAX_RP+1],token_profile[FI_ID];
    FiCmCursor cm_cursor;uint32_t cm_cid,cm_at;
    uint8_t in[FI_FIDO_MAX_MSG],out[FI_FIDO_MAX_MSG];
    FiFidoRequest request;
} FiHid;
FI_SHORT_CALL void fi_hid_reset(FiHid* h);
FI_SHORT_CALL void fi_hid_set_caps(FiHid* h,bool hmac,bool ed25519);
/* now en ms (wrap-safe), channel aléatoire via RNG firmware */
FI_SHORT_CALL void fi_hid_receive(FiHid* h,const uint8_t frame[64],uint32_t now,uint32_t random);
FI_SHORT_CALL void fi_hid_tick(FiHid* h,uint32_t now);
FI_SHORT_CALL bool fi_hid_frame(const FiHid* h,uint8_t frame[64]);
FI_SHORT_CALL void fi_hid_sent(FiHid* h);
FI_SHORT_CALL void fi_hid_reply(FiHid* h,const uint8_t* data,size_t size);
FI_SHORT_CALL void fi_hid_keepalive(FiHid* h,bool processing,uint32_t now);

FI_SHORT_CALL void fi_hid_fail(FiHid* h,uint8_t status);

/* Publier seulement un key agreement complet ds le channel pending */
FI_SHORT_CALL void fi_hid_agreement_reply(FiHid* h,const uint8_t key[32],const uint8_t* data,size_t n,uint32_t now);

FI_SHORT_CALL void fi_hid_token_reply(FiHid* h,const char* profile,const uint8_t token[32],const uint8_t* data,size_t n,uint32_t now);

FI_SHORT_CALL void fi_hid_cm_reply(FiHid* h,const FiCmCursor* cursor,const uint8_t* data,size_t n,uint32_t now);

/* Msg CTAP2 complet, transport 1 connexion ; caller gère isolation + framing */
FI_SHORT_CALL bool fi_hid_message(FiHid* h,const uint8_t* data,size_t size,uint32_t now);
FI_SHORT_CALL bool fi_hid_u2f_message(FiHid* h,const uint8_t* data,size_t size,uint32_t now);
FI_SHORT_CALL void fi_hid_message_cancel(FiHid* h);
