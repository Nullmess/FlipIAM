#pragma once
#include "call.h"
#include "backends/weave/backend.h"
/* 1 slot, APDU short/extended bornés, 1 échange ; aucun secret ici */
#define FI_CCID_REQUEST_TIMEOUT_MS 120000u
#define FI_CCID_MAX WEAVE_USB_CCID_FRAME_MAX
#define FI_CARD_APDU_MAX (FI_CCID_MAX-10u)
typedef enum {FiCardReply,FiCardPending} FiCardAction;
typedef FiCardAction (*FiCardApdu)(void* ctx,const uint8_t* apdu,size_t n,uint8_t* reply,size_t* reply_size);
typedef void (*FiCardReset)(void* ctx);
typedef struct {
    bool powered,pending,tx,extension;
    uint8_t seq;
    uint32_t started,keep_at;
    size_t size;
    uint8_t frame[FI_CCID_MAX];
} FiCcid;
FI_SHORT_CALL void fi_ccid_reset(FiCcid* c,FiCardReset reset,void* ctx);
FI_SHORT_CALL void fi_ccid_receive(FiCcid* c,const uint8_t* frame,size_t n,uint32_t ms,FiCardApdu apdu,FiCardReset reset,void* ctx);
FI_SHORT_CALL void fi_ccid_tick(FiCcid* c,uint32_t ms);
FI_SHORT_CALL void fi_ccid_reply(FiCcid* c,const uint8_t* reply,size_t n);
FI_SHORT_CALL void fi_ccid_sent(FiCcid* c);
