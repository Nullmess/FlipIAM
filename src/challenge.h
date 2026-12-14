#pragma once
#include "call.h"
#include "ccid.h"
#include "store.h"
/* App CCID FlipIAM (pas HID YubiKey) ; SELECT F0464C495049414D01 ; HMAC ds PIN profil */
typedef struct {bool selected;uint8_t size,input[65];} FiChallenge;
FI_SHORT_CALL void fi_challenge_reset(void* ctx);
FI_SHORT_CALL FiCardAction fi_challenge_apdu(void* ctx,const uint8_t* apdu,size_t n,uint8_t* out,size_t* size);
FI_SHORT_CALL size_t fi_challenge_operate(Storage* s,const char* profile,const char* id,const uint8_t master[32],const uint8_t* input,size_t size,const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]);
