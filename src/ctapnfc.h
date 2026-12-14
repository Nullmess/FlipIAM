#pragma once
#include "call.h"
#include "ctaphid.h"
#include "backends/weave/include/weave/weave_nfc.h"
/* Générations RF NFC v2 bornent SELECT, key agreement, tokens UV, curseurs */
#define FI_NFC_MAX_MSG (WEAVE_NFC_PACKET_MAX-9u)
#define FI_NFC_DEADLINE_MS (WEAVE_NFC_RESPONSE_MS-1000u)
typedef struct {
    WeaveNfcRequest request;
    uint32_t started, generation;
    size_t le, size;
    bool active, cbor, selected;
    uint8_t data[WEAVE_NFC_PACKET_MAX];
} FiNfc;
/* Recevoir direct ds data, puis lancer 1 transaction */
FI_SHORT_CALL bool fi_nfc_begin(FiNfc* n,FiHid* h,const WeaveNfcRequest* request,uint32_t now,bool hmac,bool ed25519);
FI_SHORT_CALL bool fi_nfc_expired(const FiNfc* n,uint32_t now);
/* Renvoyer réponse APDU complète, jamais un fragment en cache */
FI_SHORT_CALL size_t fi_nfc_response(FiNfc* n,const FiHid* h);
FI_SHORT_CALL void fi_nfc_done(FiNfc* n,FiHid* h);
/* Effacer tout état protocole au changement/fin de génération RF */
FI_SHORT_CALL void fi_nfc_session(FiNfc* n,FiHid* h,uint32_t generation);
