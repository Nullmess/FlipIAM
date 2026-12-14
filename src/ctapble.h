#pragma once
#include "call.h"
#include "ctaphid.h"
#include "backends/weave/include/weave/weave_ble.h"
/* Framing CTAP2 BLE seul ; 1 génération, ATT 20 o ; cancel/join worker avant nvx req */
typedef struct {
    FiHid ctap;
    uint32_t generation, rx_at;
    uint16_t rx_size, rx_used, tx_used;
    uint8_t rx_command, rx_seq, tx_seq;
    bool rx, tx_first, u2f, negotiated;
    /* Réassemblage via ctap.in ; framing BLE et USB jamais ensemble */
} FiBle;
FI_SHORT_CALL void fi_ble_session(FiBle* b,uint32_t generation,bool hmac,bool ed25519);
/* U2F legacy = Service Revision 1.0 statique ; jamais CTAP2 */
FI_SHORT_CALL void fi_ble_u2f_config(WeaveBleConfig* config);
#define FI_BLE_REVISION 0x20u
#define FI_BLE_REVISION_CHAR 3u
/* Service FIDO2 seul ; 4e caractéristique = bitfield de révision */
FI_SHORT_CALL void fi_ble_fido2_config(WeaveBleConfig* config);
FI_SHORT_CALL bool fi_ble_select(FiBle* b,uint32_t generation,const uint8_t* data,size_t size);
FI_SHORT_CALL void fi_ble_u2f_session(FiBle* b,uint32_t generation);
FI_SHORT_CALL void fi_ble_receive(FiBle* b,uint32_t generation,const uint8_t* data,size_t size,uint32_t now);
FI_SHORT_CALL void fi_ble_tick(FiBle* b,uint32_t now);
FI_SHORT_CALL size_t fi_ble_frame(const FiBle* b,uint8_t frame[WEAVE_BLE_PACKET_MAX]);
FI_SHORT_CALL void fi_ble_sent(FiBle* b);
