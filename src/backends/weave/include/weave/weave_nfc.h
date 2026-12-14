/** Transport NFC ISO14443-4A (ISO-DEP) périphérique, expérimental */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define WEAVE_NFC_API_VERSION 2U
#define WEAVE_NFC_PACKET_MAX 1024U
#define WEAVE_NFC_RESPONSE_MS 15000U
typedef enum {
    WeaveNfcOk, WeaveNfcInvalid, WeaveNfcDenied, WeaveNfcBusy, WeaveNfcNotOwner,
    WeaveNfcNoData, WeaveNfcExpired, WeaveNfcUnavailable,
} WeaveNfcResult;
typedef struct {
    uint32_t id;
    size_t size;
    size_t response_max;
} WeaveNfcRequest;
typedef struct {
    uint32_t generation;
    bool active;
} WeaveNfcSession;
/* Génération locale au boot firmware, pas identité pair ; reset si changée */
WeaveNfcResult weave_nfc_session(void* owner, WeaveNfcSession* session);
/* Snapshot atomique de la génération avec la requête */
WeaveNfcResult weave_nfc_receive_ex(void* owner, WeaveNfcRequest* request,
    WeaveNfcSession* session, uint8_t* data, size_t capacity);
/* UID 4 o aléatoire non unique par lease */
WeaveNfcResult weave_nfc_acquire(void* owner);
WeaveNfcResult weave_nfc_release(void* owner);
/* Reçu 1 fois par requête ; buffers trop petits ne la consomment pas */
WeaveNfcResult weave_nfc_receive(void* owner, WeaveNfcRequest* request, uint8_t* data, size_t capacity);
/* Appel réussi met la réponse en file ; ≠ preuve de livraison RF */
WeaveNfcResult weave_nfc_respond(void* owner, uint32_t id, const uint8_t* data, size_t size);
#ifdef __cplusplus
}
#endif
