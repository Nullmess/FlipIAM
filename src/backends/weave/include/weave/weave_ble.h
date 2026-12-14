/** Serveur GATT générique ; 1 lease, 1 service, 4 caractéristiques max */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
#define WEAVE_BLE_API_VERSION 3U
#define WEAVE_BLE_CHAR_MAX 4U
/* Paquet ATT unique prudent ; pas d'écritures longues ni préparées */
#define WEAVE_BLE_PACKET_MAX 20U
#define WEAVE_BLE_READ 1U
#define WEAVE_BLE_WRITE 2U
#define WEAVE_BLE_NOTIFY 4U
#define WEAVE_BLE_WRITE_COMMAND 8U
#define WEAVE_BLE_INDICATE 16U
typedef struct { uint8_t size; uint8_t bytes[16]; } WeaveBleUuid;
typedef struct { WeaveBleUuid uuid; uint8_t properties; uint8_t max_size; } WeaveBleCharacteristic;
typedef struct {
    WeaveBleUuid service;
    uint8_t count;
    WeaveBleCharacteristic characteristics[WEAVE_BLE_CHAR_MAX];
} WeaveBleConfig;
typedef enum {
    WeaveBleOk, WeaveBleInvalid, WeaveBleDenied, WeaveBleBusy,
    WeaveBleNotOwner, WeaveBleDisconnected, WeaveBleNoData,
    WeaveBleOverflow, WeaveBleUnavailable,
} WeaveBleResult;
typedef struct { uint32_t connection; bool connected; } WeaveBleState;
/* Valeurs initiales publiques avant advertising ; size=0 = pas d'init ; aucun secret */
typedef struct { uint8_t size; uint8_t data[WEAVE_BLE_PACKET_MAX]; } WeaveBleInitialValue;
WeaveBleResult weave_ble_acquire(void* owner, const WeaveBleConfig* config);
WeaveBleResult weave_ble_acquire_ex(void* owner, const WeaveBleConfig* config,
    const WeaveBleInitialValue* values, size_t count);
WeaveBleResult weave_ble_release(void* owner);
WeaveBleResult weave_ble_state(void* owner, WeaveBleState* state);
/* OVERFLOW 1 fois après purge ; connexion invalide, reset état appli */
WeaveBleResult weave_ble_receive(void* owner, uint32_t connection, uint8_t* characteristic,
    uint8_t* data, size_t capacity, size_t* size);
/* Valeurs persistantes entre connexions, pas de secret ; indication non ack = Busy */
WeaveBleResult weave_ble_update(void* owner, uint32_t connection, uint8_t characteristic,
    const uint8_t* data, size_t size);
#ifdef __cplusplus
}
#endif
