/** Discovery features ; capacités = interfaces implémentées, pas le matériel */
#pragma once
#include "weave.h"
#ifdef __cplusplus
extern "C" {
#endif
#define WEAVE_PLATFORM_API_VERSION 1U
#define WEAVE_CAP_NETWORK (1UL << 0)
#define WEAVE_CAP_USB_HID (1UL << 1) /* USB v2 */
#define WEAVE_CAP_USB_CCID (1UL << 2)
#define WEAVE_CAP_USB_COMPOSITE (1UL << 3)
#define WEAVE_CAP_SECURITY_V4 (1UL << 4)
#define WEAVE_CAP_PERMISSIONS_V2 (1UL << 5)
#define WEAVE_CAP_KEYSTORE (1UL << 6)
#define WEAVE_CAP_VAULT_RECOVERY (1UL << 7)
#define WEAVE_CAP_BLE_GATT (1UL << 8)
/* Features de sécurité fortes réservées, non annoncées par ce firmware */
#define WEAVE_CAP_HARDWARE_ANTI_ROLLBACK (1UL << 9)
#define WEAVE_CAP_MEMORY_ISOLATION (1UL << 10)
#define WEAVE_CAP_NFC_ISODEP (1UL << 11)
#define WEAVE_CAP_BLE_GATT_V2 (1UL << 12)
#define WEAVE_CAP_NFC_SESSIONS (1UL << 13)
#define WEAVE_CAP_BLE_INITIAL_VALUES (1UL << 14)
#define WEAVE_CAP_USB_CCID_PIN_CONFIG (1UL << 15)
#define WEAVE_CAP_VERIFIED_PLUGIN_LOADING (1UL << 16)
#define WEAVE_STATE_GATEWAY_USB (1UL << 0)
#define WEAVE_STATE_GATEWAY_BLE (1UL << 1)
#define WEAVE_STATE_USB_CDC_AVAILABLE (1UL << 2)
uint32_t weave_platform_capabilities(void);
uint32_t weave_platform_state(Weave* weave);
#ifdef __cplusplus
}
#endif
