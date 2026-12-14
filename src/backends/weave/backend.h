#pragma once
#include "../../call.h"
#include <stdint.h>
#include <stdbool.h>
#include "include/weave/weave.h"
#include "include/weave/weave_usb.h"
#include "include/weave/weave_security.h"
#include "include/weave/weave_permissions.h"
#include "include/weave/weave_platform.h"
#include "include/weave/weave_ble.h"
#include "include/weave/weave_nfc.h"
#include "include/weave/weave_keystore.h"
#include "symbols.h"
#include "../../crypto.h"
typedef enum {FiKdfNative=0, FiKdfPending, FiKdfWeave} FiKdfMode;

/* Imports optionnels typés ; typeof non évalué, pas de relocation ELF */
#define FI_WEAVE_FIELD(symbol) __typeof__(&symbol) symbol;
typedef struct FiWeave {
    FI_WEAVE_NETWORK_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_INPUT_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_USB_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_SECURITY_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_PERMISSIONS_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_SECURITY_V4_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_PLATFORM_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_BLE_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_NFC_SYMBOLS(FI_WEAVE_FIELD)
    FI_WEAVE_KEYSTORE_SYMBOLS(FI_WEAVE_FIELD)
    uint32_t security_version, capabilities;
    bool platform, ble, nfc, keystore;
    FiKdfMode kdf_mode;
    bool recognized, version_ok, network, input, usb, security, permissions, oath;
} FiWeave;
#undef FI_WEAVE_FIELD

#if defined(__arm__) || defined(FI_WEAVE_HASH_IMPORTS)
typedef uint32_t FiWeaveSymbol;
#else
typedef const char* FiWeaveSymbol;
#endif
typedef uintptr_t (*FiWeaveResolve)(void* ctx, FiWeaveSymbol symbol);
/* Checks version et présence ≠ attestation cryptographique */
FI_SHORT_CALL void fi_weave_probe(FiWeave* api, const char* origin, const char* version,
                    FiWeaveResolve resolve, void* ctx);
FI_SHORT_CALL void fi_weave_init(FiWeave* api);
/* Fallback natif seulement si backend non choisi au probe ; jamais de faux code */
FI_SHORT_CALL bool fi_weave_otp(const FiWeave* api, unsigned alg, const uint8_t* key, size_t key_size,
                  uint64_t moving, unsigned digits, uint32_t* code);
/* Appel PIN worker seul ; 1er appel valide vecteur public ; pas de retry autre provider */
FI_SHORT_CALL bool fi_weave_kdf(void* provider,const char pin[6],const uint8_t salt[16],uint32_t rounds,
                  uint8_t out[32],FiKdfProgress report,void* context);

/* Bridge migration vérifié, valeurs imprimables seules ; retry avec même source */
typedef enum {FiVaultSecret=3,FiVaultStatic=4} FiVaultValueKind;
typedef enum {FiVaultStageCopy,FiVaultStageVerify,FiVaultStageDiscard} FiVaultStageAction;
typedef enum {
    FiVaultStageOk,FiVaultStageUnavailable,FiVaultStageInvalid,FiVaultStageMissing,
    FiVaultStageConflict,FiVaultStageDenied,FiVaultStageQuota,FiVaultStageFailed
} FiVaultStageResult;
FI_SHORT_CALL bool fi_weave_vault_available(const FiWeave* api);
FI_SHORT_CALL FiVaultStageResult fi_weave_vault_stage(const FiWeave* api,FiVaultStageAction action,
    const char* profile,const char* entry,const uint8_t master[32],
    FiVaultValueKind kind,const uint8_t* value,size_t size);

/* Lit octets natifs après validation exacte de la valeur escrow authentifiée */
FI_SHORT_CALL bool fi_weave_vault_read(const FiWeave* api,const char* profile,const char* entry,const uint8_t master[32],FiVaultValueKind kind,uint8_t* value,size_t size);

/* Payload natif non vérifié ; seulement pour callers qui vérifient le commitment FIE2 */
FI_SHORT_CALL bool fi_weave_vault_load(const FiWeave* api,const char* profile,const char* entry,const uint8_t master[32],FiVaultValueKind kind,uint8_t* value,size_t size);
