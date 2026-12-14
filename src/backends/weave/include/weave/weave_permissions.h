/** Permissions Weave ; consent explicite, refus par défaut ; pas de sandbox mémoire */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define WEAVE_PERMISSIONS_API_VERSION 3U
typedef enum {
    WeavePermissionHttp = 0,
    WeavePermissionSocket,
    WeavePermissionUpload,
    WeavePermissionVault,
    WeavePermissionUsb,
    WeavePermissionKeystore,
    WeavePermissionBle,
    WeavePermissionNfc,
    WeavePermissionRemoteInput,
    WeavePermissionCount,
} WeavePermission;
/* Bloque pour consent device ; false si refus ou UI indispo ; jamais depuis callback */
bool weave_permission_check(WeavePermission capability);
/* Query ne demande rien */
bool weave_permission_has(WeavePermission capability);
/* Révoque grants RAM + libère leases USB/BLE/NFC de l'appli, sérialisé */
void weave_permission_revoke_self(void);
#ifdef __cplusplus
}
#endif
