#include "companion_api.h"
#include "module_api.h"
#include <flipper_application/flipper_application.h>
static const FiCompanionHooks* hooks;
static void bind(const FiCompanionHooks* h){hooks=h;}
#define now hooks->now
#define provision_live hooks->live
#define provision_clear hooks->clear
#define provision_finish hooks->finish
#define provision_cdc_close hooks->close
#define provision_cdc_available hooks->cdc_available
#define provision_ble_available hooks->ble_available
#define export_offer_live hooks->offer_live
#define load_entries hooks->load_entries
#define hide_value hooks->hide_value
#define notify hooks->notify
#define fi_sha256_read hooks->hash_read
#define fi_backup_list hooks->backup_list
#if !defined(FI_NATIVE_LINKED)
#define FI_IMPORT_LINKAGE static
#define FI_IMPORT_BASE32 fi_overlay_base32
#define FI_IMPORT_URI fi_overlay_oath_uri
#include "base32_import.inc"
#include "oath_import.inc"
#define fi_oath_uri fi_overlay_oath_uri
#endif
#include "companion_files.inc"
#include "companion_impl.inc"
static const FiCompanionModule api={
    .size=sizeof(api),.app_size=sizeof(App),.cdc_size=sizeof(ProvisionCdc),.hooks_size=sizeof(FiCompanionHooks),.bind=bind,
    .start=provision_start,.cdc_start=provision_cdc_start,.ble_start=provision_ble_start,
    .offer_start=export_offer_start,.upload_start=upload_start,.read=provision_read,.commit=provision_commit,
    .poll=provision_cdc_poll,.export_commit=export_commit,.upload_commit=upload_commit,
};
static const FlipperAppPluginDescriptor descriptor={.appid=FI_COMPANION_APP_ID,.ep_api_version=FI_MODULE_ABI,.entry_point=&api};
const FlipperAppPluginDescriptor* flipiam_companion_ep(void){return &descriptor;}
