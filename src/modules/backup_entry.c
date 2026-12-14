#include "module_api.h"
#include <flipper_application/flipper_application.h>
static const FiBackupModule api = { .size=sizeof(api), .fi_backup_recover=fi_backup_recover, .fi_vault_escrow_read=fi_vault_escrow_read, .fi_vault_finalize=fi_vault_finalize, .fi_backup_export=fi_backup_export, .fi_backup_restore=fi_backup_restore, .fi_vault_import_resume=fi_vault_import_resume, .fi_keystore_reconcile=fi_keystore_reconcile };
static const FlipperAppPluginDescriptor descriptor={.appid=FI_BACKUP_APP_ID,.ep_api_version=FI_MODULE_ABI,.entry_point=&api};
const FlipperAppPluginDescriptor* flipiam_backup_ep(void){return &descriptor;}
