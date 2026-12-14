#include "../compact.h"
#include "module_api.h"
#include <flipper_application/flipper_application.h>
static const FiCardSetupModule api={
    .size=sizeof(api),
    .fi_pgp_ed_create=fi_pgp_ed_create,
    .fi_pki_create_role=fi_pki_create_role,
    .fi_pki_export_csr=fi_pki_export_csr,
    .fi_keystore_export_public=fi_keystore_export_public,
    .fi_pki_import_cert=fi_pki_import_cert,
    .fi_pki_export_cert=fi_pki_export_cert,
    .fi_pki_rsa_create_role=fi_pki_rsa_create_role,
};
static const FlipperAppPluginDescriptor descriptor={.appid=FI_CARD_SETUP_APP_ID,.ep_api_version=FI_MODULE_ABI,.entry_point=&api};
const FlipperAppPluginDescriptor* flipiam_card_setup_ep(void){return &descriptor;}
