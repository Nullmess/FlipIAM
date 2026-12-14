#include "../compact.h"
#include "module_api.h"
#include <flipper_application/flipper_application.h>

static const FiCardsModule api = {
    .size = sizeof(api),.app_size=sizeof(App),.reset=fi_card_route_reset,.apdu=fi_card_route_apdu,
    .fi_pgp_ed_create = fi_pgp_ed_create,
    .fi_pki_create_role = fi_pki_create_role,
    .fi_pki_export_csr = fi_pki_export_csr,
    .fi_keystore_export_public = fi_keystore_export_public,
    .fi_pki_import_cert = fi_pki_import_cert,
    .fi_pki_export_cert = fi_pki_export_cert,
    .fi_pki_rsa_create_role = fi_pki_rsa_create_role,
    .fi_rsa_sign_digest = fi_rsa_sign_digest,
    .fi_piv_rsa_private = fi_piv_rsa_private,
    .fi_pgp_rsa_decipher = fi_pgp_rsa_decipher,
    .fi_piv_init = fi_piv_init,
    .fi_pki_card_init = fi_pki_card_init,
    .fi_piv_rsa_reply = fi_piv_rsa_reply,
    .fi_piv_apdu = fi_piv_apdu,
    .fi_piv_operate = fi_piv_operate,
    .fi_pki_card_sign = fi_pki_card_sign,
    .fi_openpgp_set_roles = fi_openpgp_set_roles,
    .fi_openpgp_init = fi_openpgp_init,
    .fi_openpgp_rsa_init = fi_openpgp_rsa_init,
    .fi_openpgp_rsa_reply = fi_openpgp_rsa_reply,
    .fi_openpgp_apdu = fi_openpgp_apdu,
    .fi_openpgp_operate_message = fi_openpgp_operate_message,
};
static const FlipperAppPluginDescriptor descriptor = {
    .appid = FI_CARDS_APP_ID,
    .ep_api_version = FI_MODULE_ABI,
    .entry_point = &api,
};
const FlipperAppPluginDescriptor* flipiam_cards_ep(void) { return &descriptor; }
