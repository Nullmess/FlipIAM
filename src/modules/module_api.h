#pragma once
#include "../fido.h"
#include "../ctaphid.h"
#include "../ctapble.h"
#include "../ctapnfc.h"
#include "../pki.h"
#include "../piv.h"
#include "../openpgp.h"

/* ABI versionnée même source ; ni secret ni état transport ds le module */
#define FI_MODULE_ABI 19u
#include "fido_transport_api.h"
#define FI_FIDO_APP_ID "flipiam_fido"
typedef struct {
    size_t size, app_size, hooks_size;
    __typeof__(&fi_fido_transport_poll) poll;
    __typeof__(&fi_fido_find) fi_fido_find;
    __typeof__(&fi_fido_find_id) fi_fido_find_id;
    __typeof__(&fi_fido_find_resident) fi_fido_find_resident;
    __typeof__(&fi_u2f_find) fi_u2f_find;
    __typeof__(&fi_fido_parse_caps) fi_fido_parse_caps;
    __typeof__(&fi_fido_info_limit) fi_fido_info_limit;
    __typeof__(&fi_fido_info_caps) fi_fido_info_caps;
    __typeof__(&fi_fido_agreement) fi_fido_agreement;
    __typeof__(&fi_fido_uv_token) fi_fido_uv_token;
    __typeof__(&fi_fido_cm_execute) fi_fido_cm_execute;
    __typeof__(&fi_fido_execute) fi_fido_execute;
    __typeof__(&fi_u2f_parse) fi_u2f_parse;
    __typeof__(&fi_u2f_execute) fi_u2f_execute;
    __typeof__(&fi_fido_candidates) fi_fido_candidates;
    __typeof__(&fi_hid_reset) fi_hid_reset;
    __typeof__(&fi_hid_set_caps) fi_hid_set_caps;
    __typeof__(&fi_hid_receive) fi_hid_receive;
    __typeof__(&fi_hid_tick) fi_hid_tick;
    __typeof__(&fi_hid_frame) fi_hid_frame;
    __typeof__(&fi_hid_sent) fi_hid_sent;
    __typeof__(&fi_hid_reply) fi_hid_reply;
    __typeof__(&fi_hid_keepalive) fi_hid_keepalive;
    __typeof__(&fi_hid_fail) fi_hid_fail;
    __typeof__(&fi_hid_agreement_reply) fi_hid_agreement_reply;
    __typeof__(&fi_hid_token_reply) fi_hid_token_reply;
    __typeof__(&fi_hid_cm_reply) fi_hid_cm_reply;
    __typeof__(&fi_hid_message) fi_hid_message;
    __typeof__(&fi_hid_u2f_message) fi_hid_u2f_message;
    __typeof__(&fi_hid_message_cancel) fi_hid_message_cancel;
    __typeof__(&fi_ble_session) fi_ble_session;
    __typeof__(&fi_ble_u2f_config) fi_ble_u2f_config;
    __typeof__(&fi_ble_fido2_config) fi_ble_fido2_config;
    __typeof__(&fi_ble_select) fi_ble_select;
    __typeof__(&fi_ble_u2f_session) fi_ble_u2f_session;
    __typeof__(&fi_ble_receive) fi_ble_receive;
    __typeof__(&fi_ble_tick) fi_ble_tick;
    __typeof__(&fi_ble_frame) fi_ble_frame;
    __typeof__(&fi_ble_sent) fi_ble_sent;
    __typeof__(&fi_nfc_begin) fi_nfc_begin;
    __typeof__(&fi_nfc_expired) fi_nfc_expired;
    __typeof__(&fi_nfc_response) fi_nfc_response;
    __typeof__(&fi_nfc_done) fi_nfc_done;
    __typeof__(&fi_nfc_session) fi_nfc_session;
} FiFidoModule;
#include "card_route_api.h"
#define FI_CARDS_APP_ID "flipiam_cards"
typedef struct {
    size_t size, app_size;
    __typeof__(&fi_card_route_reset) reset;
    __typeof__(&fi_card_route_apdu) apdu;
    __typeof__(&fi_pgp_ed_create) fi_pgp_ed_create;
    __typeof__(&fi_pki_create_role) fi_pki_create_role;
    __typeof__(&fi_pki_export_csr) fi_pki_export_csr;
    __typeof__(&fi_keystore_export_public) fi_keystore_export_public;
    __typeof__(&fi_pki_import_cert) fi_pki_import_cert;
    __typeof__(&fi_pki_export_cert) fi_pki_export_cert;
    __typeof__(&fi_pki_rsa_create_role) fi_pki_rsa_create_role;
    __typeof__(&fi_rsa_sign_digest) fi_rsa_sign_digest;
    __typeof__(&fi_piv_rsa_private) fi_piv_rsa_private;
    __typeof__(&fi_pgp_rsa_decipher) fi_pgp_rsa_decipher;
    __typeof__(&fi_piv_init) fi_piv_init;
    __typeof__(&fi_pki_card_init) fi_pki_card_init;
    __typeof__(&fi_piv_rsa_reply) fi_piv_rsa_reply;
    __typeof__(&fi_piv_apdu) fi_piv_apdu;
    __typeof__(&fi_piv_operate) fi_piv_operate;
    __typeof__(&fi_pki_card_sign) fi_pki_card_sign;
    __typeof__(&fi_openpgp_set_roles) fi_openpgp_set_roles;
    __typeof__(&fi_openpgp_init) fi_openpgp_init;
    __typeof__(&fi_openpgp_rsa_init) fi_openpgp_rsa_init;
    __typeof__(&fi_openpgp_rsa_reply) fi_openpgp_rsa_reply;
    __typeof__(&fi_openpgp_apdu) fi_openpgp_apdu;
    __typeof__(&fi_openpgp_operate_message) fi_openpgp_operate_message;
} FiCardsModule;

#define FI_CARD_SETUP_APP_ID "flipiam_card_setup"
typedef struct {
    size_t size;
    __typeof__(&fi_pgp_ed_create) fi_pgp_ed_create;
    __typeof__(&fi_pki_create_role) fi_pki_create_role;
    __typeof__(&fi_pki_export_csr) fi_pki_export_csr;
    __typeof__(&fi_keystore_export_public) fi_keystore_export_public;
    __typeof__(&fi_pki_import_cert) fi_pki_import_cert;
    __typeof__(&fi_pki_export_cert) fi_pki_export_cert;
    __typeof__(&fi_pki_rsa_create_role) fi_pki_rsa_create_role;
} FiCardSetupModule;

#define FI_BACKUP_APP_ID "flipiam_backup"
#include "store_private.h"
typedef struct {
    size_t size;
    __typeof__(&fi_backup_recover) fi_backup_recover;
    __typeof__(&fi_vault_escrow_read) fi_vault_escrow_read;
    __typeof__(&fi_vault_finalize) fi_vault_finalize;
    __typeof__(&fi_backup_export) fi_backup_export;
    __typeof__(&fi_backup_restore) fi_backup_restore;
    __typeof__(&fi_vault_import_resume) fi_vault_import_resume;
    __typeof__(&fi_keystore_reconcile) fi_keystore_reconcile;
} FiBackupModule;
