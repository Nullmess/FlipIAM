#include "ui_api.h"
#include "../clock_editor.h"
#include "module_api.h"
#include <flipper_application/flipper_application.h>
static const FiUiHooks* hooks;
#define clock_otp_selftest (hooks->clock_otp_selftest)
#define fi_clock_read (hooks->fi_clock_read)
#define fi_clock_write (hooks->fi_clock_write)
#define oath_kind (hooks->oath_kind)
#define typing_available (hooks->typing_available)
#define challenge_available (hooks->challenge_available)
#define piv_available (hooks->piv_available)
#define touch (hooks->touch)
#define notify (hooks->notify)
#define start_pin (hooks->start_pin)
#define reload (hooks->reload)
#define save_entry (hooks->save_entry)
#define save_entry_as (hooks->save_entry_as)
#define vault_active (hooks->vault_active)
#define vault_mutation_prompt (hooks->vault_mutation_prompt)
#define hide_value (hooks->hide_value)
#define text_start (hooks->text_start)
#define secret_kind (hooks->secret_kind)
#define vault_test_available (hooks->vault_test_available)
#define hardware_snapshot (hooks->hardware_snapshot)
#define load_entries (hooks->load_entries)
#define card_stop (hooks->card_stop)
#define hid_stop (hooks->hid_stop)
#define lock (hooks->lock)
#define backups_release (hooks->backups_release)
#define provision_cdc_available (hooks->provision_cdc_available)
#define provision_ble_available (hooks->provision_ble_available)
#define list_model (hooks->list_model)
#define fi_yubico_available (hooks->fi_yubico_available)
#define fi_meta_read (hooks->fi_meta_read)
#define fi_meta_write (hooks->fi_meta_write)
#define fi_wipe (hooks->fi_wipe)
#define fi_hmac (hooks->fi_hmac)
#define fi_weave_vault_available (hooks->fi_weave_vault_available)
#define fi_vault_native_any (hooks->fi_vault_native_any)
#define fi_keystore_any (hooks->fi_keystore_any)
#define fi_entry_portable (hooks->fi_entry_portable)
#define fi_piv_rsa_decrypt_available (hooks->fi_piv_rsa_decrypt_available)
#define fi_pki_rsa_available (hooks->fi_pki_rsa_available)
#define fi_pgp_ed_available (hooks->fi_pgp_ed_available)
#if !defined(FI_NATIVE_LINKED)
#define FI_IMPORT_LINKAGE static
#define FI_IMPORT_BASE32 fi_overlay_base32
#define FI_IMPORT_URI fi_overlay_oath_uri
#define FI_IMPORT_HEX fi_overlay_hex_decode
#define FI_IMPORT_WITH_HEX
#include "base32_import.inc"
#include "oath_import.inc"
#define fi_oath_uri fi_overlay_oath_uri
#define fi_hex_decode fi_overlay_hex_decode
#define fi_base32 fi_overlay_base32
#endif
#include "ui_actions.inc"
#include "ui_render.inc"
static void text_action(App* a,const FiUiHooks* h){hooks=h;on_text(a);hooks=NULL;}
static FiUiDeferred menu(App* a,const FiUiHooks* h){hooks=h;FiUiDeferred r=menu_action(a);hooks=NULL;return r;}
static void render(App* a,Model* m,const FiUiHooks* h){hooks=h;render_cold(a,m);hooks=NULL;}
static const FiUiModule api={sizeof api,sizeof(App),sizeof(FiUiHooks),text_action,menu,render};
static const FlipperAppPluginDescriptor descriptor={.appid=FI_UI_APP_ID,.ep_api_version=FI_MODULE_ABI,.entry_point=&api};
const FlipperAppPluginDescriptor* flipiam_ui_ep(void){return &descriptor;}
