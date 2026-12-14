#pragma once
#include "../call.h"
#include "../app_state.h"
#define FI_UI_APP_ID "flipiam_ui"
#define FI_SETTINGS_COUNT 17u
static inline bool fi_ui_cold_screen(Screen screen){
    return screen==Settings||screen==Backups||screen==RestoreMode||screen==RestoreConfirm||screen==AutoLock||screen==AddKind||screen==OathSetup||screen==Algorithm||screen==Digits||screen==OtpAlgorithm||screen==OtpDigits||screen==EntryMenu;
}
static inline unsigned fi_oath_options_count(uint8_t kind,bool typing){return 4u+(kind==FI_TOTP?3u:0u)+(typing?1u:0u);}
typedef enum {FiUiNone,FiUiQr,FiUiCdc,FiUiBle,FiUiCardStop,FiUiCardStart,FiUiCardMulti,FiUiCardSsh,FiUiPkiStop,FiUiPkiStart,FiUiKeyboard,FiUiFidoUse} FiUiDeferred;
/* Overlay synchrone dispatcher seul ; hooks ne sortent jamais d'un appel */
typedef struct {
    bool (*clock_otp_selftest)(const App*);
    __typeof__(&fi_clock_read) fi_clock_read;
    __typeof__(&fi_clock_write) fi_clock_write;
    bool (*oath_kind)(uint8_t);
    bool (*typing_available)(const App*);
    bool (*challenge_available)(const App*);
    bool (*piv_available)(const App*);
    void (*touch)(App*);
    void (*notify)(App*,const char*,Screen);
    void (*start_pin)(App*,Purpose);
    bool (*reload)(App*);
    void (*save_entry)(App*);
    void (*save_entry_as)(App*,bool);
    bool (*vault_active)(const App*);
    void (*vault_mutation_prompt)(App*,Purpose);
    void (*hide_value)(App*);
    void (*text_start)(App*,TextPurpose,const char*,const char*,size_t);
    bool (*secret_kind)(uint8_t);
    bool (*vault_test_available)(const App*);
    void (*hardware_snapshot)(const App*);
    bool (*load_entries)(App*);
    bool (*card_stop)(App*);
    bool (*hid_stop)(App*);
    void (*lock)(App*);
    void (*backups_release)(App*);
    bool (*provision_cdc_available)(const App*);
    bool (*provision_ble_available)(const App*);
    void (*list_model)(Model*,const char* const*,size_t,unsigned);
    __typeof__(&fi_yubico_available) fi_yubico_available;
    __typeof__(&fi_meta_read) fi_meta_read;
    __typeof__(&fi_meta_write) fi_meta_write;
    __typeof__(&fi_wipe) fi_wipe;
    __typeof__(&fi_hmac) fi_hmac;
    __typeof__(&fi_weave_vault_available) fi_weave_vault_available;
    __typeof__(&fi_vault_native_any) fi_vault_native_any;
    __typeof__(&fi_keystore_any) fi_keystore_any;
    __typeof__(&fi_entry_portable) fi_entry_portable;
    __typeof__(&fi_piv_rsa_decrypt_available) fi_piv_rsa_decrypt_available;
    __typeof__(&fi_pki_rsa_available) fi_pki_rsa_available;
    __typeof__(&fi_pgp_ed_available) fi_pgp_ed_available;
} FiUiHooks;
typedef struct {
    size_t size, app_size, hooks_size;
    void (*text)(App*,const FiUiHooks*);
    FiUiDeferred (*menu)(App*,const FiUiHooks*);
    void (*render)(App*,Model*,const FiUiHooks*);
} FiUiModule;
FI_SHORT_CALL const FiUiModule* fi_modules_open_ui(void);
FI_SHORT_CALL void fi_modules_close_ui(void);
