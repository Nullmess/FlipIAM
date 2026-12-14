#pragma once
#include "../call.h"
#include "../app_state.h"
#define FI_COMPANION_APP_ID "flipiam_companion"
/* Table callbacks privés, jamais sérialisée ; plugin ne survit pas à la session */
typedef struct {
    uint32_t (*now)(void);
    bool (*live)(const App*);
    void (*clear)(App*);
    void (*finish)(App*,const char*);
    void (*close)(App*);
    bool (*cdc_available)(const App*);
    bool (*ble_available)(const App*);
    bool (*offer_live)(const App*);
    bool (*load_entries)(App*);
    void (*hide_value)(App*);
    void (*notify)(App*,const char*,Screen);
    __typeof__(&fi_sha256_read) hash_read;
    __typeof__(&fi_backup_list) backup_list;
} FiCompanionHooks;
typedef struct {
    size_t size;
    size_t app_size, cdc_size, hooks_size;
    void (*bind)(const FiCompanionHooks*);
    void (*start)(App*);
    void (*cdc_start)(App*);
    void (*ble_start)(App*);
    void (*offer_start)(App*,bool);
    void (*upload_start)(App*,uint8_t,bool);
    void (*read)(App*);
    void (*commit)(App*);
    void (*poll)(App*);
    bool (*export_commit)(App*,ProvisionCdc*);
    bool (*upload_commit)(App*,ProvisionCdc*);
} FiCompanionModule;
FI_SHORT_CALL const FiCompanionModule* fi_modules_open_companion(void);
FI_SHORT_CALL const FiCompanionModule* fi_modules_companion(void);
FI_SHORT_CALL void fi_modules_close_companion(void);
