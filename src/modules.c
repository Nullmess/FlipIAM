#include "compact.h"
#include "modules.h"
#define FI_STORE_IMPORTS
#include "modules/module_api.h"
#include "modules/companion_api.h"
#include "modules/ui_api.h"
#include <flipper_application/plugins/plugin_manager.h>
#include <loader/firmware_api/firmware_api.h>
#include <core/memmgr_heap.h>
#include <string.h>

static FiModuleFailure module_failure;
FiModuleFailure fi_modules_last_failure(void){return module_failure;}

#define TAG "FlipIAMModules"
/* SHA-256 des FAL embarqués scellé au build ; hash zéro refusé */
#define FI_MANIFEST_MAGIC "FI-FAL-SHA256-04"
#define FI_MODULE_COUNT 6u
#define FI_MANIFEST_SIZE (16u+FI_MODULE_COUNT*40u)
#define FI_BUDGET_OFFSET (16u+FI_MODULE_COUNT*32u)
#ifdef __arm__
__attribute__((used,section(".fi_manifest")))
static const volatile uint8_t fi_module_manifest[FI_MANIFEST_SIZE]=FI_MANIFEST_MAGIC;
#else
/* Test host fournit un manifeste peuplé indépendamment */
extern volatile uint8_t fi_module_manifest[FI_MANIFEST_SIZE];
#endif
static size_t module_read(void* context,uint8_t* out,size_t size){return storage_file_read(context,out,size);}
static unsigned module_index(const char* id){return !strcmp(id,FI_FIDO_APP_ID)?0:!strcmp(id,FI_CARDS_APP_ID)?1:!strcmp(id,FI_BACKUP_APP_ID)?2:!strcmp(id,FI_COMPANION_APP_ID)?3:!strcmp(id,FI_UI_APP_ID)?4:!strcmp(id,FI_CARD_SETUP_APP_ID)?5:FI_MODULE_COUNT;}
static bool module_verified(const char* id,const char* path){
    unsigned index=module_index(id);
    if(index>=FI_MODULE_COUNT)return false;
    uint8_t expected[32],actual[32]={0};uint8_t nonzero=0;
    for(unsigned i=0;i<16;i++)if(fi_module_manifest[i]!=(uint8_t)FI_MANIFEST_MAGIC[i])return false;
    for(unsigned i=0;i<32;i++){expected[i]=fi_module_manifest[16+32*index+i];nonzero|=expected[i];}
    if(!nonzero)return false;
    Storage* storage=furi_record_open(RECORD_STORAGE);if(!storage)return false;
    File* file=storage_file_alloc(storage);bool ok=false;
    if(file&&storage_file_open(file,path,FSAM_READ,FSOM_OPEN_EXISTING)){
        uint64_t size=storage_file_size(file);
        ok=size>0&&size<=512u*1024u&&fi_sha256_read(module_read,file,(size_t)size,actual)&&storage_file_size(file)==size&&fi_equal(expected,actual,32);
        if(!storage_file_close(file))ok=false;
    }
    if(file)storage_file_free(file);
    furi_record_close(RECORD_STORAGE);fi_wipe(expected,sizeof expected);fi_wipe(actual,sizeof actual);return ok;
}
/* Symboles privés exposés = ceux utilisés ; resolver SDK le reste ; collisions vérif */
typedef struct { uint32_t hash; uintptr_t address; } FiPrivateSymbol;
static const FiPrivateSymbol private_symbols[]={
    {0x00a3dc6fu, (uintptr_t)&fi_entry_write},
    {0x0d0335e3u, (uintptr_t)&fi_store_ks_algorithm},
    {0x144d4feau, (uintptr_t)&fi_store_blob_path},
    {0x158ebaebu, (uintptr_t)&fi_equal},
    {0x178409d6u, (uintptr_t)&fi_store_large_path},
    {0x1a58bde5u, (uintptr_t)&fi_store_legacy_intent},
    {0x1e98e8f8u, (uintptr_t)&fi_rsa_width},
    {0x2038802bu, (uintptr_t)&fi_cert_write},
    {0x249673bbu, (uintptr_t)&fi_store_vault_source},
    {0x25f14c2bu, (uintptr_t)&fi_store_ks_check_entry},
    {0x25f827acu, (uintptr_t)&fi_vault_native_any},
    {0x25f87310u, (uintptr_t)&fi_vault_native_set},
    {0x2745100cu, (uintptr_t)&fi_vault_crud},
    {0x2c08ce9eu, (uintptr_t)&fi_store_derive},
    {0x37665c62u, (uintptr_t)&fi_store_aad_make},
    {0x37962935u, (uintptr_t)&fi_store_id_new},
    {0x390250f0u, (uintptr_t)&fi_keystore_any},
    {0x3a096ca6u, (uintptr_t)&fi_store_import_path},
    {0x3b77419du, (uintptr_t)&fi_store_entry_path},
    {0x3c1d0d8fu, (uintptr_t)&fi_store_entry_write_at},
    {0x3c46fc6eu, (uintptr_t)&fi_store_clean_path},
    {0x3d4fbffbu, (uintptr_t)&fi_store_ks_dir},
    {0x3f60a3c8u, (uintptr_t)&fi_store_u2f_hint_write},
    {0x4a5ff151u, (uintptr_t)&fi_store_rsa_path},
    {0x4cab4b5du, (uintptr_t)&fi_vault_import_pending},
    {0x4cfa616fu, (uintptr_t)&fi_store_mkdir_ok},
    {0x54828d92u, (uintptr_t)&fi_store_crud_aad},
    {0x5cd95b8fu, (uintptr_t)&fi_store_read_exact},
    {0x61cffc6bu, (uintptr_t)&fi_store_blob_remove},
    {0x62027280u, (uintptr_t)&fi_store_entry_read_at},
    {0x698f9b8du, (uintptr_t)&fi_store_marker_path},
    {0x6fd6cbe3u, (uintptr_t)&fi_vault_pending},
    {0x80012e15u, (uintptr_t)&fi_store_ks_public_size},
    {0x80d86c9cu, (uintptr_t)&fi_store_crud_valid},
    {0x80d86e29u, (uintptr_t)&fi_store_crud_value},
    {0x84a7a02au, (uintptr_t)&fi_store_dir_path},
    {0x85e96f45u, (uintptr_t)&fi_vault_native_state},
    {0x91ad2da2u, (uintptr_t)&fi_store_vault_ref_read},
    {0x92e59cfdu, (uintptr_t)&fi_entry_portable},
    {0x9980d547u, (uintptr_t)&fi_store_vault_commitment},
    {0xa25108d5u, (uintptr_t)&fi_store_entry_read_raw},
    {0xa2955c26u, (uintptr_t)&fi_store_write_atomic},
    {0xa4e9592bu, (uintptr_t)&fi_vault_native_index_valid},
    {0xa5375339u, (uintptr_t)&fi_store_name_ok},
    {0xa6208855u, (uintptr_t)&fi_meta_read},
    {0xa893c4f7u, (uintptr_t)&fi_store_vault_path},
    {0xaacbe6c0u, (uintptr_t)&fi_store_entry_valid},
    {0xab534777u, (uintptr_t)&fi_hash},
    {0xab53782cu, (uintptr_t)&fi_hmac},
    {0xab5ba2c8u, (uintptr_t)&fi_wipe},
    {0xaba1a8bcu, (uintptr_t)&fi_cert_read},
    {0xac0ad5abu, (uintptr_t)&fi_store_ks_material},
    {0xac2614bbu, (uintptr_t)&fi_store_valid_id},
    {0xad20e26du, (uintptr_t)&fi_entries},
    {0xb21fc14cu, (uintptr_t)&fi_store_hotp_ledger},
    {0xb656c6a3u, (uintptr_t)&fi_store_no_pending_restore},
    {0xba1c4e04u, (uintptr_t)&fi_store_native_dir},
    {0xba308c80u, (uintptr_t)&fi_entry_read},
    {0xcd2d72fbu, (uintptr_t)&fi_restore_pending},
    {0xce8f6b8au, (uintptr_t)&fi_store_resident_remove},
    {0xd07c4f8fu, (uintptr_t)&fi_store_ks_guard},
    {0xd0b92559u, (uintptr_t)&fi_store_ks_absent},
    {0xd26c52dbu, (uintptr_t)&fi_vault_native_recover_marker},
    {0xd64b8c45u, (uintptr_t)&fi_store_ks_commit},
    {0xe47b245bu, (uintptr_t)&fi_keystore_delete},
    {0xe4dda348u, (uintptr_t)&fi_store_crud_read},
    {0xe74c3a1cu, (uintptr_t)&fi_store_ks_load},
    {0xe74e3289u, (uintptr_t)&fi_store_ks_path},
    {0xe7e38f77u, (uintptr_t)&fi_entry_delete},
    {0xf1d86b49u, (uintptr_t)&fi_store_resident_path},
    {0xf6df9d38u, (uintptr_t)&fi_store_restore_recover},
    {0xf7771a49u, (uintptr_t)&fi_keystore_available},
    {0xf7e7e2c2u, (uintptr_t)&fi_store_native_absent},
};
static bool resolve(const ElfApiInterface* api, uint32_t hash, Elf32_Addr* address) {
    UNUSED(api);
    size_t lo=0,hi=sizeof private_symbols/sizeof *private_symbols;
    while(lo<hi){
        size_t mid=lo+(hi-lo)/2;
        if(private_symbols[mid].hash<hash)lo=mid+1;
        else hi=mid;
    }
    if(lo<sizeof private_symbols/sizeof *private_symbols&&private_symbols[lo].hash==hash){
        *address=(Elf32_Addr)private_symbols[lo].address;return true;
    }
    return firmware_api_interface->resolver_callback(firmware_api_interface,hash,address);
}
/* Noms et phases de module fixes, pas de valeur user */
#define FI_MODULE_METRIC(id,phase) FURI_LOG_I(TAG,"FIHW1 module id=%s phase=%s free=%lu largest=%lu",id,phase,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block())
static ElfApiInterface interface;
/* Heap libre gardé après load ; module menu léger ; RPC BLE laisse peu (185 Ko) */
static uint32_t module_reserve(const char* id){return !strcmp(id,FI_UI_APP_ID)?4096u:16384u;}
static PluginManager* open_module(const char* id,const char* path) {
    /* Preload vérifie taille section ; réserver place pour metadata loader */
    module_failure=FiModuleNone;
    if(memmgr_get_free_heap()<8192u || memmgr_heap_get_max_free_block()<4096u){module_failure=FiModuleMemory;return NULL;}
    if(!module_verified(id,path)){module_failure=FiModuleIntegrity;FURI_LOG_W(TAG,"Module integrity check failed: %s",id);return NULL;}
    unsigned index=module_index(id);uint32_t preload=0,largest=0;
    for(unsigned i=0;i<4;i++){
        preload|=(uint32_t)fi_module_manifest[FI_BUDGET_OFFSET+index*8+i]<<(8*i);
        largest|=(uint32_t)fi_module_manifest[FI_BUDGET_OFFSET+4+index*8+i]<<(8*i);
    }
    if(!largest||largest>preload||preload>512u*1024u||
       memmgr_get_free_heap()<preload+module_reserve(id)||memmgr_heap_get_max_free_block()<largest+1024u){
        module_failure=FiModuleMemory;
        FURI_LOG_W(TAG,"Module memory budget insufficient: %s free=%lu need=%lu largest=%lu need_block=%lu",id,(unsigned long)memmgr_get_free_heap(),(unsigned long)(preload+module_reserve(id)),(unsigned long)memmgr_heap_get_max_free_block(),(unsigned long)(largest+1024u));return NULL;
    }
    interface.api_version_major=firmware_api_interface->api_version_major;
    interface.api_version_minor=firmware_api_interface->api_version_minor;
    interface.resolver_callback=resolve;
    PluginManager* manager=plugin_manager_alloc(id,FI_MODULE_ABI,&interface);
    if(!manager){module_failure=FiModuleMemory;return NULL;}
    PluginManagerError result=plugin_manager_load_single(manager,path);
    if(result!=PluginManagerErrorNone || plugin_manager_get_count(manager)!=1) {
        plugin_manager_free(manager);
        module_failure=result==PluginManagerErrorAPIVersionMismatch||result==PluginManagerErrorApplicationIdMismatch?FiModuleAbi:FiModuleLoad;FURI_LOG_W(TAG,"Module load failed: %s",id);
        return NULL;
    }
    return manager;
}
static PluginManager* fido_manager;
static const FiFidoModule* fido_api;
bool fi_modules_open_fido(void) {
    module_failure=FiModuleNone;
    if(fido_api)return true;
    FI_MODULE_METRIC("fido","load_begin");
    PluginManager* manager=open_module(FI_FIDO_APP_ID,APP_ASSETS_PATH("plugins/flipiam_fido.fal"));
    if(!manager){FI_MODULE_METRIC("fido","load_fail");return false;}
    const FiFidoModule* table=plugin_manager_get_ep(manager,0);
    if(!table||table->size!=sizeof(*table)||table->app_size!=sizeof(App)||table->hooks_size!=sizeof(FiFidoTransportHooks)||!table->poll||!table->fi_fido_find||!table->fi_fido_find_id||!table->fi_fido_find_resident||!table->fi_u2f_find||!table->fi_fido_candidates||!table->fi_fido_parse_caps||!table->fi_fido_info_limit||!table->fi_fido_info_caps||!table->fi_fido_agreement||!table->fi_fido_uv_token||!table->fi_fido_cm_execute||!table->fi_fido_execute||!table->fi_u2f_parse||!table->fi_u2f_execute
        ||!table->fi_hid_reset
        ||!table->fi_hid_set_caps
        ||!table->fi_hid_receive
        ||!table->fi_hid_tick
        ||!table->fi_hid_frame
        ||!table->fi_hid_sent
        ||!table->fi_hid_reply
        ||!table->fi_hid_keepalive
        ||!table->fi_hid_fail
        ||!table->fi_hid_agreement_reply
        ||!table->fi_hid_token_reply
        ||!table->fi_hid_cm_reply
        ||!table->fi_hid_message
        ||!table->fi_hid_u2f_message
        ||!table->fi_hid_message_cancel
        ||!table->fi_ble_session
        ||!table->fi_ble_u2f_config
        ||!table->fi_ble_fido2_config
        ||!table->fi_ble_select
        ||!table->fi_ble_u2f_session
        ||!table->fi_ble_receive
        ||!table->fi_ble_tick
        ||!table->fi_ble_frame
        ||!table->fi_ble_sent
        ||!table->fi_nfc_begin
        ||!table->fi_nfc_expired
        ||!table->fi_nfc_response
        ||!table->fi_nfc_done
        ||!table->fi_nfc_session) {module_failure=FiModuleAbi;plugin_manager_free(manager);FI_MODULE_METRIC("fido","load_fail");return false;}
    fido_manager=manager;fido_api=table;
    FI_MODULE_METRIC("fido","load_end");
    return true;
}
void fi_modules_close_fido(void) {
    fido_api=NULL;
    if(fido_manager){FI_MODULE_METRIC("fido","unload_begin");plugin_manager_free(fido_manager);fido_manager=NULL;FI_MODULE_METRIC("fido","unload_end");}
}
static bool lookup_unavailable(FiEntry* e,char* id,bool* found,size_t* count){
    if(e)fi_wipe(e,sizeof *e);
    if(id)id[0]=0;
    if(found)*found=false;
    if(count)*count=0;
    return false;
}
bool fi_fido_find(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t n,FiEntry* e,bool* found,size_t* count){
    return fido_api?fido_api->fi_fido_find(s,p,master,rp,ids,n,e,found,count):lookup_unavailable(e,NULL,found,count);
}
bool fi_fido_find_id(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t n,FiEntry* e,char id[FI_ID],bool* found,size_t* count){
    return fido_api?fido_api->fi_fido_find_id(s,p,master,rp,ids,n,e,id,found,count):lookup_unavailable(e,id,found,count);
}
bool fi_fido_find_resident(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],FiEntry* e,char id[FI_ID],bool* found,size_t* count){
    return fido_api?fido_api->fi_fido_find_resident(s,p,master,rp,e,id,found,count):lookup_unavailable(e,id,found,count);
}
bool fi_u2f_find(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],const uint8_t handle[32],FiEntry* e,char id[FI_ID],bool* found,size_t* count){
    return fido_api?fido_api->fi_u2f_find(s,p,master,rp,handle,e,id,found,count):lookup_unavailable(e,id,found,count);
}
uint8_t fi_fido_parse_caps(const uint8_t* msg,size_t size,FiFidoRequest* q,bool ed25519) {
    if(!fido_api){return FI_CTAP_OTHER;}
    return fido_api->fi_fido_parse_caps(msg, size, q, ed25519);
}
size_t fi_fido_info_limit(bool hmac_secret,bool ed25519,size_t max_message,uint8_t out[FI_FIDO_REPLY]) {
    if(!fido_api){return 0;}
    return fido_api->fi_fido_info_limit(hmac_secret, ed25519, max_message, out);
}
size_t fi_fido_info_caps(bool hmac_secret,bool ed25519,uint8_t out[FI_FIDO_REPLY]) {
    if(!fido_api){return 0;}
    return fido_api->fi_fido_info_caps(hmac_secret, ed25519, out);
}
size_t fi_fido_agreement(const FiWeave* api,uint8_t private_key[32],uint8_t out[FI_FIDO_REPLY]) {
    if(!fido_api){return 0;}
    return fido_api->fi_fido_agreement(api, private_key, out);
}
size_t fi_fido_uv_token(const FiWeave* api,const FiFidoRequest* q,uint8_t token[32],uint8_t out[FI_FIDO_REPLY]) {
    if(!fido_api){return 0;}
    return fido_api->fi_fido_uv_token(api, q, token, out);
}
size_t fi_fido_cm_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY],FiCmCursor* cursor) {
    if(!fido_api){return 0;}
    return fido_api->fi_fido_cm_execute(s, api, profile, master, q, cancelled, out, cursor);
}
size_t fi_fido_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY]) {
    if(!fido_api){return 0;}
    return fido_api->fi_fido_execute(s, api, profile, master, q, cancelled, out);
}
uint16_t fi_u2f_parse(const uint8_t* a,size_t n,FiFidoRequest* q) {
    if(!fido_api){return 0x6f00;}
    return fido_api->fi_u2f_parse(a, n, q);
}
size_t fi_u2f_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY]) {
    if(!fido_api){return 0;}
    return fido_api->fi_u2f_execute(s, api, profile, master, q, cancelled, out);
}
/* Framing CTAP dans moteur FIDO ; module fermé n'accepte aucune donnée */
void fi_hid_reset(FiHid* h) {
    if(!fido_api){if(h)fi_wipe(h,sizeof *h);return;}
    fido_api->fi_hid_reset(h);
}
void fi_hid_set_caps(FiHid* h,bool hmac,bool ed25519) {
    if(!fido_api){return;}
    fido_api->fi_hid_set_caps(h, hmac, ed25519);
}
void fi_hid_receive(FiHid* h,const uint8_t frame[64],uint32_t now,uint32_t random) {
    if(!fido_api){return;}
    fido_api->fi_hid_receive(h, frame, now, random);
}
void fi_hid_tick(FiHid* h,uint32_t now) {
    if(!fido_api){return;}
    fido_api->fi_hid_tick(h, now);
}
bool fi_hid_frame(const FiHid* h,uint8_t frame[64]) {
    if(!fido_api)return false;
    return fido_api->fi_hid_frame(h, frame);
}
void fi_hid_sent(FiHid* h) {
    if(!fido_api){return;}
    fido_api->fi_hid_sent(h);
}
void fi_hid_reply(FiHid* h,const uint8_t* data,size_t size) {
    if(!fido_api){return;}
    fido_api->fi_hid_reply(h, data, size);
}
void fi_hid_keepalive(FiHid* h,bool processing,uint32_t now) {
    if(!fido_api){return;}
    fido_api->fi_hid_keepalive(h, processing, now);
}
void fi_hid_fail(FiHid* h,uint8_t status) {
    if(!fido_api){return;}
    fido_api->fi_hid_fail(h, status);
}
void fi_hid_agreement_reply(FiHid* h,const uint8_t key[32],const uint8_t* data,size_t n,uint32_t now) {
    if(!fido_api){return;}
    fido_api->fi_hid_agreement_reply(h, key, data, n, now);
}
void fi_hid_token_reply(FiHid* h,const char* profile,const uint8_t token[32],const uint8_t* data,size_t n,uint32_t now) {
    if(!fido_api){return;}
    fido_api->fi_hid_token_reply(h, profile, token, data, n, now);
}
void fi_hid_cm_reply(FiHid* h,const FiCmCursor* cursor,const uint8_t* data,size_t n,uint32_t now) {
    if(!fido_api){return;}
    fido_api->fi_hid_cm_reply(h, cursor, data, n, now);
}
bool fi_hid_message(FiHid* h,const uint8_t* data,size_t size,uint32_t now) {
    if(!fido_api)return false;
    return fido_api->fi_hid_message(h, data, size, now);
}
bool fi_hid_u2f_message(FiHid* h,const uint8_t* data,size_t size,uint32_t now) {
    if(!fido_api)return false;
    return fido_api->fi_hid_u2f_message(h, data, size, now);
}
void fi_hid_message_cancel(FiHid* h) {
    if(!fido_api){return;}
    fido_api->fi_hid_message_cancel(h);
}
void fi_ble_session(FiBle* b,uint32_t generation,bool hmac,bool ed25519) {
    if(!fido_api){if(b)fi_wipe(b,sizeof *b);return;}
    fido_api->fi_ble_session(b, generation, hmac, ed25519);
}
void fi_ble_u2f_config(WeaveBleConfig* config) {
    if(!fido_api){if(config)memset(config,0,sizeof *config);return;}
    fido_api->fi_ble_u2f_config(config);
}
void fi_ble_fido2_config(WeaveBleConfig* config) {
    if(!fido_api){if(config)memset(config,0,sizeof *config);return;}
    fido_api->fi_ble_fido2_config(config);
}
bool fi_ble_select(FiBle* b,uint32_t generation,const uint8_t* data,size_t size) {
    if(!fido_api)return false;
    return fido_api->fi_ble_select(b, generation, data, size);
}
void fi_ble_u2f_session(FiBle* b,uint32_t generation) {
    if(!fido_api){if(b)fi_wipe(b,sizeof *b);return;}
    fido_api->fi_ble_u2f_session(b, generation);
}
void fi_ble_receive(FiBle* b,uint32_t generation,const uint8_t* data,size_t size,uint32_t now) {
    if(!fido_api){return;}
    fido_api->fi_ble_receive(b, generation, data, size, now);
}
void fi_ble_tick(FiBle* b,uint32_t now) {
    if(!fido_api){return;}
    fido_api->fi_ble_tick(b, now);
}
size_t fi_ble_frame(const FiBle* b,uint8_t frame[WEAVE_BLE_PACKET_MAX]) {
    if(!fido_api)return 0;
    return fido_api->fi_ble_frame(b, frame);
}
void fi_ble_sent(FiBle* b) {
    if(!fido_api){return;}
    fido_api->fi_ble_sent(b);
}
bool fi_nfc_begin(FiNfc* n,FiHid* h,const WeaveNfcRequest* request,uint32_t now,bool hmac,bool ed25519) {
    if(!fido_api)return false;
    return fido_api->fi_nfc_begin(n, h, request, now, hmac, ed25519);
}
bool fi_nfc_expired(const FiNfc* n,uint32_t now) {
    if(!fido_api)return true;
    return fido_api->fi_nfc_expired(n, now);
}
size_t fi_nfc_response(FiNfc* n,const FiHid* h) {
    if(!fido_api)return 0;
    return fido_api->fi_nfc_response(n, h);
}
void fi_nfc_done(FiNfc* n,FiHid* h) {
    if(!fido_api){return;}
    fido_api->fi_nfc_done(n, h);
}
void fi_nfc_session(FiNfc* n,FiHid* h,uint32_t generation) {
    if(!fido_api){if(n)fi_wipe(n,sizeof *n);if(h)fi_wipe(h,sizeof *h);return;}
    fido_api->fi_nfc_session(n, h, generation);
}
static PluginManager* cards_manager;
static const FiCardsModule* cards_api;
#ifndef FI_NATIVE_LINKED
static PluginManager* card_setup_manager;
static const FiCardSetupModule* card_setup_api;
#endif
void fi_modules_card_reset(void* c){if(cards_api)cards_api->reset(c);}
FiCardAction fi_modules_card_apdu(void* c,const uint8_t* a,size_t n,uint8_t* out,size_t* size){
    if(cards_api)return cards_api->apdu(c,a,n,out,size);
    out[0]=0x6f;out[1]=0;*size=2;return FiCardReply;
}
bool fi_modules_open_cards(void) {
    module_failure=FiModuleNone;
    if(cards_api)return true;
#ifndef FI_NATIVE_LINKED
    if(card_setup_api){module_failure=FiModuleLoad;return false;}
#endif
    FI_MODULE_METRIC("cards","load_begin");
    PluginManager* manager=open_module(FI_CARDS_APP_ID,APP_ASSETS_PATH("plugins/flipiam_cards.fal"));
    if(!manager){FI_MODULE_METRIC("cards","load_fail");return false;}
    const FiCardsModule* table=plugin_manager_get_ep(manager,0);
    if(!table||table->size!=sizeof(*table)||table->app_size!=sizeof(App)||!table->reset||!table->apdu||!table->fi_pgp_ed_create||!table->fi_pki_create_role||!table->fi_pki_export_csr||!table->fi_keystore_export_public||!table->fi_pki_import_cert||!table->fi_pki_export_cert||!table->fi_pki_rsa_create_role||!table->fi_rsa_sign_digest||!table->fi_piv_rsa_private||!table->fi_pgp_rsa_decipher||!table->fi_piv_init||!table->fi_pki_card_init||!table->fi_piv_rsa_reply||!table->fi_piv_apdu||!table->fi_piv_operate||!table->fi_pki_card_sign||!table->fi_openpgp_set_roles||!table->fi_openpgp_init||!table->fi_openpgp_rsa_init||!table->fi_openpgp_rsa_reply||!table->fi_openpgp_apdu||!table->fi_openpgp_operate_message) {module_failure=FiModuleAbi;plugin_manager_free(manager);FI_MODULE_METRIC("cards","load_fail");return false;}
    cards_manager=manager;cards_api=table;
    FI_MODULE_METRIC("cards","load_end");
    return true;
}
bool fi_modules_open_card_setup(void){
#ifdef FI_NATIVE_LINKED
    return fi_modules_open_cards();
#else
    module_failure=FiModuleNone;
    if(card_setup_api||cards_api)return true;
    FI_MODULE_METRIC("card_setup","load_begin");
    PluginManager* manager=open_module(FI_CARD_SETUP_APP_ID,APP_ASSETS_PATH("plugins/flipiam_card_setup.fal"));
    if(!manager){FI_MODULE_METRIC("card_setup","load_fail");return false;}
    const FiCardSetupModule* table=plugin_manager_get_ep(manager,0);
    if(!table||table->size!=sizeof(*table)||!table->fi_pgp_ed_create||!table->fi_pki_create_role||!table->fi_pki_export_csr||!table->fi_keystore_export_public||!table->fi_pki_import_cert||!table->fi_pki_export_cert||!table->fi_pki_rsa_create_role){
        module_failure=FiModuleAbi;plugin_manager_free(manager);FI_MODULE_METRIC("card_setup","load_fail");return false;
    }
    card_setup_manager=manager;card_setup_api=table;
    FI_MODULE_METRIC("card_setup","load_end");return true;
#endif
}
void fi_modules_close_cards(void) {
#ifndef FI_NATIVE_LINKED
    card_setup_api=NULL;
    if(card_setup_manager){FI_MODULE_METRIC("card_setup","unload_begin");plugin_manager_free(card_setup_manager);card_setup_manager=NULL;FI_MODULE_METRIC("card_setup","unload_end");}
#endif
    cards_api=NULL;
    if(cards_manager){FI_MODULE_METRIC("cards","unload_begin");plugin_manager_free(cards_manager);cards_manager=NULL;FI_MODULE_METRIC("cards","unload_end");}
}
bool fi_pgp_ed_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t role,char id[FI_ID]) {
#ifndef FI_NATIVE_LINKED
    if(card_setup_api)return card_setup_api->fi_pgp_ed_create(s, api, profile, master, name, role, id);
#endif

    if(!cards_api){return 0;}
    return cards_api->fi_pgp_ed_create(s, api, profile, master, name, role, id);
}
bool fi_pki_create_role(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,char id[FI_ID]) {
#ifndef FI_NATIVE_LINKED
    if(card_setup_api)return card_setup_api->fi_pki_create_role(s, api, profile, master, name, kind, role, id);
#endif

    if(!cards_api){return 0;}
    return cards_api->fi_pki_create_role(s, api, profile, master, name, kind, role, id);
}
bool fi_keystore_export_public(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],char output[FI_ID]){
#ifndef FI_NATIVE_LINKED
    if(card_setup_api)return card_setup_api->fi_keystore_export_public(s,api,p,id,master,output);
#endif
output[0]=0;return cards_api&&cards_api->fi_keystore_export_public(s,api,p,id,master,output);}
bool fi_pki_export_csr(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id,char output[FI_ID]) {
#ifndef FI_NATIVE_LINKED
    if(card_setup_api)return card_setup_api->fi_pki_export_csr(s, api, profile, master, id, output);
#endif

    if(!cards_api){return 0;}
    return cards_api->fi_pki_export_csr(s, api, profile, master, id, output);
}
bool fi_pki_import_cert(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id) {
#ifndef FI_NATIVE_LINKED
    if(card_setup_api)return card_setup_api->fi_pki_import_cert(s, api, profile, master, id);
#endif

    if(!cards_api){return 0;}
    return cards_api->fi_pki_import_cert(s, api, profile, master, id);
}
bool fi_pki_export_cert(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id,char output[FI_ID]) {
#ifndef FI_NATIVE_LINKED
    if(card_setup_api)return card_setup_api->fi_pki_export_cert(s, api, profile, master, id, output);
#endif

    if(!cards_api){return 0;}
    return cards_api->fi_pki_export_cert(s, api, profile, master, id, output);
}
bool fi_pki_rsa_create_role(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,uint8_t algorithm,const uint32_t* cancelled,char id[FI_ID]) {
#ifndef FI_NATIVE_LINKED
    if(card_setup_api)return card_setup_api->fi_pki_rsa_create_role(s, api, profile, master, name, kind, role, algorithm, cancelled, id);
#endif

    if(!cards_api){return 0;}
    return cards_api->fi_pki_rsa_create_role(s, api, profile, master, name, kind, role, algorithm, cancelled, id);
}
size_t fi_rsa_sign_digest(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t kind,uint8_t role,uint8_t algorithm,WeaveDigest digest,const uint8_t* hash,size_t hash_size,const uint32_t* cancelled,uint8_t signature[FI_RSA_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_rsa_sign_digest(s, api, profile, id, master, kind, role, algorithm, digest, hash, hash_size, cancelled, signature);
}
size_t fi_piv_rsa_private(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t algorithm,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t output[FI_RSA_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_piv_rsa_private(s, api, profile, id, master, algorithm, input, input_size, cancelled, output);
}
size_t fi_pgp_rsa_decipher(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t algorithm,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t output[FI_RSA_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_pgp_rsa_decipher(s, api, profile, id, master, algorithm, input, input_size, cancelled, output);
}
bool fi_piv_init(FiPiv* p,Storage* s,const char* profile,const char* id,const uint8_t master[32]) {
    if(!cards_api){return 0;}
    return cards_api->fi_piv_init(p, s, profile, id, master);
}
bool fi_pki_card_init(FiPiv* p,Storage* s,const char* profile,const char* id,const uint8_t master[32]) {
    if(!cards_api){return 0;}
    return cards_api->fi_pki_card_init(p, s, profile, id, master);
}
size_t fi_piv_rsa_reply(FiPiv* p,const uint8_t* sig,size_t size,uint8_t le,uint8_t out[FI_CARD_APDU_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_piv_rsa_reply(p, sig, size, le, out);
}
FiCardAction fi_piv_apdu(void* ctx,const uint8_t* a,size_t n,uint8_t* out,size_t* size) {
    if(!cards_api){out[0]=0x6f;out[1]=0;*size=2;return FiCardReply;}
    return cards_api->fi_piv_apdu(ctx, a, n, out, size);
}
size_t fi_piv_operate(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,const uint8_t input[65],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_piv_operate(s, api, profile, id, master, role, input, cancelled, out);
}
size_t fi_pki_card_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_pki_card_sign(s, api, profile, id, master, digest, cancelled, out);
}
void fi_openpgp_set_roles(FiOpenPgp* target,FiOpenPgp* const slots[3]) {
    if(!cards_api){return;}
    cards_api->fi_openpgp_set_roles(target, slots);
}
bool fi_openpgp_init(FiOpenPgp* p,const FiWeave* api,const FiEntry* e) {
    if(!cards_api){return 0;}
    return cards_api->fi_openpgp_init(p, api, e);
}
bool fi_openpgp_rsa_init(FiOpenPgp* p,Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e) {
    if(!cards_api){return 0;}
    return cards_api->fi_openpgp_rsa_init(p, s, api, profile, id, master, e);
}
size_t fi_openpgp_rsa_reply(FiOpenPgp* p,const uint8_t* sig,size_t size,uint8_t le,uint8_t out[FI_CARD_APDU_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_openpgp_rsa_reply(p, sig, size, le, out);
}
FiCardAction fi_openpgp_apdu(void* ctx,const uint8_t* a,size_t n,uint8_t* out,size_t* size) {
    if(!cards_api){out[0]=0x6f;out[1]=0;*size=2;return FiCardReply;}
    return cards_api->fi_openpgp_apdu(ctx, a, n, out, size);
}
size_t fi_openpgp_operate_message(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,bool ed25519,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]) {
    if(!cards_api){return 0;}
    return cards_api->fi_openpgp_operate_message(s, api, profile, id, master, role, ed25519, input, input_size, cancelled, out);
}
#include "modules/fido_common.inc"
#include "modules/pki_common.inc"
#include "modules/piv_common.inc"
#include "modules/openpgp_common.inc"

bool fi_fido_candidates(Storage* s,const char* profile,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiFidoCandidate out[FI_FIDO_CANDIDATE_MAX],size_t* matches,const uint8_t* user,size_t user_size,bool* duplicate) {
    if(!fido_api){*matches=0;*duplicate=false;if(out)fi_wipe(out,sizeof(FiFidoCandidate)*FI_FIDO_CANDIDATE_MAX);return false;}
    return fido_api->fi_fido_candidates(s,profile,master,rp,ids,id_count,out,matches,user,user_size,duplicate);
}
static PluginManager* backup_manager;
static const FiBackupModule* backup_api;
bool fi_modules_open_backup(void){
    if(backup_api)return true;
    FI_MODULE_METRIC("backup","load_begin");
    PluginManager* manager=open_module(FI_BACKUP_APP_ID,APP_ASSETS_PATH("plugins/flipiam_backup.fal"));
    if(!manager){FI_MODULE_METRIC("backup","load_fail");return false;}
    const FiBackupModule* table=plugin_manager_get_ep(manager,0);
    if(!table||table->size!=sizeof(*table)||!table->fi_backup_recover||!table->fi_vault_escrow_read||!table->fi_vault_finalize||!table->fi_backup_export||!table->fi_backup_restore||!table->fi_vault_import_resume||!table->fi_keystore_reconcile){plugin_manager_free(manager);FI_MODULE_METRIC("backup","load_fail");return false;}
    backup_manager=manager;backup_api=table;FI_MODULE_METRIC("backup","load_end");return true;
}
void fi_modules_close_backup(void){backup_api=NULL;if(backup_manager){FI_MODULE_METRIC("backup","unload_begin");plugin_manager_free(backup_manager);backup_manager=NULL;FI_MODULE_METRIC("backup","unload_end");}}
bool fi_vault_escrow_read(Storage* s,const char* p,const char* id,const uint8_t master[32],FiEntry* e){fi_wipe(e,sizeof *e);return backup_api&&backup_api->fi_vault_escrow_read(s,p,id,master,e);}
bool fi_vault_finalize(Storage* s,const char* p,const char* id,const uint8_t master[32],bool native_only){return backup_api&&backup_api->fi_vault_finalize(s,p,id,master,native_only);}
bool fi_backup_recover(Storage* s,const char* p,const uint8_t master[32]){return backup_api&&backup_api->fi_backup_recover(s,p,master);}
bool fi_backup_export(Storage* s,const char* profile,const uint8_t master[32],char backup[FI_ID],FiKdfProgress progress,void* context){backup[0]=0;return backup_api&&backup_api->fi_backup_export(s,profile,master,backup,progress,context);}
FiResult fi_backup_restore(Storage* s,const char* profile,const uint8_t master[32],const char* backup,const char pin[6],FiRestoreMode mode,FiKdfProgress progress,void* context,const FiKdfBackend* backend){return backup_api?backup_api->fi_backup_restore(s,profile,master,backup,pin,mode,progress,context,backend):FI_IO;}

static PluginManager* companion_manager;
static const FiCompanionModule* companion_api;
const FiCompanionModule* fi_modules_open_companion(void){
    if(companion_api)return companion_api;
    FI_MODULE_METRIC("companion","load_begin");
    PluginManager* manager=open_module(FI_COMPANION_APP_ID,APP_ASSETS_PATH("plugins/flipiam_companion.fal"));
    if(!manager){FI_MODULE_METRIC("companion","load_fail");return NULL;}
    const FiCompanionModule* m=plugin_manager_get_ep(manager,0);
    if(!m||m->size!=sizeof(*m)||m->app_size!=sizeof(App)||m->cdc_size!=sizeof(ProvisionCdc)||m->hooks_size!=sizeof(FiCompanionHooks)||
        !m->bind||!m->start||!m->cdc_start||!m->ble_start||!m->offer_start||!m->upload_start||!m->read||!m->commit||!m->poll||!m->export_commit||!m->upload_commit){
        plugin_manager_free(manager);FI_MODULE_METRIC("companion","load_fail");return NULL;
    }
    companion_manager=manager;companion_api=m;FI_MODULE_METRIC("companion","load_end");return m;
}
const FiCompanionModule* fi_modules_companion(void){return companion_api;}
void fi_modules_close_companion(void){
    companion_api=NULL;
    if(companion_manager){FI_MODULE_METRIC("companion","unload_begin");plugin_manager_free(companion_manager);companion_manager=NULL;FI_MODULE_METRIC("companion","unload_end");}
}

/* Mutations cold storage figées par dispatcher jusqu'au join worker */
bool fi_vault_import_resume(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* p,const uint8_t master[32]){return backup_api&&backup_api->fi_vault_import_resume(s,api,stage,p,master);}
bool fi_keystore_reconcile(Storage* s,const FiWeave* api,const char* p,const uint8_t master[32],FiKsReport* report){if(report)fi_wipe(report,sizeof *report);return backup_api&&backup_api->fi_keystore_reconcile(s,api,p,master,report);}

/* Overlay UI limité à 1 action dispatcher synchrone */
static PluginManager* ui_manager;
static const FiUiModule* ui_api;
const FiUiModule* fi_modules_open_ui(void){
    if(ui_api)return ui_api;
    PluginManager* manager=open_module(FI_UI_APP_ID,APP_ASSETS_PATH("plugins/flipiam_ui.fal"));
    if(!manager)return NULL;
    const FiUiModule* m=plugin_manager_get_ep(manager,0);
    if(!m||m->size!=sizeof(*m)||m->app_size!=sizeof(App)||m->hooks_size!=sizeof(FiUiHooks)||!m->text||!m->menu||!m->render){plugin_manager_free(manager);return NULL;}
    ui_manager=manager;ui_api=m;return m;
}
void fi_modules_close_ui(void){ui_api=NULL;if(ui_manager){plugin_manager_free(ui_manager);ui_manager=NULL;}}

void fi_modules_poll_fido(App* a,const FiFidoTransportHooks* h){if(fido_api)fido_api->poll(a,h);}
