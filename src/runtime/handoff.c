#include "handoff.h"
#include "scope.h"
#include <stdio.h>
#include <loader/loader.h>
/* Scellé par le packager projet ; jamais accepter un enfant non scellé ou modifié */
__attribute__((used,section(".fi_runtime")))
static const volatile uint8_t runtime_seal[48]=FI_RUNTIME_MAGIC;
__attribute__((used,section(".fi_card_runtime")))
static const volatile uint8_t card_runtime_seal[48]=FI_CARD_RUNTIME_MAGIC;
static size_t runtime_read(void* ctx,uint8_t* out,size_t n){return storage_file_read(ctx,out,n);}
static bool verify_child(App* a,const char* path,const volatile uint8_t* seal,const char* magic){
    uint8_t expected[32],actual[32]={0},nz=0;
    for(unsigned i=0;i<16;i++)if(seal[i]!=(uint8_t)magic[i])return false;
    for(unsigned i=0;i<32;i++){expected[i]=seal[16+i];nz|=expected[i];}
    if(!nz)return false;
    File* f=storage_file_alloc(a->storage);bool ok=false;
    if(f&&storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING)){
        uint64_t size=storage_file_size(f);
        ok=size>0&&size<=512u*1024u&&fi_sha256_read(runtime_read,f,(size_t)size,actual)&&storage_file_size(f)==size&&fi_equal(expected,actual,32);
        if(!storage_file_close(f))ok=false;
    }
    if(f)storage_file_free(f);
    fi_wipe(expected,sizeof expected);fi_wipe(actual,sizeof actual);
    return ok;
}
bool fi_runtime_handoff(App* a,const char* mode){
    if(!a->opened||a->hid||a->card||a->provision_cdc||a->usb_keyboard.leased||a->broker_active||a->pin_worker||a->job)return false;
    if(strcmp(mode,"usb")&&strcmp(mode,"nfc")&&strcmp(mode,"ble2")&&strcmp(mode,"ble1"))return false;
    if(!verify_child(a,FI_RUNTIME_PATH,runtime_seal,FI_RUNTIME_MAGIC))return false;
    uint8_t kind=a->category==5?FI_SSH_SK:FI_FIDO;
    if(!fi_scope_id_valid(a->active.id)||(a->entry_id[0]&&(!fi_scope_id_valid(a->entry_id)||a->entry.kind!=kind)))return false;
    if(kind==FI_SSH_SK&&strcmp(mode,"usb"))return false;
    char args[48];int size=snprintf(args,sizeof args,"%s:%s:%c:%s",mode,a->active.id,kind==FI_SSH_SK?'s':'f',a->entry_id[0]?a->entry_id:"new");
    if(size<0||(size_t)size>=sizeof args)return false;
    Loader* loader=furi_record_open(RECORD_LOADER);
    if(!loader)return false;
    /* Loader copie le sélecteur local, démarre après nettoyage ; rien de secret au handoff */
    FURI_LOG_I("FlipIAM","FIHW1 runtime_handoff mode=%s free=%lu largest=%lu",mode,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    loader_enqueue_launch(loader,FI_RUNTIME_PATH,args,LoaderDeferredLaunchFlagGui);
    furi_record_close(RECORD_LOADER);
    view_dispatcher_stop(a->dispatcher);
    return true;
}

bool fi_card_runtime_handoff(App* a,bool multi,bool ssh_only){
    if(!a->opened||a->hid||a->card||a->provision_cdc||a->usb_keyboard.leased||a->broker_active||a->pin_worker||a->job)return false;
    if(!fi_scope_id_valid(a->active.id)||!fi_scope_id_valid(a->entry_id)||(a->entry.kind!=FI_OPENPGP&&a->entry.kind!=FI_PIV&&a->entry.kind!=FI_PKI))return false;
    if((ssh_only&&(!multi||a->entry.kind!=FI_OPENPGP||a->entry.alg!=FI_PGP_AUTH))||(multi&&a->entry.kind==FI_PKI))return false;
    if(!verify_child(a,FI_CARD_RUNTIME_PATH,card_runtime_seal,FI_CARD_RUNTIME_MAGIC))return false;
    char args[36];int n=snprintf(args,sizeof args,"%c:%s:%s",ssh_only?'a':multi?'p':'s',a->active.id,a->entry_id);
    if(n!=35)return false;
    Loader* loader=furi_record_open(RECORD_LOADER);if(!loader)return false;
    FURI_LOG_I("FlipIAM","FIHW1 ccid_handoff free=%lu largest=%lu",(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    loader_enqueue_launch(loader,FI_CARD_RUNTIME_PATH,args,LoaderDeferredLaunchFlagGui);
    furi_record_close(RECORD_LOADER);view_dispatcher_stop(a->dispatcher);return true;
}
