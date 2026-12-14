/* Comportement partagé extrait du dispatcher principal */
static uint32_t now(void) {
    return furi_get_tick();
}
static uint32_t seconds_left(App* a,unsigned i) {
    if(i>=a->np||!a->deadline[i])return 0;
    int32_t d=(int32_t)(a->deadline[i]-now());
    return d>0?((uint32_t)d+a->tick_hz-1)/a->tick_hz:0;
}
#ifndef FI_CCID_EXCLUSIVE
static int profile_index(App* a) {
    for(size_t i=0;i<a->np;i++)if(!strcmp(a->active.id,a->profiles[i].id))return (int)i;
    return -1;
}
#endif
static void job_release(App* a) {
    if(!a->job)return;
    fi_wipe(a->job,sizeof *a->job);
    free(a->job);a->job=NULL;
}
static bool reload(App* a) {
    /* Garder deadlines par session (ID) ; init nouveaux profils prudemment */
    size_t old=a->np;
    if(old>FI_MAX_PROFILES)return false;
    size_t bytes=old*sizeof(FiProfile);FiProfile* prev=NULL;
    if(bytes){
        if(memmgr_get_free_heap()<bytes+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<bytes+256u)return false;
        prev=malloc(bytes);if(!prev)return false;
        memcpy(prev,a->profiles,bytes);
    }
    uint32_t d[FI_MAX_PROFILES];
    memcpy(d,a->deadline,sizeof d);
    a->np=0;
    bool ok=fi_profiles(a->storage,a->profiles,FI_MAX_PROFILES,&a->np);
    for(size_t i=0;i<a->np;i++) {
        bool found=false;
        for(size_t j=0;j<old;j++)if(!strcmp(prev[j].id,a->profiles[i].id)) {
            a->deadline[i]=d[j];
            found=true;
            break;
        }
        if(!found) {
            FiMeta m;
            if(!fi_meta_read(a->storage,a->profiles[i].id,&m)) {
                ok=false;
                break;
            }
            uint32_t delay=fi_delay(m.failed);
            a->deadline[i]=delay?now()+delay*a->tick_hz:0;
        }
    }
    free(prev);
    if(!ok)a->np=0;
    a->storage_ok=ok;
    return ok;
}
static bool secret_kind(uint8_t kind){return kind==FI_SECRET||kind==FI_STATIC;}
static uint32_t milliseconds(App* a){return (uint32_t)((uint64_t)now()*1000u/a->tick_hz);}
static void hide_value(App* a){a->has_code=false;a->code_value=0;a->value_page=0;fi_wipe(a->response,sizeof a->response);}
static bool fido_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->weave.usb&&a->weave.security;
#else
    (void)a;return false; /* Ne peut pas prouver la saisie physique */
#endif
}
#ifndef FI_CCID_EXCLUSIVE
static bool nfc_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->weave.nfc&&a->weave.security;
#else
    (void)a;return false;
#endif
}
static bool ble_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->weave.ble&&a->weave.security;
#else
    (void)a;return false;
#endif
}
#endif
static void pin_reset(App* a) {
    memset(a->pin,'0',6);
    a->pin[6]=0;
    a->pos=0;
    a->screen=Pin;
}
static FI_CODE_SECTION(".fi_transport") bool external_job(const App* a) {return a->pin_worker&&(a->job->operation==PinFido||a->job->operation==PinFidoSign||a->job->operation==PinCard||a->job->operation==PinRoute||a->job->operation==PinAgreement);}
#ifndef FI_CCID_EXCLUSIVE
static FI_CODE_SECTION(".fi_transport") bool external_pending(const App* a) {return (a->hid&&a->hid->pending)||(a->card&&a->card->ccid.pending);}
static FI_CODE_SECTION(".fi_transport") int u2f_hint_profile(App* a,const FiFidoRequest* q) {
    if(!a->storage_ok)return -1;
    int found=-1;
    for(size_t i=0;i<a->np;i++)if(fi_u2f_hint_match(a->storage,a->profiles[i].id,q->application_hash,q->ids[0])){
        if(found>=0)return -2; /* Ambigu, choix local explicite */
        found=(int)i;
    }
    return found;
}
#endif
static FI_CODE_SECTION(".fi_pin_work") void pin_progress(void* context,uint32_t done,uint32_t total) {
    PinJob* j=context;
    __atomic_store_n(&j->progress,done*100u/total,__ATOMIC_RELAXED);
}
static FI_CODE_SECTION(".fi_pin_work") bool job_live(PinJob* j) {
    if(__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED))return false;
    if(j->transport_timeout_ms&&(!j->transport_tick_hz||
       (uint32_t)((uint32_t)((uint64_t)now()*1000u/j->transport_tick_hz)-j->transport_started_ms)>=j->transport_timeout_ms)){
        __atomic_store_n(&j->cancelled,1,__ATOMIC_RELAXED);return false;
    }
    return true;
}
static FI_CODE_SECTION(".fi_pin_work") bool vault_native_read(void* context,const char* p,const char* id,const uint8_t master[32],FiEntry* e,bool commitment_only){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return secret_kind(e->kind)&&(commitment_only?fi_weave_vault_load(context,p,id,master,(FiVaultValueKind)e->kind,e->key,e->key_len):fi_weave_vault_read(context,p,id,master,(FiVaultValueKind)e->kind,e->key,e->key_len));
#else
    (void)context;(void)p;(void)id;(void)master;(void)e;(void)commitment_only;return false;
#endif
}
static bool input(InputEvent* e,void* ctx) {
    App* a=ctx;
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    if(e->sequence_source!=INPUT_SEQUENCE_SOURCE_HARDWARE)return true;
#endif
    if(e->type==InputTypeLong&&e->key==InputKeyBack) {
        view_dispatcher_send_custom_event(a->dispatcher,20u|(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)<<8));
        return true;
    }
    if(e->type==InputTypeShort||(e->type==InputTypeRepeat&&e->key!=InputKeyOk&&e->key!=InputKeyBack))view_dispatcher_send_custom_event(a->dispatcher,((uint32_t)e->key+1)|(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)<<8));
    return true;
}
#ifndef FI_CCID_EXCLUSIVE
static void fit(Canvas* c,char* text,unsigned width) {
    while(*text&&canvas_string_width(c,text)>width)text[strlen(text)-1]=0;
}
#endif
