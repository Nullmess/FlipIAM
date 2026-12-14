/* Authenticator FIDO exclusif activé localement ; aucun FAL/management résident */
#define FI_FIDO_EXCLUSIVE
#ifndef FI_RUNTIME_SCOPE
#define FI_RUNTIME_SCOPE
#endif
#include "handoff.h"
#include "scope.h"
#include <loader/loader.h>
#define TAG "FlipIAM FIDO"
FiRuntimeScope fi_runtime_scope;
static const char* transport;
static bool scope_parse(const char* arg){
    fi_wipe(&fi_runtime_scope,sizeof fi_runtime_scope);transport=NULL;
    if(!arg)return false;
    const char* sep=strchr(arg,':');if(!sep)return false;
    size_t n=(size_t)(sep-arg);
    if(n==3&&!memcmp(arg,"usb",3))transport="usb";
    else if(n==3&&!memcmp(arg,"nfc",3))transport="nfc";
    else if(n==4&&!memcmp(arg,"ble2",4))transport="ble2";
    else if(n==4&&!memcmp(arg,"ble1",4))transport="ble1";
    else return false;
    const char* p=sep+1;if(strlen(p)<22||p[16]!=':'||p[18]!=':')return false;
    memcpy(fi_runtime_scope.profile,p,16);
    if(!fi_scope_id_valid(fi_runtime_scope.profile))return false;
    fi_runtime_scope.kind=p[17]=='f'?FI_FIDO:p[17]=='s'?FI_SSH_SK:0;
    if(!fi_runtime_scope.kind||(fi_runtime_scope.kind==FI_SSH_SK&&strcmp(transport,"usb")))return false;
    if(strcmp(p+19,"new")){
        if(!fi_scope_id_valid(p+19))return false;
        memcpy(fi_runtime_scope.entry,p+19,FI_ID);
    }
    fi_runtime_scope.enabled=true;return true;
}
static bool scope_select_profile(App* a){
    if(!fi_runtime_scope.enabled)return false;
    for(size_t i=0;i<a->np;i++)if(fi_scope_profile(a->profiles[i].id)){
        FiProfile chosen=a->profiles[i];uint32_t deadline=a->deadline[i];
        fi_wipe(a->profiles,sizeof a->profiles);fi_wipe(a->deadline,sizeof a->deadline);
        a->profiles[0]=chosen;a->deadline[0]=deadline;a->np=1;return true;
    }
    a->np=0;return false;
}
static bool return_requested;
#include "helpers.inc"
static void lock(App* a){
    fi_wipe(a->master,sizeof a->master);fi_wipe(&a->active,sizeof a->active);
    fi_wipe(a->pin,sizeof a->pin);fi_wipe(a->first,sizeof a->first);
    a->opened=false;a->confirmed=false;fi_wipe(a->entry_id,sizeof a->entry_id);fi_wipe(a->buffer,sizeof a->buffer);a->screen=FidoControl;
}
static void notify(App* a,const char* message,Screen ret){
    snprintf(a->message,sizeof a->message,"%s",message);a->return_to=ret;a->screen=Notice;
}
/* Label d'affichage local seul ; ne jamais modifier RP, handle, clé ou compteur */
static bool unique_name(App* a){
    if(!a->opened||!a->entry_id[0]||!a->buffer[0]||strlen(a->buffer)>=FI_NAME)return false;
    size_t bytes=FI_MAX_ENTRIES*sizeof(FiEntryRef);
    if(memmgr_get_free_heap()<bytes+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<bytes+256u)return false;
    FiEntryRef* refs=calloc(FI_MAX_ENTRIES,sizeof *refs);if(!refs)return false;
    FiEntry entry={0};size_t count=0;bool ok=false;
    if(fi_entry_read(a->storage,a->active.id,a->entry_id,a->master,&entry)&&
        (entry.kind==FI_FIDO||entry.kind==FI_SSH_SK)&&fi_entries(a->storage,a->active.id,a->master,refs,FI_MAX_ENTRIES,&count)){
        for(unsigned suffix=0;suffix<=FI_MAX_ENTRIES;suffix++){
            char candidate[FI_NAME];
            if(!suffix)snprintf(candidate,sizeof candidate,"%.24s",a->buffer);
            else {char tail[5];snprintf(tail,sizeof tail,"_%u",suffix);snprintf(candidate,sizeof candidate,"%.*s%s",(int)(FI_NAME-1-strlen(tail)),a->buffer,tail);}
            bool taken=false;for(size_t i=0;i<count;i++)if(refs[i].kind==entry.kind&&strcmp(refs[i].id,a->entry_id)&&!strcmp(refs[i].name,candidate)){taken=true;break;}
            if(!taken){memcpy(entry.name,candidate,strlen(candidate)+1);ok=fi_entry_write(a->storage,a->active.id,a->entry_id,a->master,&entry);break;}
        }
    }
    fi_wipe(&entry,sizeof entry);fi_wipe(refs,bytes);free(refs);return ok;
}
static const char* name_pages[]={"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123","abcdefghijklmnopqrstuvwxyz4567","0123456789-_.@+:/=!?#$%&*()[];","\"',<>\\^`{|}~000000000000000000"};
static void name_key(App* a,InputKey k){
    unsigned q=a->key_selection;size_t n=strlen(a->buffer);
    if(k==InputKeyBack){lock(a);notify(a,"Key saved\nDefault name kept",FidoControl);return;}
    if(k==InputKeyLeft){if(q>0&&q!=30)q--;}
    else if(k==InputKeyRight){if(q<33&&q!=29)q++;}
    else if(k==InputKeyUp){if(q>=30)q=20+(q-30)*10/4;else if(q>=10)q-=10;}
    else if(k==InputKeyDown){if(q<20)q+=10;else if(q<30)q=30+(q-20)*4/10;}
    else if(k==InputKeyOk){
        if(q==30)a->keyboard=(a->keyboard+1)%4;
        else if(q==32){if(n)a->buffer[n-1]=0;}
        else if(q==33){if(n&&unique_name(a)){lock(a);notify(a,"Key named",FidoControl);}else notify(a,"Name not saved\nOK to retry",Text);return;}
        else if(n+1<FI_NAME){a->buffer[n]=q==31?' ':name_pages[a->keyboard][q];a->buffer[n+1]=0;}
    }
    a->key_selection=q;
}
/* confirmed = profil token seul en cache ; MakeCredential 1 usage vérifié seul */
static bool registration_cached(App* a,unsigned i){
    if(!a->opened||!a->hid||i>=a->np||strcmp(a->active.id,a->profiles[i].id)||seconds_left(a,i)||
       (uint32_t)(now()-a->last)>=30u*a->tick_hz||
       (a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz))return false;
    const FiFidoRequest* q=&a->hid->request;
    if(q->command==FI_FIDO_MAKE&&q->pin_auth_size)return !strcmp(q->token_profile,a->active.id);
    if(a->confirmed)return false;
    return q->command==FI_FIDO_MAKE||q->command==FI_U2F_REGISTER||(q->command==FI_FIDO_UV_TOKEN&&(q->permissions&1u));
}
static void center(Canvas* c,int y,const char* text){canvas_draw_str_aligned(c,64,y,AlignCenter,AlignBottom,text);}
static void draw(Canvas* c,void* ctx){
    Model* m=ctx;canvas_clear(c);canvas_set_color(c,ColorBlack);canvas_set_font(c,FontSecondary);
    char title[FI_NAME];snprintf(title,sizeof title,"%s",m->title);fit(c,title,122);center(c,10,title);canvas_draw_line(c,0,12,127,12);
    if(m->screen==Text){
        canvas_draw_frame(c,1,14,126,12);char label[FI_NAME];memcpy(label,m->edit,sizeof label);fit(c,label,119);canvas_draw_str(c,4,23,label);
        for(unsigned i=0;i<30;i++){int x=1+i%10*12,y=27+i/10*9;bool sel=m->sel==i;canvas_set_color(c,ColorBlack);if(sel)canvas_draw_box(c,x,y,12,9);canvas_set_color(c,sel?ColorWhite:ColorBlack);char v[2]={name_pages[m->keyboard][i],0};canvas_draw_str_aligned(c,x+6,y+8,AlignCenter,AlignBottom,v);}
        const char* keys[]={"ABC","Space","Del","Save"};for(unsigned i=0;i<4;i++){int x=1+i*32;bool sel=m->sel==30+i;canvas_set_color(c,ColorBlack);if(sel)canvas_draw_box(c,x,54,30,10);canvas_set_color(c,sel?ColorWhite:ColorBlack);canvas_draw_str_aligned(c,x+15,62,AlignCenter,AlignBottom,keys[i]);}
    }else if(m->screen==FidoApprove){
        center(c,22,m->note);canvas_set_font(c,FontKeyboard);
        for(unsigned i=0;i<4;i++)canvas_draw_str(c,3,30+i*8,m->line[i]);
        canvas_set_font(c,FontSecondary);center(c,63,"Back Deny   OK Allow");
    }else if(m->screen==FidoPin){
        center(c,23,m->note);
        for(unsigned i=0;i<6;i++){int x=8+19*i;canvas_set_color(c,ColorBlack);if(i==m->pos)canvas_draw_box(c,x,28,17,17);else canvas_draw_frame(c,x,28,17,17);canvas_set_color(c,i==m->pos?ColorWhite:ColorBlack);char t[2]={m->pin[i],0};canvas_draw_str_aligned(c,x+8,41,AlignCenter,AlignBottom,t);}
        canvas_set_color(c,ColorBlack);center(c,61,"OK Confirm");
    }else if(m->screen==FidoProfiles||m->screen==FidoAccounts){
        for(unsigned i=0;i<m->count;i++){canvas_set_color(c,ColorBlack);if(i==m->sel)canvas_draw_box(c,0,14+i*12,128,12);canvas_set_color(c,i==m->sel?ColorWhite:ColorBlack);char t[35];snprintf(t,sizeof t,"%s",m->line[i]);fit(c,t,120);canvas_draw_str(c,3,23+i*12,t);}
    }else if(m->screen==Busy){center(c,26,m->note);char progress[24];snprintf(progress,sizeof progress,"KDF %u%%",(unsigned)m->progress);center(c,43,m->progress==100?"Finalizing...":progress);center(c,62,"Back Cancel");}
    else {center(c,27,m->line[0]);center(c,39,m->line[1]);center(c,62,m->note);}
}
static void refresh(App* a){
    Model* m=view_get_model(a->view);fi_wipe(m,sizeof *m);m->screen=a->screen;
    snprintf(m->title,sizeof m->title,"%s%s %s",fi_runtime_scope.enabled&&!fi_runtime_scope.entry[0]?"New ":"",fi_runtime_scope.enabled&&fi_runtime_scope.kind==FI_SSH_SK?"SSH":"FIDO",!strcmp(transport,"usb")?"USB":!strcmp(transport,"nfc")?"NFC":!strcmp(transport,"ble2")?"BLE FIDO2":"BLE U2F");
    switch(a->screen){
        case Text:snprintf(m->title,sizeof m->title,"Name new key");memcpy(m->edit,a->buffer,sizeof m->edit);m->sel=a->key_selection;m->keyboard=a->keyboard;break;
#include "../modules/fido_model.inc"
        case Busy:if(a->job){snprintf(m->note,sizeof m->note,"%s",a->job->operation==PinAgreement?"Preparing FIDO":"Authorizing FIDO");m->progress=(uint8_t)__atomic_load_n(&a->job->progress,__ATOMIC_RELAXED);}break;
        case Notice:{const char* nl=strchr(a->message,'\n');if(nl){snprintf(m->line[0],35,"%.*s",(int)(nl-a->message),a->message);snprintf(m->line[1],35,"%s",nl+1);}else snprintf(m->line[0],35,"%.34s",a->message);snprintf(m->note,sizeof m->note,"OK / Back");break;}
        default:snprintf(m->line[0],35,"%s",a->hid?"Listener active":a->storage_ok&&a->np?"Ready to start":"No profiles / storage error");snprintf(m->line[1],35,"%s",a->hid?"Approve requests here":a->opened?"Profile unlocked":"Up: unlock profile");snprintf(m->note,sizeof m->note,"%s",a->hid?"Back Stop / Return":"OK Start    Back Return");break;
    }
    if(!a->broker_active&&a->screen==FidoPin)snprintf(m->note,sizeof m->note,"Unlock local profile");
    if(!a->broker_active&&a->screen==FidoProfiles)snprintf(m->title,sizeof m->title,"Unlock profile");
    view_commit_model(a->view,true);
}
#include "../modules/fido_broker_end.inc"
#include "../modules/fido_session.inc"
static void pin_begin(App*,PinOperation,int);
#include "../modules/fido_transport.inc"
#include "../modules/fido_broker_live.inc"
static FI_NOINLINE FI_CODE_SECTION(".fi_pin_work") int32_t pin_work(void* context){
    PinJob* j=context;
    if(!job_live(j)){j->result=FI_CONFLICT;fi_wipe(j->key,sizeof j->key);fi_wipe(j->pin,sizeof j->pin);return 0;}
    switch(j->operation){
#include "../modules/fido_worker_cases.inc"
        case PinUnlock:j->pin_attempted=true;j->result=fi_unlock_progress(j->storage,j->profile.id,j->pin,j->key,&j->failed,pin_progress,j,&j->kdf);break;
        default:j->result=FI_CONFLICT;fi_wipe(j->key,sizeof j->key);break;
    }
    fi_wipe(j->pin,sizeof j->pin);return 0;
}
static void pin_begin(App* a,PinOperation op,int index){
    if(a->pin_worker||a->job)return;
    bool local=op==PinUnlock;
    bool profile=op!=PinAgreement;
    if((local&&(a->hid||a->broker_active))||(!local&&(!a->hid||!a->hid->pending||!a->broker_active))||
       (op!=PinFido&&op!=PinAgreement&&op!=PinRoute&&!local)||
       (profile&&(index<0||(size_t)index>=a->np||seconds_left(a,(unsigned)index)||fi_restore_pending(a->storage,a->profiles[index].id)||fi_vault_pending(a->storage,a->profiles[index].id)||fi_vault_import_pending(a->storage,a->profiles[index].id)))||
       (profile&&!fi_scope_profile(a->profiles[index].id))||
       (op==PinRoute&&(!a->opened||strcmp(a->active.id,a->profiles[index].id)))){
        if(local){fi_wipe(a->pin,sizeof a->pin);notify(a,"Unlock / recovery unavailable",FidoControl);}else broker_end(a,FI_CTAP_DENIED);return;
    }
    if(memmgr_get_free_heap()<FIDO_STACK+FIDO_HEAP_RESERVE+sizeof(PinJob)||memmgr_heap_get_max_free_block()<FIDO_STACK+256u){if(local){fi_wipe(a->pin,sizeof a->pin);notify(a,"Not enough RAM",FidoControl);}else broker_end(a,FI_CTAP_OTHER);return;}
    a->job=calloc(1,sizeof *a->job);if(!a->job){if(local){fi_wipe(a->pin,sizeof a->pin);notify(a,"Not enough RAM",FidoControl);}else broker_end(a,FI_CTAP_OTHER);return;}
    if(memmgr_get_free_heap()<FIDO_STACK+FIDO_HEAP_RESERVE||memmgr_heap_get_max_free_block()<FIDO_STACK+256u){job_release(a);if(local){fi_wipe(a->pin,sizeof a->pin);notify(a,"Not enough RAM",FidoControl);}else broker_end(a,FI_CTAP_OTHER);return;}
    PinJob* j=a->job;j->storage=a->storage;j->kdf=(FiKdfBackend){fi_weave_kdf,&a->weave};j->operation=op;j->result=FI_IO;
    if(!local){j->transport_tick_hz=a->tick_hz;j->transport_started_ms=a->nfc?a->nfc->started:a->hid->request_at;j->transport_timeout_ms=a->nfc?FI_NFC_DEADLINE_MS:FI_HID_REQUEST_TIMEOUT_MS;}
    if(profile)j->profile=a->profiles[index];
    if(op==PinFido||op==PinRoute)j->request=a->hid->request;
    if(op==PinFido&&registration_cached(a,(unsigned)index)){j->reuse_profile_pin=true;memcpy(j->key,a->master,sizeof j->key);}
    else if(op==PinFido||local)memcpy(j->pin,a->pin,sizeof j->pin);
    if(op==PinRoute)memcpy(j->key,a->master,sizeof j->key);
    fi_wipe(a->pin,sizeof a->pin);fi_wipe(a->first,sizeof a->first);a->screen=Busy;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);refresh(a);
    a->pin_worker=furi_thread_alloc_ex("FlipIAM FIDO",FIDO_STACK,pin_work,j);furi_thread_set_priority(a->pin_worker,FuriThreadPriorityNormal);furi_thread_start(a->pin_worker);
}
static void pin_complete(App* a){
    if(!a->pin_worker||furi_thread_get_state(a->pin_worker)!=FuriThreadStateStopped)return;
    if(external_job(a))broker_live(a);
    furi_thread_join(a->pin_worker);furi_thread_free(a->pin_worker);a->pin_worker=NULL;PinJob* j=a->job;fi_kdf_notify(j);
    if(fi_runtime_scope.enabled&&j->operation==PinFido&&j->entry_id[0]&&fi_scope_id_valid(j->entry_id)&&fi_scope_create(j->profile.id,fi_runtime_scope.kind)){
        memcpy(fi_runtime_scope.entry,j->entry_id,FI_ID);
    }
    if(j->operation==PinUnlock){
        unsigned i=a->broker_profile;
        if(j->pin_attempted&&i<a->np&&!strcmp(j->profile.id,a->profiles[i].id)){uint32_t d=j->result==FI_IO?86400u:fi_delay(j->failed);a->deadline[i]=d?now()+d*a->tick_hz:0;}
        FiMeta meta;
        if(j->result==FI_OK&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED)&&fi_meta_read(a->storage,j->profile.id,&meta)&&!fi_vault_pending(a->storage,j->profile.id)&&!fi_vault_import_pending(a->storage,j->profile.id)){
            a->active=j->profile;memcpy(a->master,j->key,32);a->opened=true;a->last=now();a->auto_lock=meta.auto_lock;a->screen=FidoControl;
        }else{lock(a);notify(a,j->result==FI_BAD_PIN?"Incorrect PIN":"Unlock cancelled / failed",FidoControl);}
        job_release(a);__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);return;
    }
#include "../modules/fido_completion.inc"
    job_release(a);broker_end(a,FI_CTAP_OTHER);
}
static void event_key(App* a,InputKey k){
    if(a->screen==Text){name_key(a,k);return;}
    if(a->screen==Busy){if(k==InputKeyBack){if(a->broker_active)broker_end(a,FI_CTAP_CANCEL);else if(a->job)__atomic_store_n(&a->job->cancelled,1,__ATOMIC_RELAXED);}return;}
#include "../modules/fido_modal.inc"
    if(!a->hid&&a->screen==FidoProfiles){
        if(k==InputKeyBack)a->screen=FidoControl;
        else if(k==InputKeyUp&&a->broker_profile)a->broker_profile--;
        else if(k==InputKeyDown&&a->broker_profile+1<a->np)a->broker_profile++;
        else if(k==InputKeyOk&&!seconds_left(a,a->broker_profile)){pin_reset(a);a->screen=FidoPin;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}
        return;
    }
    if(!a->hid&&a->screen==FidoPin){
        if(k==InputKeyBack){fi_wipe(a->pin,sizeof a->pin);a->screen=FidoControl;}
        else if(k==InputKeyUp)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+1)%10;
        else if(k==InputKeyDown)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+9)%10;
        else if(k==InputKeyLeft)a->pos=(a->pos+5)%6;
        else if(k==InputKeyRight)a->pos=(a->pos+1)%6;
        else if(k==InputKeyOk)pin_begin(a,PinUnlock,(int)a->broker_profile);
        return;
    }
    if(a->screen==Notice){if(k==InputKeyOk||k==InputKeyBack)a->screen=a->return_to;return;}
    if(k==InputKeyBack){return_requested=true;view_dispatcher_stop(a->dispatcher);return;}
    if(!a->hid&&k==InputKeyUp&&a->storage_ok&&a->np){lock(a);a->broker_profile=0;if(fi_runtime_scope.enabled&&a->np==1&&!seconds_left(a,0)){pin_reset(a);a->screen=FidoPin;}else a->screen=FidoProfiles;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);return;}
    if(k!=InputKeyOk||a->hid||!a->storage_ok||!a->np)return;
    FURI_LOG_I(TAG,"FIHW1 listener_start mode=%s free=%lu largest=%lu",transport,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    bool ok=!strcmp(transport,"usb")?hid_start(a):!strcmp(transport,"nfc")?nfc_start(a):ble_start(a,!strcmp(transport,"ble2"));
    FURI_LOG_I(TAG,"FIHW1 listener_result ok=%u free=%lu largest=%lu",(unsigned)ok,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    if(!ok)notify(a,fido_error?fido_error:"Listener failed",FidoControl);
}
static bool custom(void* ctx,uint32_t event){
    App* a=ctx;
    if(event>>8!=(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)&0xffffffu))return true;
    if(a->broker_active&&a->screen!=Busy){hid_poll(a);if(event>>8!=(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)&0xffffffu)){refresh(a);return true;}}
    event&=255u;
    if(event==20)event_key(a,InputKeyBack);else if(event>=1&&event<=6)event_key(a,(InputKey)(event-1));refresh(a);return true;
}
static void tick(void* ctx){
    App* a=ctx;hid_poll(a);
    /* Token consommé lié à son enregistrement vivant ; déconnexion le retire */
    bool token_lost=a->confirmed&&(!a->hid||(!a->hid->token_valid&&
        !(a->hid->pending&&a->hid->request.command==FI_FIDO_MAKE&&a->hid->request.pin_auth_size&&!strcmp(a->hid->request.token_profile,a->active.id))));
    if(a->opened&&(token_lost||(a->confirmed&&(uint32_t)(now()-a->last)>=30u*a->tick_hz)||(a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz))){
        if(a->screen==Busy){if(a->job&&(a->job->operation==PinRoute||a->job->reuse_profile_pin))broker_end(a,FI_CTAP_CANCEL);lock(a);a->screen=Busy;a->broker_screen=FidoControl;}
        else {if(a->broker_active)broker_end(a,FI_CTAP_DENIED);lock(a);}
    }
    if(a->screen==Busy)pin_complete(a);
    refresh(a);
}
int32_t flipiam_fido_runtime_app(void* context){
    if(!scope_parse(context))return -1;
    return_requested=false;
    FURI_LOG_I(TAG,"FIHW1 runtime_enter mode=%s free=%lu largest=%lu",transport,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    if(memmgr_get_free_heap()<sizeof(App)+sizeof(Model)+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<sizeof(App)+256u||!fi_crypto_selftest())return -1;
    App* a=calloc(1,sizeof *a);if(!a)return -1;
    fi_weave_init(&a->weave);fi_vault_bind(vault_native_read,&a->weave);
    a->storage=furi_record_open(RECORD_STORAGE);a->gui=furi_record_open(RECORD_GUI);a->tick_hz=furi_kernel_get_tick_frequency();
    a->dispatcher=view_dispatcher_alloc();a->view=view_alloc();view_allocate_model(a->view,ViewModelTypeLocking,sizeof(Model));
    view_set_context(a->view,a);view_set_draw_callback(a->view,draw);view_set_input_callback(a->view,input);
    view_dispatcher_set_event_callback_context(a->dispatcher,a);view_dispatcher_set_custom_event_callback(a->dispatcher,custom);view_dispatcher_set_tick_event_callback(a->dispatcher,tick,25);
    view_dispatcher_add_view(a->dispatcher,V_MAIN,a->view);view_dispatcher_attach_to_gui(a->dispatcher,a->gui,ViewDispatcherTypeFullscreen);
    a->screen=FidoControl;if(!fi_init_storage(a->storage)||!reload(a)||!scope_select_profile(a)){a->storage_ok=false;notify(a,"Selected profile unavailable",FidoControl);}
    refresh(a);view_dispatcher_switch_to_view(a->dispatcher,V_MAIN);
    do{view_dispatcher_run(a->dispatcher);
        if(a->pin_worker){__atomic_store_n(&a->job->cancelled,1,__ATOMIC_RELAXED);furi_thread_join(a->pin_worker);pin_complete(a);}
        if(a->hid&&!hid_stop(a)){notify(a,"Transport release failed\nRetry Back",FidoControl);refresh(a);}
    }while(a->hid);
    job_release(a);lock(a);refresh(a);view_dispatcher_remove_view(a->dispatcher,V_MAIN);view_free(a->view);view_dispatcher_free(a->dispatcher);
    furi_record_close(RECORD_GUI);furi_record_close(RECORD_STORAGE);fi_vault_bind(NULL,NULL);fi_wipe(a,sizeof *a);free(a);
    if(return_requested){
        /* Retour même profil + même entrée, sans secret */
        char args[40];snprintf(args,sizeof args,"r:%s:%c:%s",fi_runtime_scope.profile,fi_runtime_scope.kind==FI_SSH_SK?'s':'f',fi_runtime_scope.entry[0]?fi_runtime_scope.entry:"new");
        Loader* loader=furi_record_open(RECORD_LOADER);if(loader){loader_enqueue_launch(loader,FI_MAIN_PATH,args,LoaderDeferredLaunchFlagGui);furi_record_close(RECORD_LOADER);}}
    return 0;
}

#ifdef FI_RUNTIME_TEST
/* Adaptateurs host seuls ; exercent le vrai dispatcher et code session */
void fi_runtime_test_mode(const char* mode){fi_wipe(&fi_runtime_scope,sizeof fi_runtime_scope);transport=mode;return_requested=false;}
bool fi_runtime_test_scope(App* a,const char* arg){return scope_parse(arg)&&scope_select_profile(a);}
void fi_runtime_test_key(App* a,InputKey k){event_key(a,k);}
bool fi_runtime_test_stop(App* a){return hid_stop(a);}
void fi_runtime_test_tick(App* a){tick(a);}
#endif
