/* CCID listener exclusif ; seuls sélecteurs locaux passent au handoff */
#define FI_CCID_EXCLUSIVE
#include "handoff.h"
#include "scope.h"
#include <loader/loader.h>
#define TAG "FlipIAM CCID"
static char selected_profile[FI_ID],selected_entry[FI_ID];
static bool multi_mode,ssh_mode,return_requested;
static bool parse_selector(const char* arg){
    if(!arg||strlen(arg)!=35||arg[1]!=':'||arg[18]!=':')return false;
    if(arg[0]!='s'&&arg[0]!='p'&&arg[0]!='a')return false;
    memcpy(selected_profile,arg+2,16);selected_profile[16]=0;
    memcpy(selected_entry,arg+19,FI_ID);
    multi_mode=arg[0]!='s';ssh_mode=arg[0]=='a';
    return fi_scope_id_valid(selected_profile)&&fi_scope_id_valid(selected_entry);
}
#include "helpers.inc"
static bool piv_available(const App* a){return fido_available(a)&&fi_pki_available(&a->weave)&&a->weave.weave_usb_ccid_notify;}
static bool challenge_available(const App* a){(void)a;return false;}
static void ccid_no_modules(void){} /* Aucun FAL dans cette image */
#define fi_modules_close_cards ccid_no_modules
static void refs_release(App* a){if(a->refs){fi_wipe(a->refs,FI_MAX_ENTRIES*sizeof *a->refs);free(a->refs);a->refs=NULL;}a->nr=0;}
static bool load_entries(App* a){
    size_t bytes=FI_MAX_ENTRIES*sizeof *a->refs;
    if(!a->refs){if(memmgr_get_free_heap()<bytes+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<bytes+256u)return false;a->refs=calloc(FI_MAX_ENTRIES,sizeof *a->refs);if(!a->refs)return false;}
    if(fi_entries(a->storage,a->active.id,a->master,a->refs,FI_MAX_ENTRIES,&a->nr))return true;
    refs_release(a);return false;
}
static void lock(App* a){refs_release(a);fi_wipe(a->master,sizeof a->master);fi_wipe(&a->entry,sizeof a->entry);fi_wipe(&a->active,sizeof a->active);fi_wipe(a->pin,sizeof a->pin);fi_wipe(a->entry_id,sizeof a->entry_id);a->opened=false;}
static void notify(App* a,const char* msg,Screen ret){snprintf(a->message,sizeof a->message,"%s",msg);a->screen=Notice;a->return_to=ret;}
#include "../modules/card_slots.inc"
#include "../modules/card_route.inc"
static void broker_end(App* a,uint8_t status){
    (void)status;
    if(a->card&&a->card->ccid.pending){const uint8_t denied[]={0x69,0x85};fi_ccid_reply(&a->card->ccid,denied,sizeof denied);}
    if(a->card)card_clear_request(a->card);
    if(external_job(a)){__atomic_store_n(&a->job->cancelled,1,__ATOMIC_RELAXED);return;}
    if(!a->broker_active)return;
    a->broker_active=false;a->broker_finished=now();a->broker_cooldown=true;
    fi_wipe(a->pin,sizeof a->pin);a->screen=FidoControl;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
}
#include "../modules/card_engine.inc"
static bool broker_live(App* a){
    if(!a->broker_active)return false;
    CardListener* c=a->card;
    if(c&&c->ccid.pending&&c->ccid.powered&&a->weave.weave_usb_connected(c)&&(uint32_t)(milliseconds(a)-c->ccid.started)<FI_CCID_REQUEST_TIMEOUT_MS)return true;
    broker_end(a,FI_CTAP_CANCEL);return false;
}
static int32_t pin_work(void* ctx){
    PinJob* j=ctx;
    if(!job_live(j)){j->result=FI_CONFLICT;fi_wipe(j->pin,sizeof j->pin);return 0;}
    switch(j->operation){
#include "../modules/card_worker.inc"
        case PinUnlock:j->pin_attempted=true;j->result=fi_unlock_progress(j->storage,j->profile.id,j->pin,j->key,&j->failed,pin_progress,j,&j->kdf);break;
        default:j->result=FI_CONFLICT;break;
    }
    fi_wipe(j->pin,sizeof j->pin);return 0;
}
static void refresh(App* a);
static void pin_begin(App* a,PinOperation op){
    if(a->job||a->pin_worker||!a->storage_ok||a->np!=1||seconds_left(a,0)||fi_restore_pending(a->storage,selected_profile)||fi_vault_pending(a->storage,selected_profile)||fi_vault_import_pending(a->storage,selected_profile)||(op==PinCard&&!broker_live(a))||(op==PinUnlock&&a->card)){
        fi_wipe(a->pin,sizeof a->pin);if(a->broker_active)broker_end(a,FI_CTAP_DENIED);else notify(a,"Unlock unavailable",FidoControl);return;
    }
    if(memmgr_get_free_heap()<FIDO_STACK+FIDO_HEAP_RESERVE+sizeof(PinJob)||memmgr_heap_get_max_free_block()<FIDO_STACK+256u){
        fi_wipe(a->pin,sizeof a->pin);if(a->broker_active)broker_end(a,FI_CTAP_OTHER);notify(a,"Not enough RAM\nCCID PIN worker",FidoControl);return;
    }
    PinJob* j=calloc(1,sizeof *j);if(!j){fi_wipe(a->pin,sizeof a->pin);if(a->broker_active)broker_end(a,FI_CTAP_OTHER);notify(a,"Not enough RAM\nCCID job",FidoControl);return;}
    a->job=j;
    if(memmgr_get_free_heap()<FIDO_STACK+FIDO_HEAP_RESERVE||memmgr_heap_get_max_free_block()<FIDO_STACK+256u){job_release(a);fi_wipe(a->pin,sizeof a->pin);if(a->broker_active)broker_end(a,FI_CTAP_OTHER);notify(a,"Not enough RAM\nCCID worker stack",FidoControl);return;}
    j->storage=a->storage;j->kdf=(FiKdfBackend){fi_weave_kdf,&a->weave};j->operation=op;j->result=FI_IO;j->profile=a->profiles[0];memcpy(j->pin,a->pin,sizeof j->pin);
    if(op==PinCard){j->transport_tick_hz=a->tick_hz;j->transport_started_ms=a->card->ccid.started;j->transport_timeout_ms=FI_CCID_REQUEST_TIMEOUT_MS;}
#include "../modules/card_job.inc"
    fi_wipe(a->pin,sizeof a->pin);a->screen=Busy;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);refresh(a);
    a->pin_worker=furi_thread_alloc_ex("FlipIAM CCID",FIDO_STACK,pin_work,j);furi_thread_set_priority(a->pin_worker,FuriThreadPriorityNormal);furi_thread_start(a->pin_worker);
}
static void pin_complete(App* a){
    if(!a->pin_worker||furi_thread_get_state(a->pin_worker)!=FuriThreadStateStopped)return;
    if(external_job(a))broker_live(a);
    furi_thread_join(a->pin_worker);furi_thread_free(a->pin_worker);a->pin_worker=NULL;PinJob* j=a->job;fi_kdf_notify(j);
    if(j->pin_attempted){uint32_t delay=j->result==FI_IO?86400u:fi_delay(j->failed);a->deadline[0]=delay?now()+delay*a->tick_hz:0;}
    bool ok=j->result==FI_OK&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED);
    if(j->operation==PinUnlock){
        if(ok&&!fi_restore_pending(a->storage,selected_profile)&&!fi_vault_pending(a->storage,selected_profile)&&!fi_vault_import_pending(a->storage,selected_profile)){
            a->active=j->profile;memcpy(a->master,j->key,32);a->opened=true;memcpy(a->entry_id,selected_entry,FI_ID);
            ok=fi_entry_read(a->storage,selected_profile,selected_entry,a->master,&a->entry)&&(a->entry.kind==FI_PIV||a->entry.kind==FI_OPENPGP||a->entry.kind==FI_PKI);
            job_release(a); /* Libérer worker/job avant d'allouer les slots carte */
            if(ok)ok=card_start_mode(a,multi_mode,ssh_mode);
            else card_error="Selected key unavailable";
            lock(a);a->screen=FidoControl;
            FURI_LOG_I(TAG,"FIHW1 ccid_start ok=%u free=%lu largest=%lu",(unsigned)ok,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
            if(!ok)notify(a,card_error,FidoControl);
        }else{const char* msg=j->result==FI_BAD_PIN?"Incorrect PIN":"Unlock cancelled / failed";job_release(a);lock(a);notify(a,msg,FidoControl);}
    }else{
#include "../modules/card_reply.inc"
        broker_end(a,ok?FI_CTAP_OTHER:FI_CTAP_DENIED);job_release(a);
    }
    __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
}
static void center(Canvas* c,int y,const char* text){canvas_draw_str_aligned(c,64,y,AlignCenter,AlignBottom,text);}
static void draw(Canvas* c,void* ctx){
    Model* m=ctx;canvas_clear(c);canvas_set_color(c,ColorBlack);canvas_set_font(c,FontSecondary);center(c,10,m->title);
    if(m->screen==FidoPin){center(c,23,m->note);for(unsigned i=0;i<6;i++){int x=8+19*i;canvas_set_color(c,ColorBlack);if(i==m->pos)canvas_draw_box(c,x,28,17,17);else canvas_draw_frame(c,x,28,17,17);canvas_set_color(c,i==m->pos?ColorWhite:ColorBlack);char t[2]={m->pin[i],0};canvas_draw_str_aligned(c,x+8,41,AlignCenter,AlignBottom,t);}canvas_set_color(c,ColorBlack);center(c,63,"OK Confirm  Back Cancel");}
    else if(m->screen==Busy){center(c,29,"Authorizing");canvas_draw_rframe(c,12,35,104,8,2);if(m->progress)canvas_draw_box(c,14,37,m->progress,4);center(c,63,"Back Cancel");}
    else{center(c,24,m->line[0]);center(c,37,m->line[1]);center(c,48,m->line[2]);center(c,63,m->note);}
}
static void refresh(App* a){
    Model* m=view_get_model(a->view);fi_wipe(m,sizeof *m);m->screen=a->screen;snprintf(m->title,sizeof m->title,"%s",a->card?(a->card->ssh_only?"SSH CCID":a->card->kind==FI_OPENPGP?"OpenPGP CCID":"PIV / PKI CCID"):"CCID listener");
    if(a->screen==FidoPin){snprintf(m->note,sizeof m->note,"%s",a->broker_active?"Authorize request":"Unlock selected profile");m->pos=a->pos;for(unsigned i=0;i<6;i++)m->pin[i]=i==a->pos?a->pin[i]:'*';}
    else if(a->screen==FidoApprove&&a->card){snprintf(m->line[0],35,"%s",a->card->ssh_only?"SSH authenticate":a->card->kind==FI_OPENPGP?(a->card->role==FI_PGP_DEC?(a->card->slots[a->card->role].pgp->rsa_algorithm?"RSA decryption":"ECDH decryption"):a->card->role==FI_PGP_AUTH?"Authenticate":a->card->slots[a->card->role].pgp->ed25519?"Ed25519 signature":"Sign digest"):a->card->pki_only?"PKI signature":fi_piv_role_name(a->card->role));snprintf(m->line[1],35,"%.24s",a->card->slots[a->card->role].name);snprintf(m->line[2],35,"%.24s",a->profiles[0].name);snprintf(m->note,45,"Back Deny   OK Allow");}
    else if(a->screen==Busy&&a->job)m->progress=(uint8_t)__atomic_load_n(&a->job->progress,__ATOMIC_RELAXED);
    else if(a->screen==Notice){const char* nl=strchr(a->message,'\n');if(nl){snprintf(m->line[0],35,"%.*s",(int)(nl-a->message),a->message);snprintf(m->line[1],35,"%s",nl+1);}else snprintf(m->line[0],35,"%.34s",a->message);snprintf(m->note,45,"OK / Back");}
    else{snprintf(m->line[0],35,"%s",a->card?"Listener active":a->storage_ok?"Ready to start":"Profile unavailable");snprintf(m->line[1],35,"%s",a->card?"Approve requests here":a->np?a->profiles[0].name:"");snprintf(m->note,45,"%s",a->card?"Back Stop / Return":"OK Start   Back Return");}
    view_commit_model(a->view,true);
}
static void event_key(App* a,InputKey k){
    if(a->screen==Busy){if(k==InputKeyBack&&a->job)__atomic_store_n(&a->job->cancelled,1,__ATOMIC_RELAXED);return;}
    if(a->screen==FidoApprove){if(!broker_live(a))return;if(k==InputKeyBack)broker_end(a,FI_CTAP_DENIED);else if(k==InputKeyOk){pin_reset(a);a->screen=FidoPin;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}return;}
    if(a->screen==FidoPin){if(a->broker_active&&!broker_live(a))return;if(k==InputKeyBack){if(a->broker_active)broker_end(a,FI_CTAP_DENIED);else{fi_wipe(a->pin,sizeof a->pin);a->screen=FidoControl;}}else if(k==InputKeyUp)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+1)%10;else if(k==InputKeyDown)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+9)%10;else if(k==InputKeyLeft)a->pos=(a->pos+5)%6;else if(k==InputKeyRight)a->pos=(a->pos+1)%6;else if(k==InputKeyOk)pin_begin(a,a->broker_active?PinCard:PinUnlock);return;}
    if(a->screen==Notice){if(k==InputKeyOk||k==InputKeyBack)a->screen=a->return_to;return;}
    if(k==InputKeyBack){return_requested=true;view_dispatcher_stop(a->dispatcher);return;}
    if(k==InputKeyOk&&!a->card&&a->storage_ok&&a->np){if(seconds_left(a,0))notify(a,"Profile locked\nTry again later",FidoControl);else{pin_reset(a);a->screen=FidoPin;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}}
}
static bool custom(void* ctx,uint32_t event){App* a=ctx;uint32_t epoch=__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)&0xffffffu;if(event>>8!=epoch)return true;if(a->broker_active&&a->screen!=Busy){card_poll(a);if((__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)&0xffffffu)!=epoch){refresh(a);return true;}}event&=255u;if(event==20)event_key(a,InputKeyBack);else if(event>=1&&event<=6)event_key(a,(InputKey)(event-1));refresh(a);return true;}
static void tick(void* ctx){App* a=ctx;card_poll(a);if(a->screen==Busy)pin_complete(a);refresh(a);}
int32_t flipiam_card_runtime_app(void* context){
    if(!parse_selector(context))return -1;
    return_requested=false;
    FURI_LOG_I(TAG,"FIHW1 ccid_enter free=%lu largest=%lu",(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    if(memmgr_get_free_heap()<sizeof(App)+sizeof(Model)+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<sizeof(App)+256u||!fi_crypto_selftest())return -1;
    App* a=calloc(1,sizeof *a);if(!a)return -1;
    fi_weave_init(&a->weave);fi_vault_bind(vault_native_read,&a->weave);a->storage=furi_record_open(RECORD_STORAGE);a->gui=furi_record_open(RECORD_GUI);a->tick_hz=furi_kernel_get_tick_frequency();
    a->dispatcher=view_dispatcher_alloc();a->view=view_alloc();view_allocate_model(a->view,ViewModelTypeLocking,sizeof(Model));view_set_context(a->view,a);view_set_draw_callback(a->view,draw);view_set_input_callback(a->view,input);view_dispatcher_set_event_callback_context(a->dispatcher,a);view_dispatcher_set_custom_event_callback(a->dispatcher,custom);view_dispatcher_set_tick_event_callback(a->dispatcher,tick,25);view_dispatcher_add_view(a->dispatcher,V_MAIN,a->view);view_dispatcher_attach_to_gui(a->dispatcher,a->gui,ViewDispatcherTypeFullscreen);
    a->screen=FidoControl;bool found=false;if(fi_init_storage(a->storage)&&reload(a)){for(size_t i=0;i<a->np;i++)if(!strcmp(a->profiles[i].id,selected_profile)){a->profiles[0]=a->profiles[i];a->deadline[0]=a->deadline[i];a->np=1;found=true;break;}}
    if(!found){a->storage_ok=false;a->np=0;notify(a,"Selected profile unavailable",FidoControl);}
    refresh(a);view_dispatcher_switch_to_view(a->dispatcher,V_MAIN);
    do{view_dispatcher_run(a->dispatcher);if(a->pin_worker){__atomic_store_n(&a->job->cancelled,1,__ATOMIC_RELAXED);furi_thread_join(a->pin_worker);pin_complete(a);}if(a->card&&!card_stop(a)){notify(a,"USB release failed\nRetry Back",FidoControl);refresh(a);}}while(a->card);
    job_release(a);lock(a);view_dispatcher_remove_view(a->dispatcher,V_MAIN);view_free(a->view);view_dispatcher_free(a->dispatcher);furi_record_close(RECORD_GUI);furi_record_close(RECORD_STORAGE);fi_vault_bind(NULL,NULL);fi_wipe(a,sizeof *a);free(a);
    if(return_requested){
        /* Retour même profil + même carte, sans secret */
        char args[40];snprintf(args,sizeof args,"r:%s:c:%s",selected_profile,selected_entry);
        Loader* l=furi_record_open(RECORD_LOADER);if(l){loader_enqueue_launch(l,FI_MAIN_PATH,args,LoaderDeferredLaunchFlagGui);furi_record_close(RECORD_LOADER);}}
    return 0;
}

#ifdef FI_CARD_RUNTIME_TEST
bool fi_card_runtime_test_select(const char* args){return parse_selector(args);}
void fi_card_runtime_test_key(App* a,InputKey k){event_key(a,k);}
void fi_card_runtime_test_tick(App* a){tick(a);}
bool fi_card_runtime_test_stop(App* a){return card_stop(a);}
#endif
