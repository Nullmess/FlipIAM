    if(j->operation==PinAgreement){
        if(a->broker_active&&a->hid&&a->hid->pending&&a->hid->request.command==FI_FIDO_AGREEMENT&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED))
            fi_hid_agreement_reply(a->hid,j->key,j->reply,j->reply_size,(uint32_t)((uint64_t)now()*1000u/a->tick_hz));
        bool cooldown=a->broker_cooldown;uint32_t finished=a->broker_finished;
        job_release(a);broker_end(a,FI_CTAP_CANCEL);
        /* Échange de clé publique ≠ tentative d'auth */
        a->broker_cooldown=cooldown;a->broker_finished=finished;return;
    }
    if(j->operation==PinRoute){
        bool live=a->broker_active&&external_pending(a)&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED)&&a->opened&&!strcmp(a->active.id,j->profile.id);
        bool match=j->route_match;job_release(a);
        if(!live){broker_end(a,FI_CTAP_CANCEL);return;}
        if(match&&!seconds_left(a,a->broker_profile)){pin_reset(a);a->screen=FidoPin;}
        else a->screen=FidoProfiles;
        __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);return;
    }
    if(j->operation==PinFido||j->operation==PinFidoSign||j->operation==PinCard){
        unsigned i=a->broker_profile;
        if(j->pin_attempted&&i<a->np&&!strcmp(a->profiles[i].id,j->profile.id)){uint32_t delay=j->result==FI_IO?86400u:fi_delay(j->failed);a->deadline[i]=delay?now()+delay*a->tick_hz:0;}
        if(j->operation==PinFido&&j->result==FI_OK&&j->candidate_count>1&&!j->reply_size&&a->broker_active&&a->hid&&a->hid->pending&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED)){
            a->broker_account=0;a->screen=FidoAccounts;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);return;
        }
#ifdef FI_FIDO_EXCLUSIVE
        bool enrollment=j->operation==PinFido&&j->entry_id[0]&&j->result==FI_OK&&j->reply_size&&a->broker_active&&a->hid&&a->hid->pending&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED);
        bool enrollment_token=j->operation==PinFido&&j->request.command==FI_FIDO_UV_TOKEN&&(j->request.permissions&1u)&&j->result==FI_OK&&j->reply_size>1&&j->reply[0]==0&&a->broker_active&&a->hid&&a->hid->pending&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED);
        if((enrollment||enrollment_token)&&(!j->reuse_profile_pin||registration_cached(a,i))){
            FiMeta meta;
            if(fi_meta_read(a->storage,j->profile.id,&meta)&&!fi_restore_pending(a->storage,j->profile.id)&&!fi_vault_pending(a->storage,j->profile.id)&&!fi_vault_import_pending(a->storage,j->profile.id)){
                a->active=j->profile;memcpy(a->master,j->key,32);a->opened=true;a->confirmed=enrollment_token;a->last=now();a->auto_lock=meta.auto_lock?meta.auto_lock:120u;
            }else{enrollment=false;enrollment_token=false;}
        }else{enrollment=false;enrollment_token=false;}
#endif
        bool issued_token=false;
        if(j->operation!=PinCard&&a->broker_active&&a->hid&&a->hid->pending&&!__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED)&&j->result==FI_OK&&j->reply_size){
            if(j->request.command==FI_FIDO_UV_TOKEN&&a->hid->request.command==FI_FIDO_UV_TOKEN){
                fi_hid_token_reply(a->hid,j->profile.id,j->uv_token,j->reply,j->reply_size,(uint32_t)((uint64_t)now()*1000u/a->tick_hz));issued_token=j->reply[0]==0;
            }else if(j->request.command==FI_FIDO_CM)fi_hid_cm_reply(a->hid,&j->cm_cursor,j->reply,j->reply_size,(uint32_t)((uint64_t)now()*1000u/a->tick_hz));
            else fi_hid_reply(a->hid,j->reply,j->reply_size);
        }
#ifndef FI_FIDO_EXCLUSIVE
#include "card_reply.inc"
#endif
        broker_end(a,j->result==FI_OK?FI_CTAP_OTHER:FI_CTAP_DENIED);
        /* Mutation host peut invalider l'entrée affichée */
        if(j->operation==PinFido&&j->request.command==FI_FIDO_CM&&(j->request.cm_sub==FI_CM_DELETE||j->request.cm_sub==FI_CM_UPDATE)&&a->opened&&!strcmp(a->active.id,j->profile.id))lock(a);
        if(issued_token||(a->hid&&a->hid->cm_cursor.kind))a->broker_cooldown=false; /* Cmd CTAP suivante peut arriver tout de suite */
        if(j->result==FI_IO){lock(a);notify(a,"Security storage error",Home);}
        else if(j->result==FI_BAD_PIN&&a->opened&&!strcmp(a->active.id,j->profile.id))lock(a);
#ifdef FI_FIDO_EXCLUSIVE
        if(enrollment&&a->opened&&!strcmp(a->active.id,j->profile.id)){
            memcpy(a->entry_id,j->entry_id,FI_ID);a->buffer[0]=0;a->keyboard=0;a->key_selection=0;a->screen=Text;
            __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
        }else if(j->reuse_profile_pin&&!enrollment_token)lock(a);
#endif
        job_release(a);return;
    }
