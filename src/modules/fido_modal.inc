    if(a->broker_active){
        if(!broker_live(a))return;
        if(a->opened&&a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz){broker_end(a,FI_CTAP_DENIED);lock(a);return;}
        if((uint32_t)(now()-a->broker_started)<a->tick_hz/4u)return;
        if(k==InputKeyBack){broker_end(a,FI_CTAP_DENIED);return;}
        if(a->screen==FidoApprove){if(k==InputKeyOk){
            if(a->hid&&a->hid->request.command==FI_FIDO_SELECT){uint8_t status=0;fi_hid_reply(a->hid,&status,1);broker_end(a,FI_CTAP_CANCEL);a->broker_cooldown=false;return;}
            if(a->hid&&(a->hid->request.pin_auth_size||a->hid->request.command==FI_FIDO_CM)){
                unsigned i=0;while(i<a->np&&strcmp(a->profiles[i].id,a->hid->request.token_profile))i++;
                if(i>=a->np||seconds_left(a,i)){broker_end(a,FI_CTAP_DENIED);return;}
                a->broker_profile=i;
                if(a->opened&&strcmp(a->active.id,a->profiles[i].id)){lock(a);a->broker_screen=Home;a->broker_selection=0;}
#ifdef FI_FIDO_EXCLUSIVE
                if(registration_cached(a,i)){pin_begin(a,PinFido,(int)i);return;}
#endif
                pin_reset(a);a->screen=FidoPin;
            }else if(a->card){
                if(seconds_left(a,a->broker_profile)){broker_end(a,FI_CTAP_DENIED);return;}
                if(a->opened&&strcmp(a->active.id,a->profiles[a->broker_profile].id)){lock(a);a->broker_screen=Home;a->broker_selection=0;}
                pin_reset(a);a->screen=FidoPin;
            }else if(a->hid&&a->hid->request.command==FI_U2F_AUTH){
                int hint=u2f_hint_profile(a,&a->hid->request);
                if(hint>=0&&!seconds_left(a,(unsigned)hint)){
                    a->broker_profile=(unsigned)hint;
                    if(a->opened&&strcmp(a->active.id,a->profiles[hint].id)){lock(a);a->broker_screen=Home;a->broker_selection=0;}
                    pin_reset(a);a->screen=FidoPin;
                }else a->screen=FidoProfiles;
#ifdef FI_FIDO_EXCLUSIVE
            }else if(a->hid&&registration_cached(a,a->broker_profile)){
                pin_begin(a,PinFido,(int)a->broker_profile);return;
#endif
            }else if(a->opened&&a->hid&&a->hid->request.count==1&&(a->hid->request.command==FI_FIDO_GET||a->hid->request.command==FI_U2F_AUTH)&&a->broker_profile<a->np&&!strcmp(a->active.id,a->profiles[a->broker_profile].id)){
                pin_begin(a,PinRoute,(int)a->broker_profile);return;
#ifdef FI_FIDO_EXCLUSIVE
            }else if(fi_runtime_scope.enabled&&a->np==1){
                a->broker_profile=0;
                if(seconds_left(a,0)){broker_end(a,FI_CTAP_DENIED);return;}
                pin_reset(a);a->screen=FidoPin;
#endif
            }else a->screen=FidoProfiles;
            __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}return;}
        if(a->screen==FidoProfiles){
            if(k==InputKeyUp&&a->broker_profile)a->broker_profile--;
            else if(k==InputKeyDown&&a->broker_profile+1<a->np)a->broker_profile++;
            else if(k==InputKeyOk){if(seconds_left(a,a->broker_profile)){broker_end(a,FI_CTAP_DENIED);return;}
                if(a->opened&&strcmp(a->active.id,a->profiles[a->broker_profile].id)){
                    lock(a);a->broker_screen=Home;a->broker_selection=0;
                }
#ifdef FI_FIDO_EXCLUSIVE
                if(registration_cached(a,a->broker_profile)){pin_begin(a,PinFido,(int)a->broker_profile);return;}
#endif
                pin_reset(a);a->screen=FidoPin;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}
            return;
        }
        if(a->screen==FidoAccounts){
            if(!a->job){broker_end(a,FI_CTAP_OTHER);return;}
            if(k==InputKeyUp&&a->broker_account)a->broker_account--;
            else if(k==InputKeyDown&&a->broker_account+1<a->job->candidate_count)a->broker_account++;
            else if(k==InputKeyOk){
                if(!a->hid||!a->hid->pending||a->broker_account>=a->job->candidate_count||memmgr_get_free_heap()<FIDO_STACK+FIDO_HEAP_RESERVE||memmgr_heap_get_max_free_block()<FIDO_STACK+256u){broker_end(a,FI_CTAP_OTHER);return;}
                PinJob* j=a->job;j->request.user_selected=!j->request.allow_list&&!j->request.count;
                memcpy(j->request.ids[0],j->candidates[a->broker_account].handle,32);j->request.count=1;j->request.allow_list=true;
                fi_wipe(j->reply,sizeof j->reply);j->candidate_count=0;j->operation=PinFidoSign;j->reply_size=0;
                a->screen=Busy;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);refresh(a);
                FURI_LOG_I(TAG,"FIHW1 worker_alloc op=%u requested=%lu free=%lu largest=%lu",(unsigned)j->operation,(unsigned long)FIDO_STACK,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
                a->pin_worker=furi_thread_alloc_ex("FlipIAM FIDO",FIDO_STACK,pin_work,j);furi_thread_set_priority(a->pin_worker,FuriThreadPriorityNormal);furi_thread_start(a->pin_worker);
            }return;
        }
        if(a->screen==FidoPin){
            if(k==InputKeyUp)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+1)%10;
            else if(k==InputKeyDown)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+9)%10;
            else if(k==InputKeyLeft)a->pos=(a->pos+5)%6;
            else if(k==InputKeyRight)a->pos=(a->pos+1)%6;
            else if(k==InputKeyOk){if(!external_pending(a)||seconds_left(a,a->broker_profile))broker_end(a,FI_CTAP_DENIED);else pin_begin(a,a->card?PinCard:PinFido,(int)a->broker_profile);}
            return;
        }
        return;
    }
