static FI_CODE_SECTION(".fi_transport") void broker_end(App* a,uint8_t status) {
#ifndef FI_FIDO_EXCLUSIVE
    if(a->card&&a->card->ccid.pending){const uint8_t denied[]={0x69,0x85};fi_ccid_reply(&a->card->ccid,denied,sizeof denied);}
    if(a->card)card_clear_request(a->card);
#endif
    if(a->hid&&a->hid->pending)fi_hid_fail(a->hid,status);
    if(external_job(a)){__atomic_store_n(&a->job->cancelled,1,__ATOMIC_RELAXED);return;}
    if(!a->broker_active)return;
    if(a->screen==FidoAccounts)job_release(a);
    a->broker_account=0;
    a->broker_active=false;a->broker_finished=now();a->broker_cooldown=true;fi_wipe(a->pin,sizeof a->pin);fi_wipe(a->first,sizeof a->first);
    a->screen=a->broker_screen;a->selection=a->broker_selection;
    __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
    /* Profil local peut avoir expiré pendant l'auth externe */
    if(a->opened&&a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz)lock(a);
#ifndef FI_FIDO_EXCLUSIVE
    else if(a->opened&&a->screen==Entries){
        if(!load_entries(a)){lock(a);notify(a,"Storage error",Home);}
        else if(a->selection>filtered(a))a->selection=filtered(a);
    }
#endif

}
