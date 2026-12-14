static FI_CODE_SECTION(".fi_transport") void card_free(CardListener* c) {
    for(unsigned i=0;i<4;i++)if(card_has_slot(c,i)){
        if(c->kind==FI_CHALLENGE){fi_wipe(c->slots[i].challenge,sizeof(FiChallenge));free(c->slots[i].challenge);}
        else if(c->kind==FI_OPENPGP){fi_wipe(c->slots[i].pgp,sizeof(FiOpenPgp));free(c->slots[i].pgp);}
        else {fi_wipe(c->slots[i].piv,sizeof(FiPiv));free(c->slots[i].piv);}
    }
    fi_wipe(c,sizeof *c);free(c);
}
static FI_CODE_SECTION(".fi_transport") bool card_stop(App* a) {
    if(!a->card)return true;
    broker_end(a,FI_CTAP_CANCEL);
    if(a->weave.weave_usb_release(a->card)!=WeaveUsbOk)return false;
    card_free(a->card);a->card=NULL;return true;
}
static const char* card_error;
#ifndef FI_CCID_EXCLUSIVE
static const char* card_module_error(void){
    switch(fi_modules_last_failure()){
        case FiModuleMemory:return "Not enough RAM\nCard engine";
        case FiModuleIntegrity:return "Card integrity failed\nCheck SD / reinstall";
        case FiModuleAbi:return "Card module ABI mismatch";
        default:return "Card module load failed\nCheck SD / logs";
    }
}
#endif
static FI_CODE_SECTION(".fi_transport") bool card_add(App* a,CardListener* c,const char* id,const FiEntry* e) {
    if(e->kind==FI_CHALLENGE){
        if(c->kind!=FI_CHALLENGE||e->alg!=FI_SHA1||e->key_len!=20||card_has_slot(c,0))return false;
        CardSlot* slot=&c->slots[0];slot->challenge=calloc(1,sizeof(FiChallenge));if(!slot->challenge)return false;
        memcpy(slot->entry,id,FI_ID);memcpy(slot->name,e->name,FI_NAME);return true;
    }
    if(fi_keystore_ref(e)&&(!fi_keystore_available(&a->weave)||!fi_keystore_ready(e)||(fi_keystore_derive_role(e->kind,e->alg)&&!a->weave.weave_keystore_derive)))return false;
    uint8_t role=c->pki_only?FI_PIV_9C:e->alg;
    if(c->ssh_only){
        if(e->kind!=FI_OPENPGP||e->alg!=FI_PGP_AUTH)return false;
        for(role=0;role<4&&card_has_slot(c,role);role++){}
        if(role==4)return false;
    }else if(e->kind!=(c->pki_only?FI_PKI:c->kind)||role>(c->kind==FI_PIV?FI_PIV_9D:FI_PGP_DEC)||card_has_slot(c,role))return false;
    if((c->kind==FI_PIV?e->alg==FI_PIV_9D:e->alg==FI_PGP_DEC)&&!fi_rsa_width(e)&&!a->weave.weave_security_ecdh)return false;
    if(((c->kind==FI_PIV&&e->alg==FI_PIV_9D)||(c->kind==FI_OPENPGP&&e->alg==FI_PGP_DEC))&&fi_rsa_width(e)&&!fi_piv_rsa_decrypt_available(&a->weave))return false;
    if(fi_rsa_width(e)&&!fi_pki_rsa_available(&a->weave))return false;
    size_t bytes=c->kind==FI_PIV?sizeof(FiPiv):sizeof(FiOpenPgp);
    if(memmgr_get_free_heap()<bytes+FIDO_STACK+FIDO_HEAP_RESERVE+sizeof(PinJob)||memmgr_heap_get_max_free_block()<bytes+256u){card_error="Not enough RAM\nCard slot / worker";return false;}
    CardSlot* slot=&c->slots[role];
    if(c->kind==FI_PIV){slot->piv=calloc(1,bytes);if(!slot->piv||!(c->pki_only?fi_pki_card_init(slot->piv,a->storage,a->active.id,id,a->master):fi_piv_init(slot->piv,a->storage,a->active.id,id,a->master)))return false;}
    else {slot->pgp=calloc(1,bytes);if(!slot->pgp||!(fi_rsa_width(e)?fi_openpgp_rsa_init(slot->pgp,a->storage,&a->weave,a->active.id,id,a->master,e):fi_openpgp_init(slot->pgp,&a->weave,e)))return false;}
    memcpy(slot->entry,id,FI_ID);memcpy(slot->name,e->name,FI_NAME);return true;
}
static FI_CODE_SECTION(".fi_transport") bool card_start_mode(App* a,bool multi,bool ssh_only) {
    card_error="Card configuration invalid";
    if(ssh_only&&(!multi||a->entry.kind!=FI_OPENPGP||a->entry.alg!=FI_PGP_AUTH))return false;
    if(a->provision_cdc||a->card||a->hid||a->usb_keyboard.leased||!a->opened||(a->entry.kind!=FI_PIV&&a->entry.kind!=FI_OPENPGP&&a->entry.kind!=FI_CHALLENGE&&a->entry.kind!=FI_PKI)||
       (a->entry.kind==FI_CHALLENGE?(!challenge_available(a)||multi):!piv_available(a))||(a->entry.kind==FI_PKI&&multi))return false;
#if defined(__arm__) && !defined(FI_NATIVE_LINKED) && !defined(FI_CCID_EXCLUSIVE)
    if(a->entry.kind!=FI_CHALLENGE){
        card_error="CCID runtime unavailable\nCheck SD / reinstall";
        return fi_card_runtime_handoff(a,multi,ssh_only);
    }
#endif
    card_error="Not enough RAM\nCard listener / worker";
    if(memmgr_get_free_heap()<sizeof(CardListener)+FIDO_STACK+FIDO_HEAP_RESERVE+sizeof(PinJob)||memmgr_heap_get_max_free_block()<sizeof(CardListener)+256u)return false;
#ifndef FI_CCID_EXCLUSIVE
    if(a->entry.kind!=FI_CHALLENGE&&!fi_modules_open_cards()){card_error=card_module_error();return false;}
#endif
    if(memmgr_get_free_heap()<sizeof(CardListener)+FIDO_STACK+FIDO_HEAP_RESERVE+sizeof(PinJob)||memmgr_heap_get_max_free_block()<sizeof(CardListener)+256u){fi_modules_close_cards();return false;}
    CardListener* c=calloc(1,sizeof *c);if(!c){fi_modules_close_cards();return false;}
    card_error="Card key / slot invalid";
    c->pki_only=a->entry.kind==FI_PKI;c->ssh_only=ssh_only;c->kind=c->pki_only?FI_PIV:a->entry.kind;c->role=c->primary=ssh_only?0:c->pki_only?FI_PIV_9C:c->kind==FI_CHALLENGE?0:a->entry.alg;
    memcpy(c->profile,a->active.id,FI_ID);
    if(!card_add(a,c,a->entry_id,&a->entry))goto fail;
    if(multi){
        /* Lease profil explicite ; rejeter rôles ambigus, pas de clé privée choisie silencieusement */
        bool loaded=load_entries(a);
        for(size_t i=0;loaded&&i<a->nr;i++)if(a->refs[i].kind==c->kind&&strcmp(a->refs[i].id,a->entry_id)){
            FiEntry e={0};loaded=fi_entry_read(a->storage,a->active.id,a->refs[i].id,a->master,&e);
            if(loaded&&(!ssh_only||e.alg==FI_PGP_AUTH))loaded=card_add(a,c,a->refs[i].id,&e);
            fi_wipe(&e,sizeof e);
        }
        if(!loaded)goto fail;
        if(c->kind==FI_OPENPGP&&!ssh_only){
            /* Carte profil = 1 AID stable, indép. de la sélection d'entrée */
            uint8_t hash[32];bool ok=a->weave.weave_security_sha256((const uint8_t*)c->profile,FI_ID,hash);
            if(ok)for(unsigned i=0;i<4;i++)if(card_has_slot(c,i))memcpy(c->slots[i].pgp->aid+10,hash,4);
            fi_wipe(hash,sizeof hash);if(!ok)goto fail;
        }
    }
#ifdef FI_CCID_EXCLUSIVE
    refs_release(a);
#endif
    if(c->kind==FI_OPENPGP&&!ssh_only){
        FiOpenPgp* slots[3]={0};for(unsigned i=0;i<3;i++)if(card_has_slot(c,i))slots[i]=c->slots[i].pgp;
        for(unsigned i=0;i<3;i++)if(slots[i])fi_openpgp_set_roles(slots[i],slots);
    }
    if(a->weave.weave_usb_acquire(c,WeaveUsbModeCcid)!=WeaveUsbOk){card_error="USB lease refused";goto fail;}
    a->card=c;return true;
fail:card_free(c);fi_modules_close_cards();return false;
}
#ifndef FI_CCID_EXCLUSIVE
static FI_CODE_SECTION(".fi_transport") bool card_start(App* a,bool multi) {return card_start_mode(a,multi,false);}
#endif
static FI_CODE_SECTION(".fi_transport") bool card_chaining(const CardListener* c) {return card_has_slot(c,c->role)&&(c->kind==FI_OPENPGP?c->slots[c->role].pgp->chaining:c->kind==FI_PIV?c->slots[c->role].piv->chaining:false);}
static FI_CODE_SECTION(".fi_transport") void card_poll(App* a) {
    CardListener* c=a->card;if(!c)return;
    if(!a->weave.weave_usb_connected(c)){
        if(c->connected){fi_ccid_reset(&c->ccid,card_reset,c);c->connected=false;c->notified=false;if(a->broker_active)broker_end(a,FI_CTAP_CANCEL);}return;
    }
    c->connected=true;
    if(!c->notified)c->notified=a->weave.weave_usb_ccid_notify(c,true)==WeaveUsbOk;
    uint32_t ms=milliseconds(a);uint8_t frame[FI_CCID_MAX];size_t n=0;
    /* Bloc déchiffré peut rester ds réponse CCID en file ou GET RESPONSE */
    if(c->private_response&&(uint32_t)(ms-c->response_started)>=FI_PIV_CHAIN_MS)fi_ccid_reset(&c->ccid,card_reset,c);
    if(card_chaining(c)&&(uint32_t)(ms-c->chain_started)>=(c->kind==FI_PIV?FI_PIV_CHAIN_MS:FI_PGP_CHAIN_MS))card_reset(c);
    if(!c->ccid.tx&&a->weave.weave_usb_receive(c,WeaveUsbChannelCcid,frame,sizeof frame,&n)==WeaveUsbOk){
        unsigned old_role=c->role;
        bool was_chaining=card_chaining(c);
        if(was_chaining&&(n<14||frame[0]!=0x6f||frame[5]||frame[8]||frame[9]||n!=10u+(size_t)frame[1]+((size_t)frame[2]<<8)||frame[3]||frame[4]||n>FI_CCID_MAX)){card_reset(c);was_chaining=false;}
        fi_ccid_receive(&c->ccid,frame,n,ms,card_apdu,card_reset,c);
        if(card_chaining(c)&&(!was_chaining||old_role!=c->role))c->chain_started=ms;
        if(a->broker_active&&!c->ccid.pending)broker_end(a,FI_CTAP_CANCEL);
    }
    fi_ccid_tick(&c->ccid,ms);
    if(a->broker_active&&!c->ccid.pending)broker_end(a,FI_CTAP_CANCEL);
    if(c->ccid.pending&&!a->broker_active){
        bool safe=a->screen==Home||a->screen==Dash||a->screen==Entries||a->screen==Entry||a->screen==EntryMenu||a->screen==Settings||a->screen==FidoControl;
        size_t i=0;while(i<a->np&&strcmp(a->profiles[i].id,c->profile))i++;
        if(!safe||!a->storage_ok||i==a->np||a->pin_worker||seconds_left(a,i)||(a->broker_cooldown&&(uint32_t)(now()-a->broker_finished)<a->tick_hz)){
            const uint8_t denied[]={0x69,0x85};fi_ccid_reply(&c->ccid,denied,sizeof denied);card_clear_request(c);
        }else{a->broker_active=true;a->broker_cooldown=false;a->broker_screen=a->screen;a->broker_selection=a->selection;a->broker_profile=(unsigned)i;
            hide_value(a);a->broker_started=now();a->screen=FidoApprove;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}
    }else if(c->ccid.pending&&external_job(a)&&__atomic_load_n(&a->job->cancelled,__ATOMIC_RELAXED)){
        const uint8_t denied[]={0x69,0x85};fi_ccid_reply(&c->ccid,denied,sizeof denied);card_clear_request(c);
    }
    if(c->ccid.tx&&a->weave.weave_usb_transmit(c,WeaveUsbChannelCcid,c->ccid.frame,c->ccid.size)==WeaveUsbOk)fi_ccid_sent(&c->ccid);
    if(c->private_response&&!c->ccid.tx&&!(c->kind==FI_OPENPGP?c->slots[FI_PGP_DEC].pgp->response_size:c->slots[FI_PIV_9D].piv->response_size))c->private_response=false;
    fi_wipe(frame,sizeof frame);
}
