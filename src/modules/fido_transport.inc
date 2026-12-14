static FI_CODE_SECTION(".fi_transport") void ble_reset_session(App* a,uint32_t generation,bool ed25519){
    if(a->ble_fido2)fi_ble_session(a->ble,generation,fi_fido_hmac_available(&a->weave),ed25519);
    else fi_ble_u2f_session(a->ble,generation);
}
static FI_CODE_SECTION(".fi_transport") void ble_quarantine(App* a,uint32_t generation){
    broker_end(a,FI_CTAP_CANCEL);a->ble_blocked=generation;
    if(a->ble_fido2)a->ble_metadata_dirty=true;
    ble_reset_session(a,0,false);
}
static FI_CODE_SECTION(".fi_transport") void hid_poll(App* a) {
    FiHid* h=a->hid;if(!h)return;
    uint32_t ms=milliseconds(a);
    uint8_t frame[64];size_t size=0;
    bool ed25519=a->weave.security&&a->weave.weave_security_ed25519_generate&&a->weave.weave_security_ed25519_sign;
    if(a->ble){
        FiBle* b=a->ble;if(!a->ble_ready||a->ble_closing)return;
        WeaveBleState state={0};WeaveBleResult r=a->weave.weave_ble_state(h,&state);
        uint32_t generation=r==WeaveBleOk&&state.connected?state.connection:0;
        if(r==WeaveBleNotOwner){broker_end(a,FI_CTAP_CANCEL);ble_reset_session(a,0,false);a->ble_ready=false;return;}
        if((!generation||generation!=a->ble_blocked)&&generation!=b->generation){
            if(b->generation||a->broker_active||external_job(a))broker_end(a,FI_CTAP_CANCEL);
            ble_reset_session(a,generation,ed25519);
            if(a->ble_fido2)a->ble_metadata_dirty=true;
        }
        /* Valeurs GATT lisibles ds contrôleur ; restaurer révision même si écriture rejetée */
        if(a->ble_fido2&&a->ble_metadata_dirty){
            const uint8_t revision=FI_BLE_REVISION;
            r=a->weave.weave_ble_update(h,generation,FI_BLE_REVISION_CHAR,&revision,1);
            if(r!=WeaveBleOk)return;
            a->ble_metadata_dirty=false;
        }
        if(!generation||generation==a->ble_blocked||(external_job(a)&&!h->pending)||(!h->pending&&a->broker_active))return;
        if(a->ble_fido2)fi_hid_set_caps(h,fi_fido_hmac_available(&a->weave),ed25519);
        fi_ble_tick(b,ms); /* Expirer les auth avant de consommer de nouvelles trames */
        if(a->broker_active&&!h->pending)broker_end(a,FI_CTAP_CANCEL);
        for(unsigned i=0;i<4&&(!h->tx||h->tx_cmd==0xbb);i++){
            uint8_t characteristic=0;
            r=a->weave.weave_ble_receive(h,generation,&characteristic,frame,WEAVE_BLE_PACKET_MAX,&size);
            if(r==WeaveBleOverflow||r==WeaveBleInvalid){ble_quarantine(a,generation);return;}
            if(r==WeaveBleDisconnected||r==WeaveBleNotOwner){broker_end(a,FI_CTAP_CANCEL);ble_reset_session(a,0,false);return;}
            if(r!=WeaveBleOk)break;
            if(characteristic==FI_BLE_REVISION_CHAR&&a->ble_fido2){
                if(!fi_ble_select(b,generation,frame,size)){ble_quarantine(a,generation);return;}
                continue;
            }
            if(characteristic!=0){ble_quarantine(a,generation);return;}
            fi_ble_receive(b,generation,frame,size,ms);
            if(a->broker_active&&!h->pending){broker_end(a,FI_CTAP_CANCEL);break;}
        }
        fi_ble_tick(b,ms);
        if(a->broker_active&&!h->pending)broker_end(a,FI_CTAP_CANCEL);
    }else if(a->nfc){
        FiNfc* n=a->nfc;
        WeaveNfcSession session={0};
        WeaveNfcResult state=a->weave.weave_nfc_session(h,&session);
        uint32_t generation=state==WeaveNfcOk&&session.active?session.generation:0;
        if(generation!=n->generation||(!generation&&(n->active||n->selected))){
            if(n->active||a->broker_active||external_job(a))broker_end(a,FI_CTAP_CANCEL);
            fi_nfc_session(n,h,generation);
        }
        if(!generation)return;
        if(!n->active)fi_hid_tick(h,ms); /* Effacer auth RF idle à la deadline */
        if(fi_nfc_expired(n,ms)){
            broker_end(a,FI_CTAP_TIMEOUT);
            const uint8_t timeout[]={0x64,0};
            (void)a->weave.weave_nfc_respond(h,n->request.id,timeout,sizeof timeout);
            fi_nfc_session(n,h,generation);return;
        }
        if(!n->active){
            /* Jamais de nouvelle APDU tant qu'un vieux worker annulé vit */
            if(external_job(a)||a->broker_active)return;
            WeaveNfcRequest request={0};
            WeaveNfcSession received={0};
            WeaveNfcResult r=a->weave.weave_nfc_receive_ex(h,&request,&received,n->data,sizeof n->data);
            if(!received.active||received.generation!=generation){
                /* RF changé entre poll et réception atomique ; jamais traiter APDU avec ancien SELECT/auth */
                fi_nfc_session(n,h,received.active?received.generation:0);
                if(r==WeaveNfcOk){const uint8_t denied[]={0x69,0x85};(void)a->weave.weave_nfc_respond(h,request.id,denied,sizeof denied);}
                return;
            }
            if(r!=WeaveNfcOk){if(r!=WeaveNfcNoData)fi_nfc_session(n,h,0);return;}
            if(!fi_nfc_begin(n,h,&request,ms,fi_fido_hmac_available(&a->weave),ed25519)){
                const uint8_t invalid[]={0x67,0};
                (void)a->weave.weave_nfc_respond(h,request.id,invalid,sizeof invalid);
                fi_nfc_done(n,h);return;
            }
        }
    }else{
        if(!a->weave.weave_usb_connected(h)){
            if(h->connected){fi_hid_reset(h);broker_end(a,FI_CTAP_CANCEL);}return;
        }
        h->connected=true;fi_hid_set_caps(h,fi_fido_hmac_available(&a->weave),ed25519);
        if(a->broker_active&&!h->pending)broker_end(a,FI_CTAP_CANCEL);
        /* Recevoir un nb borné de reports par tick ; ne pas jeter pendant TX pending */
        for(unsigned i=0;i<4&&(!h->tx||h->tx_cmd==0xbb);i++){
            WeaveUsbResult r=a->weave.weave_usb_receive(h,WeaveUsbChannelHid,frame,sizeof frame,&size);
            if(r!=WeaveUsbOk)break;
            if(size==64){uint32_t random=0;if(frame[4]==0x86)furi_hal_random_fill_buf((uint8_t*)&random,sizeof random);
                fi_hid_receive(h,frame,ms,random);}
            if(a->broker_active&&!h->pending){broker_end(a,FI_CTAP_CANCEL);break;}
        }
        fi_hid_tick(h,ms);
        if(a->broker_active&&!h->pending)broker_end(a,FI_CTAP_CANCEL);
    }
    if(h->pending&&!a->broker_active&&h->request.command==FI_FIDO_AGREEMENT){
        /* ECDH éphémère public sans profil ; jamais couper une transaction credential */
        bool safe=a->screen==Home||a->screen==Dash||a->screen==Entries||a->screen==Entry||a->screen==Settings||a->screen==FidoControl;
        if(!safe||a->pin_worker)fi_hid_fail(h,FI_CTAP_CHANNEL_BUSY);
        else {a->broker_active=true;a->broker_screen=a->screen;a->broker_selection=a->selection;a->broker_started=now();pin_begin(a,PinAgreement,-1);}
    }
    if(h->pending&&!a->broker_active&&h->request.command==FI_FIDO_UV_RETRIES){
        /* 1 PIN frais par transaction broker ; ne jamais révéler retry ni identité */
        uint8_t reply[]={0,0xa1,5,0};
        if(a->storage_ok&&!a->pin_worker)for(size_t i=0;i<a->np;i++)if(!seconds_left(a,(unsigned)i)){FiMeta meta;if(fi_meta_read(a->storage,a->profiles[i].id,&meta)){reply[3]=1;break;}}
        fi_hid_reply(h,reply,sizeof reply);
    }
    if(h->pending&&!a->broker_active&&h->request.command==FI_U2F_CHECK){
        /* Handle U2F exact seul, pas d'énum ni déchiffrement ; legacy = profil déverrouillé */
        uint8_t sw[]={0x6a,0x80};
        int hint=(!a->pin_worker&&a->storage_ok)?u2f_hint_profile(a,&h->request):-1;
        if(hint!=-1){sw[0]=0x69;sw[1]=0x85;}
        else if(a->opened&&a->storage_ok&&!a->pin_worker&&!a->broker_active&&
#ifdef FI_FIDO_EXCLUSIVE
            !a->confirmed&&a->screen==FidoControl&&
#endif
            (!a->auto_lock||(uint32_t)(now()-a->last)<a->auto_lock*a->tick_hz)){
            FiEntry e;char id[FI_ID];bool found=false;size_t count=0;
            if(!fi_u2f_find(a->storage,a->active.id,a->master,h->request.application_hash,h->request.ids[0],&e,id,&found,&count)){sw[0]=0x6f;sw[1]=0;}
            else if(found){sw[0]=0x69;sw[1]=0x85;}
            fi_wipe(&e,sizeof e);
        }
        fi_hid_reply(h,sw,2);
    }
    if(h->pending&&!a->broker_active){
        bool safe=a->screen==Home||a->screen==Dash||a->screen==Entries||a->screen==Entry||a->screen==Settings||a->screen==FidoControl;
        if(!safe||!a->storage_ok||!a->np||a->pin_worker||(a->broker_cooldown&&(uint32_t)(now()-a->broker_finished)<a->tick_hz)){fi_hid_fail(h,FI_CTAP_CHANNEL_BUSY);}
        else {a->broker_cooldown=false;a->broker_active=true;a->broker_screen=a->screen;a->broker_selection=a->selection;a->broker_profile=0;
            if(a->opened){int i=profile_index(a);if(i>=0)a->broker_profile=(unsigned)i;}
            hide_value(a);a->broker_started=now();a->screen=FidoApprove;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}
    } else if(h->pending&&a->broker_active&&a->pin_worker&&__atomic_load_n(&a->job->cancelled,__ATOMIC_RELAXED)){
        fi_hid_fail(h,FI_CTAP_CHANNEL_BUSY);
    }
    if(a->ble){
        fi_hid_keepalive(h,a->pin_worker!=NULL,ms);
        for(unsigned i=0;i<4;i++){
            size=fi_ble_frame(a->ble,frame);if(!size)break;
            WeaveBleResult r=a->weave.weave_ble_update(h,a->ble->generation,1,frame,size);
            if(r==WeaveBleDisconnected||r==WeaveBleNotOwner){broker_end(a,FI_CTAP_CANCEL);ble_reset_session(a,0,false);break;}
            if(r==WeaveBleInvalid){ble_quarantine(a,a->ble->generation);break;}
            if(r!=WeaveBleOk)break;
            fi_ble_sent(a->ble);
        }
        return;
    }
    if(a->nfc){
        FiNfc* n=a->nfc;size_t reply=fi_nfc_response(n,h);
        if(reply){
            WeaveNfcSession live={0};
            if(a->weave.weave_nfc_session(h,&live)!=WeaveNfcOk||!live.active||live.generation!=n->generation){broker_end(a,FI_CTAP_CANCEL);fi_nfc_session(n,h,0);return;}
            WeaveNfcResult r=a->weave.weave_nfc_respond(h,n->request.id,n->data,reply);
            if(r!=WeaveNfcOk){broker_end(a,FI_CTAP_CANCEL);fi_nfc_session(n,h,0);}
            else fi_nfc_done(n,h);
        }
        return;
    }
    fi_hid_keepalive(h,a->pin_worker!=NULL,ms);
    for(unsigned i=0;i<4&&fi_hid_frame(h,frame);i++){
        if(a->weave.weave_usb_transmit(h,WeaveUsbChannelHid,frame,sizeof frame)!=WeaveUsbOk)break;
        fi_hid_sent(h);
    }
}
