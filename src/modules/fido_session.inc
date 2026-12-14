static FI_CODE_SECTION(".fi_transport") bool hid_stop(App* a) {
    if(!a->hid)return true;
    broker_end(a,FI_CTAP_CANCEL);
    if(a->ble){
        a->ble_ready=false;WeaveBleResult r=a->weave.weave_ble_release(a->hid);
        /* Restore raté mis en quarantaine (reaper) ; NotOwner = lease inutilisable */
        if(r!=WeaveBleOk&&r!=WeaveBleNotOwner){a->ble_closing=true;return false;}
        fi_wipe(a->ble,sizeof *a->ble);free(a->ble);a->ble=NULL;a->hid=NULL;a->ble_blocked=0;a->ble_closing=false;a->ble_fido2=false;a->ble_metadata_dirty=false;return true;
    }
    if(a->nfc){
        WeaveNfcResult r=a->weave.weave_nfc_release(a->hid);
        if(r!=WeaveNfcOk&&r!=WeaveNfcNotOwner)return false;
        fi_wipe(a->nfc,sizeof *a->nfc);free(a->nfc);a->nfc=NULL;
    }else if(a->weave.weave_usb_release(a->hid)!=WeaveUsbOk)return false;
    fi_hid_reset(a->hid);free(a->hid);a->hid=NULL;return true;
}
/* 3 transports, même moteur ; échec module/mém ≠ conflit lease matériel */
static const char* fido_error;
static void fido_close_engine(void){
#ifndef FI_FIDO_EXCLUSIVE
    fi_modules_close_fido();
#endif
}
static bool fido_fail(const char* reason){fido_error=reason;return false;}
static bool fido_prepare(App* a,bool available,size_t bytes,size_t largest){
    fido_error=NULL;
    if(a->hid||a->provision_cdc||a->card||a->usb_keyboard.leased)return fido_fail("Stop active listener");
    if(!available)return fido_fail("Transport API unavailable");
    size_t required=bytes+FIDO_STACK+FIDO_HEAP_RESERVE+sizeof(PinJob);
    if(memmgr_get_free_heap()<required||memmgr_heap_get_max_free_block()<largest+256u)return fido_fail(
#ifdef FI_FIDO_EXCLUSIVE
        "Not enough RAM\nFIDO listener / worker"
#else
        "Not enough RAM\nBefore FIDO load"
#endif
    );
#ifndef FI_FIDO_EXCLUSIVE
    if(!fi_modules_open_fido()){
        FiModuleFailure failure=fi_modules_last_failure();
        return fido_fail(failure==FiModuleMemory?"Not enough RAM\nFIDO module":failure==FiModuleIntegrity?"FIDO integrity failed\nCheck SD / reinstall":failure==FiModuleAbi?"FIDO module ABI mismatch":"FIDO module load failed\nCheck logs / SD");
    }
#endif
    if(memmgr_get_free_heap()<required||memmgr_heap_get_max_free_block()<largest+256u){
        FURI_LOG_W(TAG,"FIDO worker budget: free=%lu required=%lu largest=%lu",(unsigned long)memmgr_get_free_heap(),(unsigned long)required,(unsigned long)memmgr_heap_get_max_free_block());
        fido_close_engine();return fido_fail("Not enough RAM\nFIDO worker");
    }
    return true;
}
static bool fido_start_failed(const char* reason){fido_close_engine();return fido_fail(reason);}
static FI_CODE_SECTION(".fi_transport") bool __attribute__((unused)) hid_start(App* a) {
    if(a->hid)return !a->nfc&&!a->ble?true:fido_fail("Stop active listener");
    if(!fido_prepare(a,fido_available(a),sizeof(FiHid),sizeof(FiHid)))return false;
    FiHid* h=calloc(1,sizeof *h);if(!h)return fido_start_failed("Not enough RAM\nUSB listener");
    if(a->weave.weave_usb_acquire(h,WeaveUsbModeHid)!=WeaveUsbOk){free(h);return fido_start_failed("USB lease refused\nCheck RPC / USB");}a->hid=h;return true;
}
static FI_CODE_SECTION(".fi_transport") bool __attribute__((unused)) nfc_start(App* a) {
    if(!fido_prepare(a,nfc_available(a),sizeof(FiHid)+sizeof(FiNfc),sizeof(FiHid)))return false;
    FiHid* h=calloc(1,sizeof *h);FiNfc* n=calloc(1,sizeof *n);
    if(!h||!n){free(h);free(n);return fido_start_failed("Not enough RAM\nNFC listener");}
    if(a->weave.weave_nfc_acquire(h)!=WeaveNfcOk){free(h);free(n);return fido_start_failed("NFC lease refused");}
    a->hid=h;a->nfc=n;return true;
}
static FI_CODE_SECTION(".fi_transport") bool __attribute__((unused)) ble_start(App* a,bool fido2) {
    if(!fido_prepare(a,ble_available(a),sizeof(FiBle),sizeof(FiBle)))return false;
    FiBle* b=calloc(1,sizeof *b);if(!b)return fido_start_failed("Not enough RAM\nBLE listener");
    WeaveBleConfig config;
    if(fido2)fi_ble_fido2_config(&config);else fi_ble_u2f_config(&config);
    /* Installer metadata publique atomiquement avant d'annoncer le service */
    WeaveBleInitialValue values[WEAVE_BLE_CHAR_MAX]={
        [2]={.size=2,.data={0,WEAVE_BLE_PACKET_MAX}},
        [3]={.size=3,.data={'1','.','0'}},
    };
    if(fido2)values[3]=(WeaveBleInitialValue){.size=1,.data={FI_BLE_REVISION}};
    if(a->weave.weave_ble_acquire_ex(&b->ctap,&config,values,config.count)!=WeaveBleOk){free(b);return fido_start_failed("BLE lease refused");}
    a->ble=b;a->hid=&b->ctap;a->ble_blocked=0;a->ble_ready=false;a->ble_closing=false;
    a->ble_fido2=fido2;a->ble_metadata_dirty=false;
    if(fido2)fi_ble_session(b,0,false,false);else fi_ble_u2f_session(b,0);
    a->ble_ready=true;return true;
}
