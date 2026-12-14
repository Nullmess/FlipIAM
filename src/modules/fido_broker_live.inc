static FI_CODE_SECTION(".fi_transport") bool broker_live(App* a) {
    if(!a->broker_active)return false;
    uint32_t ms=milliseconds(a);
    bool live=false,expired=false;
    if(a->hid&&!a->card&&a->hid->pending){
        expired=(uint32_t)(ms-a->hid->request_at)>=FI_HID_REQUEST_TIMEOUT_MS;
        if(a->nfc){
            WeaveNfcSession state={0};
            expired=expired||fi_nfc_expired(a->nfc,ms);
            live=a->nfc->active&&a->nfc->generation&&a->weave.weave_nfc_session(a->hid,&state)==WeaveNfcOk&&state.active&&state.generation==a->nfc->generation;
        }else if(a->ble){
            WeaveBleState state={0};
            live=a->ble_ready&&!a->ble_closing&&a->ble->generation&&a->ble->generation!=a->ble_blocked&&a->weave.weave_ble_state(a->hid,&state)==WeaveBleOk&&state.connected&&state.connection==a->ble->generation;
        }else live=a->weave.weave_usb_connected(a->hid);
    }else if(a->card&&!a->hid&&a->card->ccid.pending){
        expired=(uint32_t)(ms-a->card->ccid.started)>=FI_CCID_REQUEST_TIMEOUT_MS;
        live=a->card->ccid.powered&&a->weave.weave_usb_connected(a->card);
    }
    if(live&&!expired)return true;
    /* Reset ancienne session par chemin normal ; modal nouveau intact, jamais l'ancien événement */
    uint32_t epoch=__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED);
    if(external_pending(a)){
        if(a->hid&&!a->card)hid_poll(a);
#ifndef FI_FIDO_EXCLUSIVE
        else if(a->card&&!a->hid)card_poll(a);
#endif
    }
    if(a->broker_active&&epoch==__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED))broker_end(a,expired?FI_CTAP_TIMEOUT:FI_CTAP_CANCEL);
    return false;
}
