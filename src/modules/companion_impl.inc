/* Moteur protocole Companion, partagé avec tests de régression host */
static const uint8_t provision_domain[]="FlipIAM OATH provisioning v1";
static const uint8_t provision_domain_v2[]="FlipIAM OATH provisioning v2";
static const uint8_t receipt_domain[]="FlipIAM OATH receipt v2";
static const uint8_t export_request_domain[]="FlipIAM export request v1";
static const uint8_t export_session_domain[]="FlipIAM export session v1";
static FI_CODE_SECTION(".fi_comp_setup") void provision_start(App* a){
    provision_clear(a);a->provision_started=now();
#ifndef INPUT_SEQUENCE_SOURCE_HARDWARE
    provision_finish(a,"Physical input required");return;
#endif
    if(!provision_live(a)){provision_finish(a,"Stop active listeners");return;}
    furi_hal_random_fill_buf(a->provision_key,sizeof a->provision_key);
    a->screen=ProvisionWait;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
}
static FI_CODE_SECTION(".fi_comp_setup") void provision_cdc_start(App* a){
    provision_start(a);
    if(a->screen!=ProvisionWait)return;
    if(!provision_cdc_available(a)||a->provision_cdc){provision_finish(a,"CDC unavailable");return;}
    if(memmgr_get_free_heap()<sizeof(ProvisionCdc)+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<sizeof(ProvisionCdc)+256u){provision_finish(a,"Not enough memory");return;}
    ProvisionCdc* c=calloc(1,sizeof *c);
    if(!c){provision_finish(a,"Not enough memory");return;}
    if(a->weave.weave_usb_acquire(c,WeaveUsbModeCdc)!=WeaveUsbOk){free(c);provision_finish(a,"USB busy / unavailable");return;}
    a->provision_cdc=c;
    /* Acquisition bloquable par consent firmware ; ne pas prolonger session ni bypass auto-lock */
    if(!provision_live(a))provision_finish(a,"QR session expired");
}
/* Service Companion privé ; UUIDs 8d4c1600/01/02-3e72-4f91-ae35-6e8c9af1d642 */
static FI_CODE_SECTION(".fi_comp_setup") WeaveBleUuid provision_uuid(uint8_t suffix){
    WeaveBleUuid u={.size=16,.bytes={0x42,0xd6,0xf1,0x9a,0x8c,0x6e,0x35,0xae,0x91,0x4f,0x72,0x3e,suffix,0x16,0x4c,0x8d}};return u;
}
static FI_CODE_SECTION(".fi_comp_setup") void provision_ble_start(App* a){
    provision_start(a);
    if(a->screen!=ProvisionWait)return;
    if(!provision_ble_available(a)||a->provision_cdc){provision_finish(a,"BLE unavailable");return;}
    if(memmgr_get_free_heap()<sizeof(ProvisionCdc)+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<sizeof(ProvisionCdc)+256u){provision_finish(a,"Not enough memory");return;}
    ProvisionCdc* c=calloc(1,sizeof *c);
    if(!c){provision_finish(a,"Not enough memory");return;}
    c->ble=true;
    WeaveBleConfig config={.service=provision_uuid(0),.count=2,
        .characteristics={{.uuid=provision_uuid(1),.properties=WEAVE_BLE_WRITE,.max_size=WEAVE_BLE_PACKET_MAX},
                          {.uuid=provision_uuid(2),.properties=WEAVE_BLE_INDICATE,.max_size=WEAVE_BLE_PACKET_MAX}}};
    WeaveBleInitialValue values[2]={0};
    if(a->weave.weave_ble_acquire_ex(c,&config,values,2)!=WeaveBleOk){free(c);provision_finish(a,"BLE busy / unavailable");return;}
    a->provision_cdc=c;
    if(!provision_live(a))provision_finish(a,"QR session expired");
}
/* FII1 metadata seule (réfs auth) ; ni clé, hash RP, credential symétrique ; RAM session */
static FI_CODE_SECTION(".fi_comp_setup") bool inventory_snapshot(App* a,ProvisionCdc* c){
    if(!load_entries(a))return false;
    unsigned count=0;
    for(size_t i=0;i<a->nr;i++)if(a->refs[i].kind>=FI_FIDO&&a->refs[i].kind<=FI_OPENPGP)count++;
    size_t size=5+42u*count;
    if(memmgr_get_free_heap()<size+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<size+256u)return false;
    c->inventory=calloc(1,size);if(!c->inventory)return false;
    c->export_offer.size=(uint16_t)size;memcpy(c->inventory,"FII1",4);c->inventory[4]=(uint8_t)count;
    size_t offset=5;
    for(size_t i=0;i<a->nr;i++)if(a->refs[i].kind>=FI_FIDO&&a->refs[i].kind<=FI_OPENPGP){
        c->inventory[offset]=a->refs[i].kind;memcpy(c->inventory+offset+1,a->refs[i].id,16);
        memcpy(c->inventory+offset+17,a->refs[i].name,FI_NAME-1);offset+=42;
    }
    return fi_hash(FI_SHA256,c->inventory,size,c->export_offer.hash);
}
static FI_CODE_SECTION(".fi_comp_setup") void export_offer_start(App* a,bool ble){
    if(!export_offer_live(a))return;
    FiExportOffer offer=a->export_offer;fi_wipe(&a->export_offer,sizeof a->export_offer);a->export_offered_at=0;
    if(ble)provision_ble_start(a);else provision_cdc_start(a);
    if(a->provision_cdc&&!a->provision_cdc->closing&&a->screen==ProvisionWait){
        a->provision_cdc->export_offer=offer;
        if(offer.kind==FiExportInventory&&!inventory_snapshot(a,a->provision_cdc))provision_finish(a,"Inventory unavailable");
    }
    fi_wipe(&offer,sizeof offer);
}
static FI_CODE_SECTION(".fi_comp_setup") bool export_subkey(const uint8_t key[32],const char* label,uint8_t out[32]){
    return fi_hmac(FI_SHA256,key,32,(const uint8_t*)label,strlen(label),out);
}
static FI_CODE_SECTION(".fi_comp_transfer") bool export_request_accept(App* a,ProvisionCdc* c,const uint8_t* packet,size_t n){
    uint8_t key[32],tag[32],session[32],ack_key[32];
    bool ok=n==FI_EXPORT_REQUEST&&!memcmp(packet,"FIX1",4)&&packet[4]==c->export_offer.kind&&
        fi_hmac(FI_SHA256,a->provision_key,16,export_request_domain,sizeof export_request_domain-1,key)&&
        fi_hmac(FI_SHA256,key,32,packet,21,tag)&&fi_equal(tag,packet+21,32)&&
        fi_hmac(FI_SHA256,a->provision_key,16,export_session_domain,sizeof export_session_domain-1,key)&&
        fi_hmac(FI_SHA256,key,32,packet,n,session);
    if(ok){uint8_t* h=c->export_header;memcpy(h,"FIX2",4);h[4]=c->export_offer.kind;h[5]=(uint8_t)(c->export_offer.size>>8);h[6]=(uint8_t)c->export_offer.size;memcpy(h+7,c->export_offer.hash,32);
        ok=export_subkey(session,"header",key)&&fi_hmac(FI_SHA256,key,32,h,39,h+39)&&
            export_subkey(session,"data",c->export_key)&&export_subkey(session,"ack",ack_key)&&fi_hmac(FI_SHA256,ack_key,32,h,71,c->export_ack);
    }
    fi_wipe(key,sizeof key);fi_wipe(tag,sizeof tag);fi_wipe(session,sizeof session);fi_wipe(ack_key,sizeof ack_key);return ok;
}
static bool provision_peer(App* a,ProvisionCdc* c);
static FI_CODE_SECTION(".fi_comp_transfer") bool export_commit(App* a,ProvisionCdc* c){
    if(c->export_offer.kind==FiExportInventory){
        if(!c->inventory||!provision_peer(a,c))return false;
        c->export_left=c->export_offer.size;c->export_seq=0;
        memcpy(c->frame,c->export_header,sizeof c->export_header);c->export_frame=sizeof c->export_header;c->tx_used=0;a->screen=ProvisionSend;return true;
    }
    char path[112];if(!export_path(&c->export_offer,path))return false;
    File* f=storage_file_alloc(a->storage);if(!f)return false;
    bool opened=storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING);
    if(!opened||storage_file_size(f)!=c->export_offer.size){if(opened)storage_file_close(f);storage_file_free(f);return false;}
    c->export_file=f;c->export_left=c->export_offer.size;c->export_seq=0;
    memcpy(c->frame,c->export_header,sizeof c->export_header);c->export_frame=sizeof c->export_header;c->tx_used=0;
    a->screen=ProvisionSend;return true;
}
/* Record AEAD borné ; hash fichier vérifié avant publication */
static FI_CODE_SECTION(".fi_comp_transfer") bool export_next(ProvisionCdc* c){
    if(!c->export_left||(!c->export_file&&!c->inventory))return false;
    _Alignas(4) uint8_t plain[FI_EXPORT_CHUNK],nonce[12]={0},aad[43];uint8_t extra;
    size_t n=c->export_left>FI_EXPORT_CHUNK?FI_EXPORT_CHUNK:c->export_left;
    uint32_t seq=(uint32_t)++c->export_seq;for(unsigned i=0;i<4;i++)nonce[8+i]=(uint8_t)(seq>>(24-8*i));
    memcpy(aad,c->export_header,39);memcpy(aad+39,nonce+8,4);
    bool ok;
    if(c->inventory){memcpy(plain,c->inventory+c->export_offer.size-c->export_left,n);ok=true;}
    else ok=storage_file_read(c->export_file,plain,n)==n&&storage_file_get_error(c->export_file)==FSE_OK;
    if(ok&&c->export_file&&n==c->export_left){ok=storage_file_read(c->export_file,&extra,1)==0&&storage_file_get_error(c->export_file)==FSE_OK&&storage_file_size(c->export_file)==c->export_offer.size;
        if(!storage_file_close(c->export_file))ok=false;
        storage_file_free(c->export_file);c->export_file=NULL;}
    if(ok)ok=furi_hal_crypto_gcm_encrypt_and_tag(c->export_key,nonce,aad,sizeof aad,plain,c->frame,n,c->frame+n)==FuriHalCryptoGCMStateOk;
    fi_wipe(plain,sizeof plain);fi_wipe(aad,sizeof aad);fi_wipe(nonce,sizeof nonce);
    if(ok){c->export_left-=n;c->export_frame=n+16;c->tx_used=0;}return ok;
}
/* Pair vu une fois ; jamais accepter nouvelle génération de connexion */
static FI_CODE_SECTION(".fi_comp_transfer") bool provision_peer(App* a,ProvisionCdc* c){
    if(!c->ble)return a->weave.weave_usb_connected(c);
    WeaveBleState state={0};
    return a->weave.weave_ble_state(c,&state)==WeaveBleOk&&state.connected&&state.connection&&state.connection==c->generation;
}
/* Offre FIU1 ; approbation locale = staging seul, pas de modif identités */
#define FI_UPLOAD_HEADER 87u
static FI_CODE_SECTION(".fi_comp_transfer") void upload_start(App* a,uint8_t kind,bool ble){
    if(ble)provision_ble_start(a);else provision_cdc_start(a);
    if(a->screen==ProvisionWait&&a->provision_cdc&&!a->provision_cdc->closing){a->provision_cdc->upload_kind=kind;a->provision_cdc->upload_phase=1;}
    else if(a->screen==Notice)a->return_to=Settings;
}
static FI_CODE_SECTION(".fi_comp_transfer") bool upload_accept(App* a,ProvisionCdc* c,const uint8_t* p,size_t n){
    static const uint8_t req[]="FlipIAM upload request v1",dom[]="FlipIAM upload session v1";
    uint8_t key[32]={0},session[32]={0},tag[32]={0};
    size_t size=n==FI_UPLOAD_HEADER?((size_t)p[5]<<8)|p[6]:0;
    bool ok=n==FI_UPLOAD_HEADER&&!memcmp(p,"FIU1",4)&&p[4]==c->upload_kind&&export_size_ok(c->upload_kind,size)&&
        fi_hmac(FI_SHA256,a->provision_key,16,req,sizeof req-1,key)&&fi_hmac(FI_SHA256,key,32,p,55,tag)&&fi_equal(tag,p+55,32)&&
        fi_hmac(FI_SHA256,a->provision_key,16,dom,sizeof dom-1,key)&&fi_hmac(FI_SHA256,key,32,p,n,session)&&
        export_subkey(session,"data",c->export_key)&&export_subkey(session,"ready",key)&&fi_hmac(FI_SHA256,key,32,p,55,c->upload_ready)&&
        export_subkey(session,"staged",key)&&fi_hmac(FI_SHA256,key,32,p,55,c->export_ack);
    if(ok){memcpy(c->upload_header,p,55);c->export_left=size;c->export_seq=0;}
    fi_wipe(key,sizeof key);fi_wipe(session,sizeof session);fi_wipe(tag,sizeof tag);return ok;
}
static FI_CODE_SECTION(".fi_comp_transfer") bool upload_commit(App* a,ProvisionCdc* c){
    if(!provision_live(a)||!provision_peer(a,c))return false;
    char id[17]={0};uint8_t random[8];furi_hal_random_fill_buf(random,sizeof random);
    for(unsigned i=0;i<8;i++)snprintf(id+2*i,3,"%02x",(unsigned)random[i]);
    fi_wipe(random,sizeof random);
    snprintf(c->upload_path,sizeof c->upload_path,FI_UPLOAD_TEMP_FMT,a->active.id);
    FS_Error stale=storage_common_stat(a->storage,c->upload_path,NULL);
    if(stale!=FSE_NOT_EXIST&&(stale!=FSE_OK||storage_common_remove(a->storage,c->upload_path)!=FSE_OK))return false;
    if(c->upload_kind==FiExportBackup){
        char ids[FI_MAX_BACKUPS][FI_ID];size_t count=0;
        if(!fi_backup_list(a->storage,ids,FI_MAX_BACKUPS,&count)||count>=FI_MAX_BACKUPS)return false;
        snprintf(c->upload_target,sizeof c->upload_target,FI_BACKUPS "/%.16s.fiam",id);
    }else snprintf(c->upload_target,sizeof c->upload_target,FI_CERT_PENDING_FMT,a->active.id);
    if(storage_common_stat(a->storage,c->upload_target,NULL)!=FSE_NOT_EXIST)return false;
    File* f=storage_file_alloc(a->storage);if(!f)return false;
    if(!storage_file_open(f,c->upload_path,FSAM_WRITE,FSOM_CREATE_NEW)){storage_file_free(f);return false;}
    c->export_file=f;c->upload_owned=true;c->upload_phase=2;c->used=0;c->tx_used=0;a->screen=ProvisionSend;return true;
}
static FI_CODE_SECTION(".fi_comp_transfer") bool upload_file_matches(App* a,ProvisionCdc* c,const char* path){
    size_t size=((size_t)c->upload_header[5]<<8)|c->upload_header[6];
    uint8_t digest[32]={0},extra=0,magic[4]={0};
    File* f=storage_file_alloc(a->storage);bool opened=f&&storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING);
    bool ok=opened&&storage_file_size(f)==size&&fi_sha256_read(export_hash_read,f,size,digest)&&fi_equal(digest,c->upload_header+23,32)&&storage_file_read(f,&extra,1)==0&&storage_file_get_error(f)==FSE_OK;
    if(opened&&!storage_file_close(f))ok=false;
    if(ok&&c->upload_kind==FiExportBackup){opened=storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING);
        ok=opened&&storage_file_read(f,magic,4)==4&&!memcmp(magic,"FIB1",4)&&storage_file_get_error(f)==FSE_OK;
        if(opened&&!storage_file_close(f))ok=false;}
    if(f)storage_file_free(f);
    fi_wipe(digest,sizeof digest);return ok;
}
static FI_CODE_SECTION(".fi_comp_transfer") bool upload_verify_file(App* a,ProvisionCdc* c){
    File* f=c->export_file;bool ok=f&&storage_file_sync(f);if(f){if(!storage_file_close(f))ok=false;storage_file_free(f);c->export_file=NULL;}
    if(!ok||!upload_file_matches(a,c,c->upload_path)||!provision_live(a)||!provision_peer(a,c)||storage_common_stat(a->storage,c->upload_target,NULL)!=FSE_NOT_EXIST)return false;
    if(storage_common_rename(a->storage,c->upload_path,c->upload_target)!=FSE_OK)return false;
    c->upload_owned=false;
    if(!upload_file_matches(a,c,c->upload_target)){(void)storage_common_remove(a->storage,c->upload_target);return false;}
    c->upload_published=true;c->upload_phase=4;c->tx_used=0;c->used=0;fi_wipe(c->export_key,sizeof c->export_key);return true;
}
static FI_CODE_SECTION(".fi_comp_transfer") bool upload_record(App* a,ProvisionCdc* c){
    size_t n=c->export_left>FI_EXPORT_CHUNK?FI_EXPORT_CHUNK:c->export_left;
    _Alignas(4) uint8_t plain[FI_EXPORT_CHUNK],nonce[12]={0},aad[59];
    uint32_t seq=(uint32_t)++c->export_seq;for(unsigned i=0;i<4;i++)nonce[8+i]=(uint8_t)(seq>>(24-8*i));
    memcpy(aad,c->upload_header,55);memcpy(aad+55,nonce+8,4);
    bool ok=n&&c->used==n+16&&furi_hal_crypto_gcm_decrypt_and_verify(c->export_key,nonce,aad,sizeof aad,c->frame,plain,n,c->frame+n)==FuriHalCryptoGCMStateOk&&storage_file_write(c->export_file,plain,n)==n&&storage_file_get_error(c->export_file)==FSE_OK;
    fi_wipe(plain,sizeof plain);fi_wipe(c->frame,sizeof c->frame);fi_wipe(aad,sizeof aad);c->used=0;
    if(!ok)return false;
    c->export_left-=n;return c->export_left||upload_verify_file(a,c);
}
static FI_NOINLINE FI_CODE_SECTION(".fi_comp_transfer") void upload_poll(App* a,ProvisionCdc* c,const uint8_t* chunk,size_t n){
    bool ok=true;
    if(c->upload_phase==1){
        if(a->screen!=ProvisionWait){if(n)provision_finish(a,"Upload rejected");return;}
        if(n>FI_UPLOAD_HEADER+2-c->used)ok=false;
        else {memcpy(c->frame+c->used,chunk,n);c->used+=n;
            if(c->used>=2&&(c->frame[0]!=0||c->frame[1]!=FI_UPLOAD_HEADER))ok=false;
            if(ok&&c->used==FI_UPLOAD_HEADER+2){ok=upload_accept(a,c,c->frame+2,FI_UPLOAD_HEADER);fi_wipe(c->frame,sizeof c->frame);fi_wipe(a->provision_key,sizeof a->provision_key);
                if(ok){a->screen=ProvisionApprove;a->provision_review=now();__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}}}
    }else if(c->upload_phase==3){
        while(ok&&n&&c->upload_phase==3){size_t need=(c->export_left>FI_EXPORT_CHUNK?FI_EXPORT_CHUNK:c->export_left)+16-c->used;
            size_t take=n<need?n:need;memcpy(c->frame+c->used,chunk,take);c->used+=take;chunk+=take;n-=take;
            if(take==need){if(n&&c->export_left<=FI_EXPORT_CHUNK){ok=false;break;}ok=upload_record(a,c);}}
        if(n)ok=false;
    }else if(c->upload_phase==4&&c->tx_used==36){
        uint8_t ack[36];memcpy(ack,"FIU3",4);memcpy(ack+4,c->export_ack,32);
        ok=n<=36-c->ack_used&&fi_equal(chunk,ack+c->ack_used,n);if(ok)c->ack_used+=n;fi_wipe(ack,sizeof ack);
        if(ok&&c->ack_used==36){provision_finish(a,"Upload confirmed");return;}
    }else if(n)ok=false;
    if(!ok){provision_finish(a,"Upload rejected");return;}
    if((c->upload_phase==2||c->upload_phase==4)&&c->tx_used<36){
        if(!provision_live(a)||!provision_peer(a,c)){provision_finish(a,"Upload incomplete");return;}
        uint8_t response[36];memcpy(response,c->upload_phase==2?"FIU2":"FIU3",4);memcpy(response+4,c->upload_phase==2?c->upload_ready:c->export_ack,32);
        size_t part=36-c->tx_used;if(c->ble&&part>WEAVE_BLE_PACKET_MAX)part=WEAVE_BLE_PACKET_MAX;
        bool accepted,busy;
        if(c->ble){WeaveBleResult r=a->weave.weave_ble_update(c,c->generation,1,response+c->tx_used,part);accepted=r==WeaveBleOk;busy=r==WeaveBleBusy;}
        else {WeaveUsbResult r=a->weave.weave_usb_transmit(c,WeaveUsbChannelCdc,response+c->tx_used,part);accepted=r==WeaveUsbOk;busy=r==WeaveUsbBusy;}
        fi_wipe(response,sizeof response);
        if(accepted){c->tx_used+=part;if(c->tx_used==36&&c->upload_phase==2)c->upload_phase=3;}
        else if(!busy)provision_finish(a,"Upload incomplete");
    }
}
static FI_CODE_SECTION(".fi_comp_poll") bool provision_decode(const uint8_t secret[16],const uint8_t* packet,size_t n,FiEntry* entry){
    uint8_t key[32]={0};char uri[FI_OATH_URI_INPUT_MAX+1]={0};
    fi_wipe(entry,sizeof *entry);
    bool ok=n>FI_PROVISION_OVERHEAD&&n<=FI_PROVISION_OVERHEAD+FI_OATH_URI_INPUT_MAX;
    bool v2=ok&&!memcmp(packet,"FIP2",4);
    ok=ok&&(v2||!memcmp(packet,"FIP1",4));
    size_t len=ok?n-FI_PROVISION_OVERHEAD:0;
    if(ok)ok=fi_hmac(FI_SHA256,secret,16,v2?provision_domain_v2:provision_domain,v2?sizeof provision_domain_v2-1:sizeof provision_domain-1,key)&&
        furi_hal_crypto_gcm_decrypt_and_verify(key,packet+4,packet,4,packet+16,(uint8_t*)uri,len,packet+16+len)==FuriHalCryptoGCMStateOk&&
        !memchr(uri,0,len)&&fi_oath_uri(uri,entry);
    fi_wipe(key,sizeof key);fi_wipe(uri,sizeof uri);if(!ok)fi_wipe(entry,sizeof *entry);return ok;
}
/* Reçu engage le chiffré auth exact ; garder MAC reçu 1 usage pendant revue */
static FI_CODE_SECTION(".fi_comp_poll") bool provision_receipt_mac(const uint8_t secret[16],const uint8_t* packet,size_t n,uint8_t out[32]){
    uint8_t key[32]={0};
    bool ok=fi_hmac(FI_SHA256,secret,16,receipt_domain,sizeof receipt_domain-1,key)&&
        fi_hmac(FI_SHA256,key,sizeof key,packet,n,out);
    fi_wipe(key,sizeof key);if(!ok)fi_wipe(out,32);return ok;
}
static FI_CODE_SECTION(".fi_comp_poll") bool provision_publish(App* a){
    uint8_t receipt[36];memcpy(receipt,"FIC2",4);memcpy(receipt+4,a->provision_receipt,32);
    File* f=storage_file_alloc(a->storage);if(!f){fi_wipe(receipt,sizeof receipt);return false;}
    bool opened=storage_file_open(f,FI_PROVISION_RECEIPT,FSAM_WRITE,FSOM_CREATE_NEW);
    bool ok=opened&&storage_file_write(f,receipt,sizeof receipt)==sizeof receipt&&storage_file_sync(f);
    if(opened&&!storage_file_close(f))ok=false;
    if(ok){uint8_t check[36]={0};
        bool read=storage_file_open(f,FI_PROVISION_RECEIPT,FSAM_READ,FSOM_OPEN_EXISTING);
        ok=read&&storage_file_size(f)==sizeof check&&storage_file_read(f,check,sizeof check)==sizeof check&&fi_equal(check,receipt,sizeof check);
        if(read&&!storage_file_close(f))ok=false;
        fi_wipe(check,sizeof check);
    }
    storage_file_free(f);fi_wipe(receipt,sizeof receipt);return ok;
}
static FI_CODE_SECTION(".fi_comp_poll") void provision_commit(App* a){
    if(!a->provision_v2){provision_clear(a);return;} /* Appelé seulement pour FIP2 */
    if(a->provision_cdc&&!provision_peer(a,a->provision_cdc)){provision_finish(a,"Transport disconnected");return;}
    char id[FI_ID]={0};FiEntry check={0};
    bool ok=a->nr<FI_MAX_ENTRIES&&fi_entry_write(a->storage,a->active.id,id,a->master,&a->entry)&&
        fi_entry_read(a->storage,a->active.id,id,a->master,&check);
    /* Ledger HOTP auth peut relever le compteur importé */
    if(ok&&a->entry.kind==FI_HOTP&&check.counter>=a->entry.counter)check.counter=a->entry.counter;
    ok=ok&&fi_equal(&check,&a->entry,sizeof check)&&load_entries(a);
    fi_wipe(&check,sizeof check);
    if(a->provision_cdc&&ok){
        fi_wipe(&a->entry,sizeof a->entry);hide_value(a);a->selection=0;
        a->screen=ProvisionSend;return;
    }
    bool receipt=ok&&!a->provision_cdc&&provision_publish(a);
    provision_clear(a);hide_value(a);a->selection=0;
    if(receipt)a->screen=Entries;
    else notify(a,ok?"Imported; receipt failed":"Import uncertain; check entries",ok?Entries:Dash);
}
static FI_CODE_SECTION(".fi_comp_poll") void provision_read(App* a){
    uint8_t packet[FI_PROVISION_OVERHEAD+FI_OATH_URI_INPUT_MAX]={0};size_t n=0;bool ok=false;
    if(provision_live(a)){
        File* f=storage_file_alloc(a->storage);
        if(f){if(storage_file_open(f,FI_PROVISION_PATH,FSAM_READ,FSOM_OPEN_EXISTING)){
            uint64_t size=storage_file_size(f);
            if(size>FI_PROVISION_OVERHEAD&&size<=sizeof packet){n=(size_t)size;uint8_t extra;ok=storage_file_read(f,packet,n)==n&&storage_file_read(f,&extra,1)==0&&storage_file_size(f)==size;}
            if(!storage_file_close(f))ok=false;
        }storage_file_free(f);}
    }
    ok=ok&&provision_decode(a->provision_key,packet,n,&a->entry);
    a->provision_v2=ok&&!memcmp(packet,"FIP2",4);
    if(a->provision_v2)ok=storage_common_stat(a->storage,FI_PROVISION_RECEIPT,NULL)==FSE_NOT_EXIST&&
        provision_receipt_mac(a->provision_key,packet,n,a->provision_receipt);
    fi_wipe(packet,sizeof packet);fi_wipe(a->provision_key,sizeof a->provision_key);
    if(!ok||!provision_live(a)){provision_finish(a,"QR package rejected");return;}
    /* Ne pas dépendre d'une suppression réussie pour bloquer le replay */
    (void)storage_common_remove(a->storage,FI_PROVISION_PATH);
    a->provision_review=now();a->screen=ProvisionApprove;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
}
/* Wire uint16 BE + 1 FIP2 ou FIX1 ; FIC2/FIX3 = livraison seule, jamais autorisation */
static FI_NOINLINE FI_CODE_SECTION(".fi_comp_poll") void provision_cdc_poll(App* a){
    ProvisionCdc* c=a->provision_cdc;if(!c)return;
    if(c->closing){provision_cdc_close(a);return;}
    if(!provision_live(a)){provision_finish(a,a->screen==ProvisionSend?"Imported; receipt uncertain":"QR session expired");return;}
    bool connected;
    if(c->ble){
        WeaveBleState state={0};
        if(a->weave.weave_ble_state(c,&state)!=WeaveBleOk||
           (state.connected&&(!state.connection||(c->connected&&state.connection!=c->generation)))){
            provision_finish(a,a->screen==ProvisionSend?"Imported; receipt uncertain":"BLE session changed");return;
        }
        connected=state.connected;if(connected&&!c->connected)c->generation=state.connection;
    }else connected=a->weave.weave_usb_connected(c);
    if(!connected){if(c->connected)provision_finish(a,a->screen==ProvisionSend?"Imported; receipt uncertain":"Transport disconnected");return;}
    c->connected=true;
    uint8_t chunk[WEAVE_USB_CDC_PACKET_SIZE]={0};size_t n=0;
    bool ok;
    if(c->ble){uint8_t ch=0xff;
        WeaveBleResult r=a->weave.weave_ble_receive(c,c->generation,&ch,chunk,WEAVE_BLE_PACKET_MAX,&n);
        ok=(r==WeaveBleNoData&&n==0)||(r==WeaveBleOk&&ch==0&&n>0&&n<=WEAVE_BLE_PACKET_MAX);
    }else {WeaveUsbResult r=a->weave.weave_usb_receive(c,WeaveUsbChannelCdc,chunk,sizeof chunk,&n);
        ok=(r==WeaveUsbNoData&&n==0)||(r==WeaveUsbOk&&n>0&&n<=sizeof chunk);}
    ok=ok&&provision_peer(a,c);
    if(c->upload_kind){if(ok)upload_poll(a,c,chunk,n);else provision_finish(a,"Upload rejected");fi_wipe(chunk,sizeof chunk);return;}
    bool complete=false;
    if(ok&&n){
        if(a->screen==ProvisionWait){
            if(n>sizeof c->frame-c->used)ok=false;
            else {memcpy(c->frame+c->used,chunk,n);c->used+=n;
                if(c->used>=2){c->expected=2u+((size_t)c->frame[0]<<8)+c->frame[1];
                    ok=(c->export_offer.kind?c->expected==2u+FI_EXPORT_REQUEST:c->expected>34u&&c->expected<=sizeof c->frame)&&c->used<=c->expected;
                    complete=ok&&c->used==c->expected;}}
        }else if(a->screen==ProvisionSend&&c->sent){
            uint8_t receipt[36];memcpy(receipt,c->export_offer.kind?"FIX3":"FIC2",4);memcpy(receipt+4,c->export_offer.kind?c->export_ack:a->provision_receipt,32);
            ok=n<=sizeof receipt-c->ack_used&&fi_equal(chunk,receipt+c->ack_used,n);
            if(ok)c->ack_used+=n;
            fi_wipe(receipt,sizeof receipt);
            if(ok&&c->ack_used==36){fi_wipe(chunk,sizeof chunk);provision_finish(a,c->export_offer.kind?"Export confirmed":"Import confirmed");return;}
        }else ok=false;
    }
    fi_wipe(chunk,sizeof chunk);
    if(!ok){provision_finish(a,a->screen==ProvisionSend?"Imported; receipt uncertain":"Transport package rejected");return;}
    if(complete){
        size_t len=c->expected-2;const uint8_t* packet=c->frame+2;
        ok=c->export_offer.kind?export_request_accept(a,c,packet,len):(!memcmp(packet,"FIP2",4)&&provision_decode(a->provision_key,packet,len,&a->entry)&&
            provision_receipt_mac(a->provision_key,packet,len,a->provision_receipt));
        fi_wipe(c->frame,sizeof c->frame);fi_wipe(a->provision_key,sizeof a->provision_key);
        if(!ok||!provision_live(a)||!provision_peer(a,c)){provision_finish(a,"Transport package rejected");return;}
        a->provision_v2=true;a->provision_review=now();a->screen=ProvisionApprove;
        __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
    }
    if(a->screen==ProvisionSend&&!c->sent&&c->export_offer.kind){
        if(c->tx_used==c->export_frame){if(!c->export_left){c->sent=true;fi_wipe(c->frame,sizeof c->frame);fi_wipe(c->export_key,sizeof c->export_key);return;}
            if(!export_next(c)){provision_finish(a,"Export read failed");return;}}
        if(!provision_live(a)||!provision_peer(a,c)){provision_finish(a,"Export incomplete");return;}
        size_t part=c->export_frame-c->tx_used,limit=c->ble?WEAVE_BLE_PACKET_MAX:WEAVE_USB_CDC_PACKET_SIZE;
        if(part>limit)part=limit;
        bool accepted,busy;
        if(c->ble){WeaveBleResult r=a->weave.weave_ble_update(c,c->generation,1,c->frame+c->tx_used,part);accepted=r==WeaveBleOk;busy=r==WeaveBleBusy;}
        else {WeaveUsbResult r=a->weave.weave_usb_transmit(c,WeaveUsbChannelCdc,c->frame+c->tx_used,part);accepted=r==WeaveUsbOk;busy=r==WeaveUsbBusy;}
        if(accepted){c->tx_used+=part;if(c->tx_used==c->export_frame&&!c->export_left){c->sent=true;fi_wipe(c->frame,sizeof c->frame);fi_wipe(c->export_key,sizeof c->export_key);}}
        else if(!busy)provision_finish(a,"Export incomplete");
        return;
    }
    if(a->screen==ProvisionSend&&!c->sent){
        uint8_t receipt[36];memcpy(receipt,"FIC2",4);memcpy(receipt+4,a->provision_receipt,32);
        if(!provision_live(a)||!provision_peer(a,c)){fi_wipe(receipt,sizeof receipt);provision_finish(a,"Imported; receipt uncertain");return;}
        bool accepted,busy;
        size_t part=sizeof receipt-c->tx_used;
        if(c->ble){if(part>WEAVE_BLE_PACKET_MAX)part=WEAVE_BLE_PACKET_MAX;
            WeaveBleResult r=a->weave.weave_ble_update(c,c->generation,1,receipt+c->tx_used,part);
            accepted=r==WeaveBleOk;busy=r==WeaveBleBusy;
        }else {WeaveUsbResult r=a->weave.weave_usb_transmit(c,WeaveUsbChannelCdc,receipt,sizeof receipt);
            accepted=r==WeaveUsbOk;busy=r==WeaveUsbBusy;}
        fi_wipe(receipt,sizeof receipt);
        if(accepted){c->tx_used+=part;c->sent=c->tx_used==36;}
        else if(!busy)provision_finish(a,"Imported; receipt uncertain");
    }
}
