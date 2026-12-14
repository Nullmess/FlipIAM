static const uint32_t time_values[]= {
    30,60,300,900,0
};
static bool unique(App* a,const char* name) {
    bool nonspace=false;
    for(const char* p=name;*p;p++)if(*p!=' ')nonspace=true;
    if(!nonspace)return false;
    for(size_t i=0;i<a->np;i++)if(!strcmp(a->profiles[i].name,name)&&(!a->opened||strcmp(a->active.id,a->profiles[i].id)))return false;
    return *name!=0;
}
static FI_CODE_SECTION(".fi_text") bool decimal(const char* s,uint64_t max,uint64_t* out) {
    uint64_t n=0;
    if(!*s)return false;
    while(*s) {
        unsigned c=(unsigned char)*s++;
        if(c<'0'||c>'9'||(uint64_t)(c-'0')>max||n>(max-(c-'0'))/10)return false;
        n=n*10+c-'0';
    }
    *out=n;
    return true;
}
static FI_NOINLINE FI_CODE_SECTION(".fi_text") void on_text(App* a) {
    if(!a->editing)return;
    a->editing=false;
    touch(a);
    switch(a->tp) {
        case TProfile:case TRename:if(!unique(a,a->buffer)) {
            notify(a,"Name already exists",a->opened?Settings:Home);
            break;
        }
        if(a->tp==TProfile) {
            snprintf(a->name,sizeof a->name,"%.*s",(int)sizeof a->name-1,a->buffer);
            start_pin(a,Create);
        } else {
            FiMeta m;
            if(fi_meta_read(a->storage,a->active.id,&m)) {
                snprintf(m.name,sizeof m.name,"%.*s",(int)sizeof m.name-1,a->buffer);
                if(fi_meta_write(a->storage,a->active.id,&m)) {
                    strcpy(a->active.name,m.name);
                    reload(a);
                    a->screen=Settings;
                    break;
                }
            }
            notify(a,"Rename failed",Settings);
        }
        break;
        case TUri:
            if(fi_oath_uri(a->buffer,&a->entry))save_entry(a);
            else notify(a,"Invalid OTP URI",Entries);
            break;
        case TEditName:
            snprintf(a->entry.name,sizeof a->entry.name,"%.*s",FI_NAME-1,a->buffer);
            if(vault_active(a))vault_mutation_prompt(a,VaultEdit);else save_entry_as(a,true);break;
        case TEditSecret:
            fi_wipe(a->entry.key,sizeof a->entry.key);
            a->entry.key_len=(uint8_t)strlen(a->buffer);
            memcpy(a->entry.key,a->buffer,a->entry.key_len);
            if(vault_active(a))vault_mutation_prompt(a,VaultEdit);else save_entry_as(a,true);break;
        case TChallenge: {
            uint8_t bytes[64],mac[64];size_t n=0;
            if(fi_hex_decode(a->buffer,bytes,sizeof bytes,&n)&&fi_hmac(FI_SHA1,a->entry.key,a->entry.key_len,bytes,n,mac)) {
                for(unsigned i=0;i<20;i++)snprintf(a->response+2*i,3,"%02x",mac[i]);
                a->has_code=true;a->value_page=0;a->screen=Entry;
            } else {hide_value(a);notify(a,"Invalid hex challenge",Entry);}
            fi_wipe(bytes,sizeof bytes);fi_wipe(mac,sizeof mac);break;
        }
        case TPkiName:
            snprintf(a->entry.name,sizeof a->entry.name,"%.*s",FI_NAME-1,a->buffer);start_pin(a,PkiCreate);
            if((a->entry.kind==FI_PKI||a->entry.kind==FI_PIV||a->entry.kind==FI_OPENPGP)&&(!a->entry.reserved[0]||!fi_keystore_derive_role(a->entry.kind,a->entry.alg))&&a->weave.keystore&&a->screen==Pin)notify(a,"Generate Weave key?\nNon-exportable",Pin);
            break;
        case TEntry:snprintf(a->entry.name,sizeof a->entry.name,"%.*s",(int)sizeof a->entry.name-1,a->buffer);
        if(a->entry.kind==FI_YUBICO){text_start(a,TSecret,"AES-128 key (hex)",NULL,33);return;}
        text_start(a,TSecret,secret_kind(a->entry.kind)?"Secret value":a->entry.kind==FI_CHALLENGE?"20-byte hex key":"Base32 secret",NULL,secret_kind(a->entry.kind)?97:a->entry.kind==FI_CHALLENGE?41:161);
        return;
        case TSecret:if(secret_kind(a->entry.kind)) {
            a->entry.key_len=strlen(a->buffer);
            memcpy(a->entry.key,a->buffer,a->entry.key_len);
            if(vault_test_available(a))vault_mutation_prompt(a,VaultCreate);
            else if(fi_weave_vault_available(&a->weave)){fi_wipe(&a->entry,sizeof a->entry);notify(a,"Stop other transports\nfor Weave Vault",Entries);}
            else save_entry(a);
        } else if(a->entry.kind==FI_YUBICO){
            size_t n=0;
            if(!fi_hex_decode(a->buffer,a->entry.key,16,&n)||n!=16)notify(a,"Need 16-byte hex key",Entries);
            else {text_start(a,TYubiPrivate,"Private ID (hex)",NULL,13);return;}
        } else if(a->entry.kind==FI_CHALLENGE){
            size_t n=0;
            if(!fi_hex_decode(a->buffer,a->entry.key,sizeof a->entry.key,&n)||n!=20)notify(a,"Need 20-byte hex key",Entries);
            else {a->entry.key_len=20;save_entry(a);}
        } else {
            size_t n=0;
            if(!fi_base32(a->buffer,a->entry.key,sizeof a->entry.key,&n)) {
                notify(a,"Invalid Base32",Entries);
                break;
            }
            a->entry.key_len=n;
            a->selection=0;
            a->screen=OathSetup;
        }
        break;
        case TYubiPrivate: {
            size_t n=0;
            if(!fi_hex_decode(a->buffer,a->entry.key+16,6,&n)||n!=6)notify(a,"Need 6-byte private ID",Entries);
            else {text_start(a,TYubiPublic,"Public ID (hex)",NULL,33);return;}
            break;
        }
        case TYubiPublic: {
            size_t n=0;
            if(!fi_hex_decode(a->buffer,a->entry.key+22,16,&n)||!n)notify(a,"Need 1-16 byte public ID",Entries);
            else {a->entry.key_len=(uint8_t)(22+n);text_start(a,TYubiCounter,"Last session counter","0",6);return;}
            break;
        }
        case TYubiCounter: {
            uint64_t n=0;
            if(!decimal(a->buffer,FI_YUBICO_SESSION_MAX-1u,&n))notify(a,"Invalid session counter",Entries);
            else {a->entry.counter=n;save_entry(a);}
            break;
        }
        case TClockCorrection:case TOffset:case TOathOffset: /* Éditeurs de texte obsolètes */
            notify(a,"Use Time settings",a->tp==TClockCorrection?Settings:a->tp==TOffset?OathSetup:Entry);break;
        case TOathPeriod: {
            uint64_t n;
            if(!decimal(a->buffer,86400,&n)||!n){notify(a,"Invalid period",Entry);break;}
            a->entry.period=(uint32_t)n;save_entry_as(a,true);break;
        }
        case TPeriod:case TCounter: {
            uint64_t n;
            if(!decimal(a->buffer,a->tp==TPeriod?86400:UINT64_MAX-1,&n)||(a->tp==TPeriod&&!n)) {
                notify(a,"Invalid number",OathSetup);
                break;
            }
            if(a->tp==TPeriod)a->entry.period=(uint32_t)n;
            else a->entry.counter=n;
            a->screen=OathSetup;
            a->selection=a->entry.kind==FI_TOTP?2u:1u;
            break;
        }
    }
    fi_wipe(a->buffer,sizeof a->buffer);
}
static FiUiDeferred menu_action(App* a){
    switch(a->screen){
        case Settings:if(a->selection==0)start_pin(a,Rename);
        else if(a->selection==1)start_pin(a,Change);
        else if(a->selection==2) {
            a->screen=AutoLock;
            a->selection=0;
        } else if(a->selection==3){if(fi_vault_native_any(a->storage,a->active.id))notify(a,"Disable Weave Vault\nfor all native entries",Settings);else if(fi_keystore_any(a->storage,a->active.id))notify(a,"Delete Weave keys first",Settings);else start_pin(a,Remove);}
        else if(a->selection==4) {
            hardware_snapshot(a);
            if(!a->weave.recognized)notify(a,"Native backend\nStandard firmware",Settings);
            else if(!a->weave.version_ok)notify(a,"Native backend\nWeave 1.0.2+ required",Settings);
            else if(a->weave.kdf_mode==FiKdfWeave)notify(a,a->weave.oath?"KDF: Weave v4\nOATH: Weave":"KDF: Weave v4\nOATH: Native",Settings);
            else if(a->weave.kdf_mode==FiKdfPending)notify(a,"KDF: self-test pending",Settings);
            else notify(a,a->weave.oath?"KDF: Native\nOATH: Weave":"KDF: Native\nOATH: Native",Settings);
        } else if(a->selection==5){start_pin(a,Export);if(a->screen==Pin){
            if(!load_entries(a)){notify(a,"Storage unavailable",Settings);break;}
            for(size_t i=0;i<a->nr;i++)if(!fi_entry_portable(a->refs[i].kind)){notify(a,"Private keys excluded\nfrom backups",Pin);break;}
        }}
        else if(a->selection==6){
            if(a->card&&!card_stop(a))notify(a,"USB release failed",Settings);
            else start_pin(a,Restore);
        }
        else if(a->selection==8){
            if((a->card&&!card_stop(a))||((a->hid||a->ble||a->nfc)&&!hid_stop(a)))notify(a,"Transport busy",Settings);
            else start_pin(a,KeystoreCheck);
        } else if(a->selection>=9&&a->selection<=12){
            if(a->hid||a->nfc||a->ble||a->card||a->usb_keyboard.leased)notify(a,"Stop active listeners",Settings);
            else start_pin(a,CompanionReceive);
        }
        else if(a->selection==13){if(a->hid||a->ble||a->nfc||a->card||a->usb_keyboard.leased)notify(a,"Stop active listeners",Settings);else start_pin(a,PublicInventory);}
        else if(a->selection==14)start_pin(a,DiscardUpload);
        else if(a->selection==15){
            fi_clock_editor_open(a,Settings);
        }else if(a->selection==16){
            uint32_t rtc=furi_hal_rtc_get_timestamp();int64_t utc=(int64_t)rtc+a->clock_correction;
            if(a->clock_correction < -FI_TOTP_OFFSET_MAX||a->clock_correction>FI_TOTP_OFFSET_MAX||rtc<1577836800u||utc<1577836800LL||utc>UINT32_MAX){notify(a,"Check RTC / UTC config",Settings);break;}
            if(!clock_otp_selftest(a)){notify(a,"TOTP self-test FAILED",Settings);break;}
            unsigned r=rtc%86400u,u=(uint32_t)utc%86400u;char note[45];
            snprintf(note,sizeof note,"RTC %02u:%02u:%02u\nUTC %02u:%02u:%02u / OK",r/3600,r/60%60,r%60,u/3600,u/60%60,u%60);
            notify(a,note,Settings);
        }else lock(a);
        break;
        case Backups:
            if(a->selection<a->nb){
                memcpy(a->backup,a->backups[a->selection],FI_ID);
                a->screen=RestoreMode;a->selection=0;
            }
            break;
        case RestoreMode:
            a->restore_mode=a->selection?FI_RESTORE_REPLACE:FI_RESTORE_MERGE;
            if(a->restore_mode==FI_RESTORE_REPLACE){a->screen=RestoreConfirm;break;}
            start_pin(a,RestoreSource);
            if(a->screen==Pin){backups_release(a);notify(a,"HOTP counters kept\nwhen keys match",Pin);}
            break;
        case RestoreConfirm:
            start_pin(a,RestoreSource);
            if(a->screen==Pin){backups_release(a);notify(a,"Old backups can\nrestore deleted data",Pin);}
            break;
        case AutoLock: {
            FiMeta m;
            if(fi_meta_read(a->storage,a->active.id,&m)) {
                m.auto_lock=time_values[a->selection];
                if(fi_meta_write(a->storage,a->active.id,&m)) {
                    a->auto_lock=m.auto_lock;
                    a->screen=Settings;
                    a->selection=2;
                    break;
                }
            }
            notify(a,"Save failed",Settings);
            break;
        }
        case AddKind:
        if(a->category==3){a->entry.kind=FI_PIV;a->entry.alg=(uint8_t)a->selection;a->entry.reserved[0]=0;if((a->entry.alg==FI_PIV_9D?fi_piv_rsa_decrypt_available(&a->weave):fi_pki_rsa_available(&a->weave))){a->screen=Algorithm;a->selection=0;}else text_start(a,TPkiName,"Common name (CN)",NULL,FI_NAME);break;}
        if(a->category==4){a->entry.kind=FI_OPENPGP;a->entry.alg=(uint8_t)a->selection;if(a->entry.alg==FI_PGP_DEC?fi_piv_rsa_decrypt_available(&a->weave):(fi_pgp_ed_available(&a->weave)||fi_pki_rsa_available(&a->weave))){a->screen=Algorithm;a->selection=0;}else text_start(a,TPkiName,"Key name",NULL,FI_NAME);break;}
        if(a->category==1&&a->selection>=4){
            return a->selection==4&&provision_cdc_available(a)?FiUiCdc:FiUiBle;
        }
        if(a->category==1&&a->selection==3)return FiUiQr;
        if(a->category==1&&a->selection==2){text_start(a,TUri,"otpauth URI",NULL,sizeof a->buffer);break;}
        a->entry.kind=a->category==2?(a->selection==2?FI_YUBICO:a->selection?FI_CHALLENGE:FI_STATIC):(a->selection?FI_HOTP:FI_TOTP);
        a->entry.alg=FI_SHA1;
        a->entry.period=30;
        a->entry.digits=6;
        a->entry.counter=0;
        text_start(a,TEntry,"Account name",NULL,FI_NAME);
        break;
        case OathSetup:
        if(!oath_kind(a->entry.kind)||!a->entry.key_len){notify(a,"Invalid OTP draft",Entries);break;}
        if(a->selection==(a->entry.kind==FI_TOTP?4u:2u))save_entry(a);
        else if(a->entry.kind==FI_TOTP&&a->selection==0){a->screen=Algorithm;a->selection=a->entry.alg-1;}
        else if(a->selection==(a->entry.kind==FI_TOTP?1u:0u)){a->screen=Digits;a->selection=a->entry.digits-6;}
        else if(a->entry.kind==FI_TOTP&&a->selection==2){char value[12];snprintf(value,sizeof value,"%lu",(unsigned long)a->entry.period);text_start(a,TPeriod,"Period (seconds)",value,7);}
        else if(a->entry.kind==FI_TOTP&&a->selection==3)fi_clock_editor_open(a,OathSetup);
        else if(a->entry.kind==FI_HOTP&&a->selection==1){char value[21];snprintf(value,sizeof value,"%llu",(unsigned long long)a->entry.counter);text_start(a,TCounter,"Initial counter",value,21);}
        break;
        case Algorithm:if(a->entry.kind==FI_PKI||a->entry.kind==FI_PIV){a->entry.reserved[0]=a->selection==1?FI_RSA_2048:a->selection==2?FI_RSA_3072:0;text_start(a,TPkiName,"Common name (CN)",NULL,FI_NAME);break;}
        if(a->entry.kind==FI_OPENPGP){unsigned sel=a->selection;bool ed=a->entry.alg!=FI_PGP_DEC&&fi_pgp_ed_available(&a->weave);a->entry.reserved[0]=!sel?0:ed&&sel==1?FI_PGP_ED25519:sel==(ed?2u:1u)?FI_RSA_2048:FI_RSA_3072;text_start(a,TPkiName,"Key name",NULL,FI_NAME);break;}
        if(a->entry.kind==FI_TOTP&&a->selection<3){a->entry.alg=a->selection+1;a->screen=OathSetup;a->selection=0;}
        break;
        case Digits:if(oath_kind(a->entry.kind)&&a->selection<3){a->entry.digits=a->selection+6;a->screen=OathSetup;a->selection=a->entry.kind==FI_TOTP?1u:0u;}
        break;
        case OtpAlgorithm:if(a->entry.kind==FI_TOTP&&a->selection<3){a->entry.alg=a->selection+1;save_entry_as(a,true);}break;
        case OtpDigits:if(oath_kind(a->entry.kind)&&a->selection<3){a->entry.digits=a->selection+6;save_entry_as(a,true);}break;
        case EntryMenu:
        if(oath_kind(a->entry.kind)){
            unsigned sel=a->selection;
            if(sel==0)text_start(a,TEditName,"Entry name",a->entry.name,FI_NAME);
            else if(sel==1)start_pin(a,RemoveEntry);
            else if(sel==2){a->screen=OtpDigits;a->selection=a->entry.digits-6;}
            else if(a->entry.kind==FI_TOTP&&sel==3){a->screen=OtpAlgorithm;a->selection=a->entry.alg-1;}
            else if(a->entry.kind==FI_TOTP&&sel==4){char period[12];snprintf(period,sizeof period,"%lu",(unsigned long)a->entry.period);text_start(a,TOathPeriod,"Period (seconds)",period,7);}
            else if(a->entry.kind==FI_TOTP&&sel==5)fi_clock_editor_open(a,EntryMenu);
            else if(typing_available(a)&&sel==(a->entry.kind==FI_TOTP?6u:3u))return FiUiKeyboard;
            else a->screen=Entry;
            break;
        }
        if(fi_fido_kind(&a->entry)){
            if(a->selection==0)return FiUiFidoUse;
            if(a->selection==1)text_start(a,TEditName,"Entry name",a->entry.name,FI_NAME);
            else if(a->selection==2){if(fi_keystore_ref(&a->entry)){a->purpose=RemoveEntry;a->screen=ConfirmDelete;}else start_pin(a,RemoveEntry);}
            else a->screen=Entry;
            break;
        }
        if(a->entry.kind==FI_PIV){
            if(a->selection==0)return a->card?FiUiCardStop:FiUiCardStart;
            else if(a->selection==1)start_pin(a,PkiCsr);
            else if(a->selection>=2&&a->selection<=4){if(a->card)notify(a,"Stop CCID first",EntryMenu);else {start_pin(a,a->selection==2?CertImport:a->selection==3?CertExport:CertDelete);if(a->selection==2&&a->screen==Pin)notify(a,"Use staged certificate\nor certificate.der",Pin);}}
            else if(a->selection==5){if(fi_keystore_ref(&a->entry)){a->purpose=RemoveEntry;a->screen=ConfirmDelete;}else start_pin(a,RemoveEntry);}
            else if(a->selection==6&&!a->card){return FiUiCardMulti;}
            else a->screen=Entry;
            break;
        }
        if(a->entry.kind==FI_OPENPGP){
            if(a->selection==0)return a->card?FiUiCardStop:FiUiCardStart;
            else if(a->selection==1){if(fi_keystore_ref(&a->entry)){a->purpose=RemoveEntry;a->screen=ConfirmDelete;}else start_pin(a,RemoveEntry);}
            else if(a->selection==2&&!a->card){return FiUiCardMulti;}
            else if(a->selection==3&&!a->card&&a->entry.alg==FI_PGP_AUTH){return FiUiCardSsh;}
            else a->screen=Entry;
            break;
        }
        if(a->entry.kind==FI_CHALLENGE&&challenge_available(a)){
            if(a->selection==0)return a->card?FiUiCardStop:FiUiCardStart;
            else if(a->selection==1){if(a->card)notify(a,"Stop CCID first",EntryMenu);else text_start(a,TEditName,"Entry name",a->entry.name,FI_NAME);}
            else if(a->selection==2){start_pin(a,RemoveEntry);}
            else a->screen=Entry;
            break;
        }
        if(a->entry.kind==FI_PKI){
            if(a->card){if(a->selection==0)return FiUiPkiStop;else a->screen=Entry;break;}
            if(a->selection==0)start_pin(a,PkiCsr);
            else if(a->selection>=1&&a->selection<=3){start_pin(a,a->selection==1?CertImport:a->selection==2?CertExport:CertDelete);if(a->selection==1&&a->screen==Pin)notify(a,"Use staged certificate\nor certificate.der",Pin);}
            else if(a->selection==4){if(a->entry.reserved[6]==FI_PKI_NATIVE){a->purpose=RemoveEntry;a->screen=ConfirmDelete;}else start_pin(a,RemoveEntry);}
            else if(a->selection==5&&piv_available(a)){return FiUiPkiStart;}
            else a->screen=Entry;
            break;
        }
        if(vault_test_available(a)&&a->selection==3u+(typing_available(a)?1u:0u)){
            hide_value(a);start_pin(a,VaultTest);
            if(a->screen==Pin)notify(a,vault_active(a)?"Disable Weave Vault?\nRestore encrypted local":"Move to Weave Vault?\nRemove local value",Pin);
            break;
        }
        if(secret_kind(a->entry.kind)&&a->selection<3&&vault_active(a)){
            if(!vault_test_available(a)){notify(a,"Weave Vault unavailable\nStop other transports",EntryMenu);break;}
            if(a->selection==2){vault_mutation_prompt(a,VaultDelete);break;}
        }
        if(a->selection==0)text_start(a,TEditName,"Entry name",a->entry.name,FI_NAME);
        else if(secret_kind(a->entry.kind)&&a->selection==1)text_start(a,TEditSecret,"New secret value",NULL,97);
        else if(a->selection==(secret_kind(a->entry.kind)?2u:1u)) {
            if(fi_keystore_ref(&a->entry)){a->purpose=RemoveEntry;a->screen=ConfirmDelete;}else start_pin(a,RemoveEntry);
        } else if(typing_available(a)&&a->selection==(secret_kind(a->entry.kind)?3u:2u)){
            return FiUiKeyboard;
        } else a->screen=Entry;
        break;
        default:break;
    }
    return FiUiNone;
}
