FI_CODE_SECTION(".fi_vault_io") bool fi_vault_escrow_read(Storage* s,const char* p,const char* id,const uint8_t master[32],FiEntry* e){
    fi_wipe(e,sizeof *e);if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!master||!fi_store_legacy_intent(s,p,id,master)||!fi_store_no_pending_restore(s,p))return false;
    char path[100];fi_store_entry_path(path,p,id);bool reference=false;
    FiVaultJournal state=fi_vault_native_state(s,p,id,master);
    bool ok=state!=FI_VAULT_ERROR&&fi_store_clean_path(s,path)&&fi_store_vault_source(s,path,p,id,master,e,state==FI_VAULT_READY,&reference);
    if(!ok)fi_wipe(e,sizeof *e);
    return ok;
}
/* Jeter seulement un remplacement tmp après vérif de la source commit */
FI_CODE_SECTION(".fi_vault_io") bool fi_vault_finalize(Storage* s,const char* p,const char* id,const uint8_t master[32],bool native_only){
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!master||!fi_store_legacy_intent(s,p,id,master)||!fi_store_no_pending_restore(s,p)||fi_vault_native_state(s,p,id,master)!=FI_VAULT_READY)return false;
    char path[100],tmp[128];fi_store_entry_path(path,p,id);snprintf(tmp,sizeof tmp,"%s.tmp",path);
    FiEntry e={0},check={0};bool reference=false,ok=fi_store_vault_source(s,path,p,id,master,&e,true,&reference);
    /* Récup tmp seulement si chemin absent, AEAD auth et secret = provider natif */
    if(!ok&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST&&storage_common_stat(s,tmp,NULL)==FSE_OK){
        ok=fi_store_vault_source(s,tmp,p,id,master,&e,true,&reference)&&storage_common_rename(s,tmp,path)==FSE_OK&&fi_store_clean_path(s,path);
        if(ok){bool actual=false;ok=fi_store_vault_source(s,path,p,id,master,&check,true,&actual)&&actual==reference&&fi_equal((const uint8_t*)&e,(const uint8_t*)&check,sizeof e);}
    }
    if(ok){FS_Error pending=storage_common_stat(s,tmp,NULL);ok=pending==FSE_NOT_EXIST||(pending==FSE_OK&&storage_common_remove(s,tmp)==FSE_OK&&fi_store_clean_path(s,path));}
    if(ok&&reference!=native_only){
        /* Vérif record tmp complet authentifié avant remplacement ; rename raté = intent pending */
        DiskEntry d;uint8_t aad[36],tag[32]={0};fi_store_aad_make(aad,p,id);
        if(native_only)memcpy(aad,"FIE2",4);
        memcpy(d.magic,aad,4);furi_hal_random_fill_buf(d.nonce,12);check=e;
        if(native_only){ok=fi_store_vault_commitment(p,id,master,&e,tag);fi_wipe(check.key,sizeof check.key);memcpy(check.key,tag,32);}
        if(ok)ok=furi_hal_crypto_gcm_encrypt_and_tag(master,d.nonce,aad,sizeof aad,(const uint8_t*)&check,d.data,sizeof check,d.tag)==FuriHalCryptoGCMStateOk;
        if(ok){
            File* f=storage_file_alloc(s);bool opened=f&&storage_file_open(f,tmp,FSAM_WRITE,FSOM_CREATE_NEW);
            ok=opened&&storage_file_write(f,&d,sizeof d)==sizeof d&&storage_file_sync(f);
            if(opened&&!storage_file_close(f))ok=false;
            if(f)storage_file_free(f);
        }
        if(ok){bool actual=false;ok=fi_store_vault_source(s,tmp,p,id,master,&check,true,&actual)&&actual==native_only&&fi_equal((const uint8_t*)&e,(const uint8_t*)&check,sizeof e);}
        if(ok)ok=storage_common_rename(s,tmp,path)==FSE_OK&&fi_store_clean_path(s,path);
        fi_wipe(&d,sizeof d);fi_wipe(tag,sizeof tag);
    }
    if(ok){bool actual=false;ok=fi_store_vault_source(s,path,p,id,master,&check,true,&actual)&&actual==native_only&&fi_equal((const uint8_t*)&e,(const uint8_t*)&check,sizeof e);}
    fi_wipe(&e,sizeof e);fi_wipe(&check,sizeof check);return ok;
}
