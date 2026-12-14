/* Mutations Vault FVT2 directes ; core stockage résident ; pas de FAL backup requis */
static FI_CODE_SECTION(".fi_vault_crud") bool crud_reference(const char* p,const char* id,const uint8_t master[32],const FiEntry* value,FiEntry* ref){
    *ref=*value;uint8_t tag[32];bool ok=fi_store_vault_commitment(p,id,master,value,tag);fi_wipe(ref->key,sizeof ref->key);if(ok)memcpy(ref->key,tag,32);fi_wipe(tag,sizeof tag);return ok;
}

static FI_CODE_SECTION(".fi_vault_crud") bool crud_ref_matches(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],const FiEntry* value){
    FiEntry expected={0},actual={0};bool ok=crud_reference(p,id,master,value,&expected)&&fi_store_vault_ref_read(s,path,p,id,master,&actual)&&fi_equal((uint8_t*)&expected,(uint8_t*)&actual,sizeof actual);
    fi_wipe(&expected,sizeof expected);fi_wipe(&actual,sizeof actual);return ok;
}

static FI_CODE_SECTION(".fi_vault_crud") bool crud_old_matches(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],const FiEntry* old){
    if(crud_ref_matches(s,path,p,id,master,old))return true;
    FiEntry actual={0};bool ok=fi_store_entry_read_raw(s,path,p,id,master,&actual)&&fi_equal((uint8_t*)&actual,(const uint8_t*)old,sizeof actual);
    fi_wipe(&actual,sizeof actual);return ok;
}

static FI_CODE_SECTION(".fi_vault_crud") bool crud_ref_write(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],const FiEntry* value){
    DiskEntry d;FiEntry ref;uint8_t aad[36];fi_store_aad_make(aad,p,id);memcpy(aad,"FIE2",4);memcpy(d.magic,aad,4);furi_hal_random_fill_buf(d.nonce,12);
    bool ok=crud_reference(p,id,master,value,&ref)&&furi_hal_crypto_gcm_encrypt_and_tag(master,d.nonce,aad,sizeof aad,(uint8_t*)&ref,d.data,sizeof ref,d.tag)==FuriHalCryptoGCMStateOk;
    char tmp[128];snprintf(tmp,sizeof tmp,"%s.tmp",path);
    if(ok){File* f=storage_file_alloc(s);bool opened=f&&storage_file_open(f,tmp,FSAM_WRITE,FSOM_CREATE_NEW);ok=opened&&storage_file_write(f,&d,sizeof d)==sizeof d&&storage_file_sync(f);if(opened&&!storage_file_close(f))ok=false;if(f)storage_file_free(f);}
    if(ok)ok=crud_ref_matches(s,tmp,p,id,master,value)&&storage_common_rename(s,tmp,path)==FSE_OK&&fi_store_clean_path(s,path)&&crud_ref_matches(s,path,p,id,master,value);
    fi_wipe(&d,sizeof d);fi_wipe(&ref,sizeof ref);return ok;
}

static FI_CODE_SECTION(".fi_vault_crud") FiVaultStageResult crud_stage(const FiWeave* api,FiVaultStageFn stage,FiVaultStageAction action,const char* p,const VaultCrud* t,const uint8_t master[32],const FiEntry* e){
    return stage(api,action,p,t->id,master,(FiVaultValueKind)e->kind,e->key,e->key_len);
}

static FI_CODE_SECTION(".fi_vault_crud") bool crud_remove(Storage* s,const char* path){FS_Error state=storage_common_stat(s,path,NULL);return state==FSE_NOT_EXIST||(state==FSE_OK&&storage_common_remove(s,path)==FSE_OK&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST);}

static FI_CODE_SECTION(".fi_vault_crud") bool crud_apply(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* p,const uint8_t master[32],const VaultCrud* t){
    const char* id=t->id;char path[100],tmp[128],journal[80];fi_store_entry_path(path,p,id);snprintf(tmp,sizeof tmp,"%s.tmp",path);fi_store_vault_path(journal,p);
    if(!stage||fi_restore_pending(s,p)||!fi_store_ks_absent(s,p,id)||!fi_vault_native_recover_marker(s,p,id,master))return false;
    FiVaultJournal marker=fi_vault_native_state(s,p,id,master);if(marker==FI_VAULT_ERROR)return false;
    FS_Error state=storage_common_stat(s,path,NULL);if(state!=FSE_OK&&state!=FSE_NOT_EXIST)return false;
    bool old=t->op!=FI_VAULT_CREATE&&state==FSE_OK&&crud_old_matches(s,path,p,id,master,&t->old);
    bool next=t->op!=FI_VAULT_DELETE&&state==FSE_OK&&crud_ref_matches(s,path,p,id,master,&t->next);
    if(state==FSE_OK&&!old&&!next)return false;
    if(t->op==FI_VAULT_UPDATE&&marker!=FI_VAULT_READY)return false;
    /* Comparer valeurs auth exactes avant suppression ; slot absent OK seulement si redo commit */
    if(t->op==FI_VAULT_DELETE){
        if(crud_stage(api,stage,FiVaultStageDiscard,p,t,master,&t->old)!=FiVaultStageOk)return false;
        if(!crud_remove(s,tmp)||!crud_remove(s,path)||!fi_vault_native_set(s,p,id,master,false))return false;
    }else{
        FiVaultStageResult r=crud_stage(api,stage,FiVaultStageVerify,p,t,master,&t->next);
        if(r==FiVaultStageConflict&&t->op==FI_VAULT_UPDATE){
            if(crud_stage(api,stage,FiVaultStageVerify,p,t,master,&t->old)!=FiVaultStageOk||crud_stage(api,stage,FiVaultStageDiscard,p,t,master,&t->old)!=FiVaultStageOk)return false;
            r=FiVaultStageMissing;
        }
        if(r==FiVaultStageMissing)r=crud_stage(api,stage,FiVaultStageCopy,p,t,master,&t->next);
        if(r!=FiVaultStageOk||!fi_vault_native_set(s,p,id,master,true)||!crud_remove(s,tmp))return false;
        if(!next&&!crud_ref_write(s,path,p,id,master,&t->next))return false;
        if(!crud_ref_matches(s,path,p,id,master,&t->next)||crud_stage(api,stage,FiVaultStageVerify,p,t,master,&t->next)!=FiVaultStageOk)return false;
    }
    return crud_remove(s,journal)&&!fi_vault_pending(s,p);
}

FI_CODE_SECTION(".fi_vault_crud") FiVaultJournal fi_vault_crud_recover(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* p,const uint8_t master[32]){
    VaultCrud t;FiVaultJournal state=fi_store_crud_read(s,p,master,&t);
    if(state==FI_VAULT_READY&&!crud_apply(s,api,stage,p,master,&t))state=FI_VAULT_ERROR;
    fi_wipe(&t,sizeof t);return state;
}

static FI_CODE_SECTION(".fi_vault_crud") bool crud_room(Storage* s,const char* p){
    char path[80],name[80];fi_store_dir_path(path,p);File* d=storage_file_alloc(s);FileInfo info;bool opened=d&&storage_dir_open(d,path),ok=opened;size_t n=0;
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){size_t len=strlen(name);if(len==24&&!strcmp(name+16,".ent.tmp"))ok=false;else if(len==20&&!strcmp(name+16,".ent")&&++n>=FI_MAX_ENTRIES)ok=false;}
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    if(opened)storage_dir_close(d);
    if(d)storage_file_free(d);
    return ok;
}

FI_CODE_SECTION(".fi_vault_crud") bool fi_vault_crud(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* p,char id[FI_ID],const uint8_t master[32],FiVaultMutation op,const FiEntry* value){
    if(!fi_store_valid_id(p)||!master||!id||!stage||fi_vault_pending(s,p)||fi_restore_pending(s,p)||(op!=FI_VAULT_IMPORT&&fi_vault_import_pending(s,p))||!fi_vault_native_index_valid(s,p,master)||
       (op!=FI_VAULT_CREATE&&op!=FI_VAULT_UPDATE&&op!=FI_VAULT_DELETE&&op!=FI_VAULT_IMPORT)||((op==FI_VAULT_CREATE||op==FI_VAULT_UPDATE)&&(!value||!fi_store_crud_value(value))))return false;
    VaultCrud t={0};t.op=op;bool ok=false;char path[100],journal[80];
    if(op==FI_VAULT_CREATE){if(*id||!crud_room(s,p))goto done;fi_store_id_new(id);}
    if(!fi_store_valid_id(id)||!fi_store_ks_absent(s,p,id))goto done;
    memcpy(t.id,id,FI_ID);fi_store_entry_path(path,p,id);fi_store_vault_path(journal,p);
    if(op==FI_VAULT_CREATE||op==FI_VAULT_UPDATE){t.next=*value;fi_wipe(t.next.key+t.next.key_len,sizeof t.next.key-t.next.key_len);}
    if(op==FI_VAULT_CREATE){
        if(!fi_store_native_absent(s,p,id)||!fi_store_clean_path(s,path)||storage_common_stat(s,path,NULL)!=FSE_NOT_EXIST||crud_stage(api,stage,FiVaultStageVerify,p,&t,master,&t.next)!=FiVaultStageMissing)goto done;
    }else if(op==FI_VAULT_IMPORT){
        if(!fi_store_native_absent(s,p,id)||!fi_store_entry_read_at(s,path,p,id,master,&t.old)||!fi_store_crud_value(&t.old))goto done;
        t.next=t.old;
        if(crud_stage(api,stage,FiVaultStageVerify,p,&t,master,&t.next)!=FiVaultStageMissing)goto done;
    }else{
        if(!fi_entry_read(s,p,id,master,&t.old)||!fi_store_crud_value(&t.old)||fi_vault_native_state(s,p,id,master)!=FI_VAULT_READY||!crud_old_matches(s,path,p,id,master,&t.old)||
           crud_stage(api,stage,FiVaultStageVerify,p,&t,master,&t.old)!=FiVaultStageOk)goto done;
    }
    if(!fi_store_crud_valid(&t))goto done;
    VaultCrudDisk d;uint8_t aad[20];fi_store_crud_aad(aad,p);memcpy(d.magic,aad,4);furi_hal_random_fill_buf(d.nonce,12);
    ok=furi_hal_crypto_gcm_encrypt_and_tag(master,d.nonce,aad,sizeof aad,(uint8_t*)&t,d.data,sizeof t,d.tag)==FuriHalCryptoGCMStateOk&&fi_store_write_atomic(s,journal,&d,sizeof d);
    fi_wipe(&d,sizeof d);
    if(ok)ok=fi_vault_crud_recover(s,api,stage,p,master)==FI_VAULT_READY;
done:
    fi_wipe(&t,sizeof t);return ok;
}

