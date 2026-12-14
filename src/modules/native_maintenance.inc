/* Import backup + maintenance keystore seulement */
static FI_CODE_SECTION(".fi_vault_import") bool import_remove(Storage* s,const char* path){FS_Error state=storage_common_stat(s,path,NULL);return state==FSE_NOT_EXIST||(state==FSE_OK&&storage_common_remove(s,path)==FSE_OK&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST);}

static FI_CODE_SECTION(".fi_vault_import") bool import_auth(const char* p,const uint8_t master[32],const ImportPlan* plan,uint8_t out[32]){
    uint8_t input[16+offsetof(ImportPlan,auth)];memcpy(input,p,16);memcpy(input+16,plan,offsetof(ImportPlan,auth));
    bool ok=fi_hmac(FI_SHA256,master,32,input,sizeof input,out);fi_wipe(input,sizeof input);return ok;
}

static FI_CODE_SECTION(".fi_vault_import") bool import_digest(Storage* s,const char* p,const uint8_t master[32],const ImportPlan* plan,uint8_t out[32]){
    uint8_t seed[20];memcpy(seed,"FIMV",4);memcpy(seed+4,p,16);
    bool ok=plan->count>0&&plan->count<=FI_MAX_ENTRIES&&fi_hmac(FI_SHA256,master,32,seed,sizeof seed,out);
    for(uint32_t i=0;ok&&i<plan->count;i++){
        struct {uint8_t previous[32];char id[FI_ID];uint8_t entry[sizeof(FiEntry)];} data;
        FiEntry e;bool protected;char path[100];uint8_t next[32];
        if(!fi_store_valid_id(plan->ids[i]))return false;
        for(uint32_t j=0;j<i;j++)if(!strcmp(plan->ids[i],plan->ids[j]))return false;
        fi_store_entry_path(path,p,plan->ids[i]);memcpy(data.previous,out,32);memcpy(data.id,plan->ids[i],FI_ID);
        ok=fi_store_snapshot_read(s,path,p,plan->ids[i],master,&e,&protected)&&fi_store_crud_value(&e);
        if(ok){memcpy(data.entry,&e,sizeof e);ok=fi_hmac(FI_SHA256,master,32,(const uint8_t*)&data,sizeof data,next);if(ok)memcpy(out,next,32);}
        fi_wipe(&e,sizeof e);fi_wipe(&data,sizeof data);fi_wipe(next,32);
    }
    return ok;
}

FI_CODE_SECTION(".fi_vault_import") bool fi_vault_import_schedule(Storage* s,const char* p,const uint8_t master[32],const char (*ids)[FI_ID],size_t count){
    if(!fi_store_valid_id(p)||!master||!fi_restore_pending(s,p)||!count||count>FI_MAX_ENTRIES||!ids)return false;
    ImportPlan* plan=calloc(1,sizeof *plan);ImportPlan* check=calloc(1,sizeof *check);bool ok=plan&&check;
    char path[80],tmp[88];fi_store_import_path(path,p);snprintf(tmp,sizeof tmp,"%s.tmp",path);
    if(ok){memcpy(plan->magic,"FIMV",4);plan->count=count;memcpy(plan->ids,ids,count*FI_ID);ok=import_digest(s,p,master,plan,plan->digest)&&import_auth(p,master,plan,plan->auth);}
    if(ok){
        FS_Error state=storage_common_stat(s,path,NULL),temp=storage_common_stat(s,tmp,NULL);
        if(state==FSE_NOT_EXIST){
            /* FIR4 reste commit jusqu'à vérif du plan ; tmp non autoritaire */
            if(temp==FSE_OK)ok=storage_common_remove(s,tmp)==FSE_OK;else ok=temp==FSE_NOT_EXIST;
            if(ok)ok=fi_store_write_atomic(s,path,plan,sizeof *plan);
        }else ok=state==FSE_OK&&temp==FSE_NOT_EXIST;
        if(ok)ok=fi_store_clean_path(s,path)&&fi_store_read_exact(s,path,check,sizeof *check)&&fi_equal(plan,check,sizeof *plan);
    }
    if(plan){fi_wipe(plan,sizeof *plan);free(plan);}if(check){fi_wipe(check,sizeof *check);free(check);}return ok;
}

FI_CODE_SECTION(".fi_vault_import") bool fi_vault_import_resume(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* p,const uint8_t master[32]){
    if(!fi_store_valid_id(p)||!master||fi_restore_pending(s,p)||fi_vault_pending(s,p))return false;
    if(!fi_vault_import_pending(s,p))return true;
    if(!api||!stage)return false;
    ImportPlan* plan=calloc(1,sizeof *plan);if(!plan)return false;
    char path[80];fi_store_import_path(path,p);uint8_t auth[32],digest[32];
    bool ok=fi_store_clean_path(s,path)&&fi_store_read_exact(s,path,plan,sizeof *plan)&&!memcmp(plan->magic,"FIMV",4)&&
        import_auth(p,master,plan,auth)&&fi_equal(auth,plan->auth,32)&&import_digest(s,p,master,plan,digest)&&fi_equal(digest,plan->digest,32);
    for(uint32_t i=0;ok&&i<plan->count;i++){
        FiVaultJournal state=fi_vault_native_state(s,p,plan->ids[i],master);
        if(state==FI_VAULT_NONE)ok=fi_vault_crud(s,api,stage,p,plan->ids[i],master,FI_VAULT_IMPORT,NULL);
        else ok=state==FI_VAULT_READY;
    }
    if(ok)ok=import_digest(s,p,master,plan,digest)&&fi_equal(digest,plan->digest,32)&&import_remove(s,path);
    fi_wipe(auth,32);fi_wipe(digest,32);fi_wipe(plan,sizeof *plan);free(plan);return ok;
}

FI_CODE_SECTION(".fi_keys_audit") bool fi_keystore_reconcile(Storage* s,const FiWeave* api,const char* p,const uint8_t master[32],FiKsReport* report){
    if(!report)return false;
    memset(report,0,sizeof *report);
    if(!master||!fi_store_valid_id(p)||fi_restore_pending(s,p)||fi_vault_pending(s,p)||fi_vault_import_pending(s,p))return false;
    /* Scan entrées externes + gardes internes, bornes séparées ; pas de réparation */
    for(unsigned guards=0;guards<2;guards++){
        char dir[80],name[80],path[112];if(guards)fi_store_ks_dir(dir,p);else fi_store_dir_path(dir,p);
        FS_Error state=storage_common_stat(s,dir,NULL);
        if(guards&&state==FSE_NOT_EXIST)continue;
        if(state!=FSE_OK)return false;
        File* d=storage_file_alloc(s);if(!d)return false;
        FileInfo info;size_t count=0,seen=0;bool ok=storage_dir_open(d,dir);
        while(ok&&storage_dir_read(d,&info,name,sizeof name)){
            /* Même fichiers sans rapport bornés, pour éviter scan illimité */
            if(++seen>FI_MAX_ENTRIES*8u){ok=false;break;}
            if(strlen(name)!=20||strcmp(name+16,guards?".ref":".ent")){
                if(guards||(strlen(name)==24&&!strcmp(name+16,".ent.tmp")))report->counts[FI_KS_UNREADABLE]++;
                continue;
            }
            if(++count>FI_MAX_ENTRIES){ok=false;break;}
            name[16]=0;
            if(!fi_store_valid_id(name)){report->counts[FI_KS_UNREADABLE]++;continue;}
            FiEntry e={0};
            if(!guards){
                /* Inspecter metadata locale auth seule ; pas de valeurs Vault sans rapport ni ledgers OTP */
                fi_store_entry_path(path,p,name);
                FiVaultJournal state=fi_vault_native_state(s,p,name,master);
                bool readable=state!=FI_VAULT_ERROR&&fi_store_clean_path(s,path)&&
                    (fi_store_entry_read_raw(s,path,p,name,master,&e)||(state==FI_VAULT_READY&&fi_store_vault_ref_read(s,path,p,name,master,&e)));
                if(!readable||(state==FI_VAULT_READY&&(e.kind!=FI_SECRET&&e.kind!=FI_STATIC)))report->counts[FI_KS_UNREADABLE]++;
                else if(fi_keystore_ref(&e))report->counts[fi_store_ks_check_entry(s,api,p,name,master,&e)]++;
                else if(!fi_store_ks_absent(s,p,name))report->counts[FI_KS_GUARD_ERROR]++;
            }else{
                /* Garde orpheline sans algo ni clé publique ; label ne supprime jamais clé inconnue */
                fi_store_entry_path(path,p,name);
                FS_Error st=storage_common_stat(s,path,NULL);
                if(st==FSE_NOT_EXIST&&fi_store_clean_path(s,path)){
                    uint8_t password[32]={0},tag[32]={0};char label[33];
                    bool auth=fi_store_ks_material(p,name,master,label,password,tag)&&fi_store_ks_guard(s,p,name,tag);
                    report->counts[auth?FI_KS_ORPHAN:FI_KS_GUARD_ERROR]++;
                    fi_wipe(password,sizeof password);fi_wipe(tag,sizeof tag);
                }else if(st!=FSE_OK)report->counts[FI_KS_UNREADABLE]++;
                /* Problèmes d'entrées déjà comptés plus haut */
            }
            fi_wipe(&e,sizeof e);
        }
        if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
        if(!storage_dir_close(d))ok=false;
        storage_file_free(d);if(!ok)return false;
    }
    return true;
}
