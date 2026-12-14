/* Lecteur restore seul ; vérif vs gardes internes pendant replay FIR3 */
static FI_CODE_SECTION(".fi_snapshot") bool fi_store_snapshot_read(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e,bool* protected){
    *protected=false;fi_wipe(e,sizeof *e);
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!master||!fi_store_clean_path(s,path))return false;
    FiVaultJournal state=fi_vault_native_state(s,p,id,master);bool ref=false;
    bool ok=state==FI_VAULT_READY?fi_store_vault_source(s,path,p,id,master,e,true,&ref):state==FI_VAULT_NONE&&fi_store_entry_read_raw(s,path,p,id,master,e);
    if(ok&&fi_keystore_ref(e)){
        char label[33];uint8_t password[32],tag[32];
        ok=state==FI_VAULT_NONE&&fi_keystore_ready(e)&&fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag);
        fi_wipe(password,sizeof password);fi_wipe(tag,sizeof tag);fi_wipe(label,sizeof label);
        *protected=ok;
    }else if(ok){ok=fi_store_ks_absent(s,p,id);*protected=ok&&state==FI_VAULT_READY;}
    if(!ok)fi_wipe(e,sizeof *e);
    return ok;
}
/* Toute réf interne ds image auth ; rejeter gardes orphelines avant replay */
static FI_CODE_SECTION(".fi_snapshot") bool fi_store_snapshot_guards(Storage* s,const char* dir,const char* p,const uint8_t master[32]){
    if(!fi_store_valid_id(p)||!master||fi_vault_pending(s,p))return false;
    for(unsigned keys=0;keys<2;keys++){
        char guards[80],name[80],path[112];if(keys)fi_store_ks_dir(guards,p);else fi_store_native_dir(guards,p);
        FS_Error st=storage_common_stat(s,guards,NULL);if(st==FSE_NOT_EXIST)continue;if(st!=FSE_OK)return false;
        File* d=storage_file_alloc(s);if(!d)return false;FileInfo info;size_t count=0;
        bool ok=storage_dir_open(d,guards);
        while(ok&&storage_dir_read(d,&info,name,sizeof name)){
            if(++count>FI_MAX_ENTRIES||strlen(name)!=20||strcmp(name+16,".ref")){ok=false;break;}
            name[16]=0;FiEntry e;bool protected=false;snprintf(path,sizeof path,"%s/%.16s.ent",dir,name);
            ok=fi_store_snapshot_read(s,path,p,name,master,&e,&protected)&&protected&&(keys?fi_keystore_ref(&e):!fi_keystore_ref(&e));
            fi_wipe(&e,sizeof e);
        }
        if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
        storage_dir_close(d);storage_file_free(d);if(!ok)return false;
    }
    return true;
}
