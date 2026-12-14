static FI_CODE_SECTION(".fi_entries") bool fido_find(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiEntry* entry,char* matched_id,bool u2f,bool resident,bool* found,size_t* count){
    *found=false;*count=0;fi_wipe(entry,sizeof *entry);if(matched_id)matched_id[0]=0;
    if(!fi_store_valid_id(p)||id_count>8)return false;
#ifdef FI_RUNTIME_SCOPE
    if(!fi_scope_profile(p))return false;
#endif
    if(!fi_store_restore_recover(s,p,master))return false;
    char path[80],name[80];fi_store_dir_path(path,p);FileInfo info;
    File* d=storage_file_alloc(s);bool ok=storage_dir_open(d,path);
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        size_t len=strlen(name);
        if(len==24&&!strcmp(name+16,".ent.tmp")){ok=false;break;}
        if(len!=20||strcmp(name+16,".ent"))continue;
        name[16]=0;FiEntry e;
        if(++*count>FI_MAX_ENTRIES||!fi_entry_read(s,p,name,master,&e)){ok=false;break;}
#ifdef FI_RUNTIME_SCOPE
        if(!fi_scope_record(p,name,e.kind)){fi_wipe(&e,sizeof e);continue;}
#endif
        if((!fi_keystore_ref(&e)||fi_keystore_ready(&e))&&(u2f?(e.kind==FI_FIDO&&e.alg==FI_FIDO_U2F_ALG):((e.kind==FI_FIDO&&e.alg!=FI_FIDO_U2F_ALG)||e.kind==FI_SSH_SK))&&fi_equal(e.key+32,rp,32)){
            bool match=resident&&e.reserved[0]==FI_FIDO_RESIDENT;
            if(!resident)for(size_t i=0;i<id_count;i++)if(fi_equal(e.key+64,ids+i*32,32))match=true;
            if(match){
                if(resident&&*found){ok=false;fi_wipe(&e,sizeof e);break;}
                if(!*found){*entry=e;*found=true;if(matched_id)memcpy(matched_id,name,FI_ID);}
            }
        }
        fi_wipe(&e,sizeof e);
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);
    if(!ok){fi_wipe(entry,sizeof *entry);*found=false;}return ok;
}
FI_CODE_SECTION(".fi_entries") bool fi_fido_find(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiEntry* entry,bool* found,size_t* count){
    return fido_find(s,p,master,rp,ids,id_count,entry,NULL,false,false,found,count);
}
FI_CODE_SECTION(".fi_entries") bool fi_fido_find_id(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiEntry* entry,char id[FI_ID],bool* found,size_t* count){
    return fido_find(s,p,master,rp,ids,id_count,entry,id,false,false,found,count);
}
FI_CODE_SECTION(".fi_entries") bool fi_fido_find_resident(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],FiEntry* entry,char id[FI_ID],bool* found,size_t* count){
    return fido_find(s,p,master,rp,NULL,0,entry,id,false,true,found,count);
}
FI_CODE_SECTION(".fi_entries") bool fi_u2f_find(Storage* s,const char* p,const uint8_t master[32],const uint8_t rp[32],const uint8_t handle[32],FiEntry* entry,char id[FI_ID],bool* found,size_t* count){
    return fido_find(s,p,master,rp,handle,handle?1:0,entry,id,true,false,found,count);
}
