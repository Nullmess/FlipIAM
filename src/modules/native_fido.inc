/* Implémentation partagée ; incluse par tests host monolithiques ou FAL propriétaire */
FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_fido_begin(Storage* s,const FiWeave* api,const char* p,const uint8_t master[32],FiEntry* e,char id[FI_ID],uint8_t pub[65]){
    id[0]=0;fi_wipe(pub,65);
    if(!fi_keystore_available(api)||!fi_fido_kind(e)||e->counter||!fi_store_valid_id(p)||fi_restore_pending(s,p)||fi_vault_pending(s,p)||fi_vault_import_pending(s,p)||
       (e->alg==FI_FIDO_EDDSA_ALG&&!api->weave_security_ed25519_verify))return false;
    e->reserved[6]=FI_PKI_NATIVE;fi_wipe(e->key,32);
    if(!fi_store_entry_valid(e))return false;
    char label[33],path[100],guard[112],dir[80];uint8_t password[32]={0},tag[32]={0},generated[65]={0},commit[96]={0};FiEntry check={0};
    WeaveKeyAlgorithm algorithm=fi_store_ks_algorithm(e);size_t size=fi_store_ks_public_size(e);
    fi_store_id_new(id);fi_store_entry_path(path,p,id);fi_store_ks_path(guard,p,id);fi_store_ks_dir(dir,p);
    bool ok=fi_store_clean_path(s,path)&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST&&fi_store_native_absent(s,p,id)&&fi_store_ks_absent(s,p,id)&&fi_store_ks_material(p,id,master,label,password,tag)&&
        api->weave_keystore_public(KS_NS,label,algorithm,password,32,pub,size)==WeaveSecurityNotFound&&
        fi_store_entry_write_at(s,path,p,id,master,e)&&fi_store_entry_read_at(s,path,p,id,master,&check)&&fi_equal((uint8_t*)e,(uint8_t*)&check,sizeof check)&&
        fi_store_mkdir_ok(s,dir)&&fi_store_write_atomic(s,guard,tag,32)&&fi_store_ks_guard(s,p,id,tag)&&
        api->weave_keystore_generate(KS_NS,label,algorithm,password,32,generated,size)==WeaveSecurityOk&&fi_store_ks_commit(e,generated,commit)&&
        api->weave_keystore_public(KS_NS,label,algorithm,password,32,pub,size)==WeaveSecurityOk&&fi_equal(generated,pub,size);
    if(ok){memcpy(e->key,commit,32);ok=fi_keystore_ready(e);}
    fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(generated,65);fi_wipe(commit,96);fi_wipe(&check,sizeof check);if(!ok){fi_wipe(pub,65);fi_wipe(e->key,32);id[0]=0;}return ok;
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_fido_commit(Storage* s,const char* p,const char* id,const uint8_t master[32],const FiEntry* e){
    FiEntry old={0},expected={0},check={0};char label[33],path[100];uint8_t password[32]={0},tag[32]={0};
    bool ok=fi_fido_kind(e)&&fi_keystore_ready(e)&&fi_store_entry_valid(e)&&fi_entry_read(s,p,id,master,&old)&&fi_keystore_ref(&old)&&fi_fido_kind(&old)&&fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag);
    if(ok){expected=old;if(!fi_keystore_ready(&old))memcpy(expected.key,e->key,32);else if(old.alg==FI_FIDO_U2F_ALG&&old.counter<UINT32_MAX)expected.counter++;else ok=false;
        ok=ok&&fi_equal((uint8_t*)&expected,(const uint8_t*)e,sizeof expected);
        if(ok){fi_store_entry_path(path,p,id);check=*e;ok=fi_store_hotp_ledger(s,p,master,&check,true)&&check.counter==e->counter&&fi_store_entry_write_at(s,path,p,id,master,e)&&fi_store_entry_read_at(s,path,p,id,master,&check)&&fi_equal((uint8_t*)&check,(const uint8_t*)e,sizeof check);if(ok)(void)fi_store_u2f_hint_write(s,p,id,e);}}
    fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(&old,sizeof old);fi_wipe(&expected,sizeof expected);fi_wipe(&check,sizeof check);return ok;
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_fido_public(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],uint8_t pub[65]){
    FiEntry e={0};char label[33];uint8_t password[32]={0},full[FI_RSA_MAX]={0};fi_wipe(pub,65);
    bool ok=fi_store_ks_load(s,api,p,id,master,&e,label,password,full)&&fi_fido_kind(&e);if(ok)memcpy(pub,full,fi_store_ks_public_size(&e));
    fi_wipe(password,32);fi_wipe(full,sizeof full);fi_wipe(&e,sizeof e);return ok;
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_fido_sign(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],const uint8_t* input,size_t size,uint8_t sig[64]){
    FiEntry e={0};char label[33];uint8_t password[32]={0},pub[FI_RSA_MAX]={0};fi_wipe(sig,64);
    bool ok=input&&fi_store_ks_load(s,api,p,id,master,&e,label,password,pub)&&fi_fido_kind(&e);
    if(ok&&e.alg==FI_FIDO_EDDSA_ALG)ok=api->weave_security_ed25519_verify&&api->weave_keystore_sign(KS_NS,label,WeaveKeyEd25519,password,32,false,0,input,size,sig,64)==WeaveSecurityOk&&api->weave_security_ed25519_verify(pub,32,input,size,sig,64);
    else if(ok)ok=size==32&&api->weave_keystore_sign(KS_NS,label,WeaveKeyP256Sign,password,32,false,WeaveDigestSha256,input,size,sig,64)==WeaveSecurityOk&&api->weave_security_ecdsa_verify(WeaveCurveP256,pub,65,input,size,sig,64);
    fi_wipe(password,32);fi_wipe(pub,sizeof pub);fi_wipe(&e,sizeof e);if(!ok)fi_wipe(sig,64);return ok;
}
