/* Implémentation partagée ; incluse par tests host monolithiques ou FAL propriétaire */
FI_CODE_SECTION(".fi_keys_audit") bool fi_keystore_create_algorithm(Storage* s,const FiWeave* api,const char* p,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,uint8_t alg,uint32_t created,char id[FI_ID]){
    id[0]=0;if(!fi_keystore_available(api)||!fi_store_valid_id(p)||!fi_store_name_ok(name)||fi_restore_pending(s,p)||fi_vault_pending(s,p)||fi_vault_import_pending(s,p))return false;
    FiEntry e={.kind=kind,.alg=role,.period=created,.key_len=alg?32:65,.reserved={alg,0,0,0,0,0,FI_PKI_NATIVE}};
    WeaveKeyAlgorithm algorithm=fi_store_ks_algorithm(&e);size_t size=fi_store_ks_public_size(&e);
    FiEntry check={0};memcpy(e.name,name,strlen(name)+1);if(fi_fido_kind(&e)||!fi_keystore_ref(&e)||!fi_store_entry_valid(&e)||(algorithm==WeaveKeyP256Derive&&!api->weave_keystore_derive)||(fi_rsa_width(&e)&&!api->weave_security_rsa_verify)||(alg==FI_PGP_ED25519&&!api->weave_security_ed25519_verify))return false;
    char label[33],path[100],guard[112],dir[80];uint8_t password[32]={0},tag[32]={0},pub[FI_RSA_MAX]={0},generated[FI_RSA_MAX]={0};
    fi_store_id_new(id);fi_store_entry_path(path,p,id);fi_store_ks_path(guard,p,id);fi_store_ks_dir(dir,p);
    bool ok=fi_store_clean_path(s,path)&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST&&fi_store_native_absent(s,p,id)&&fi_store_ks_absent(s,p,id)&&fi_store_ks_material(p,id,master,label,password,tag)&&
        api->weave_keystore_public(KS_NS,label,algorithm,password,32,pub,size)==WeaveSecurityNotFound&&
        fi_store_entry_write_at(s,path,p,id,master,&e)&&fi_store_entry_read_at(s,path,p,id,master,&check)&&fi_equal((uint8_t*)&e,(uint8_t*)&check,sizeof e)&&
        fi_store_mkdir_ok(s,dir)&&fi_store_write_atomic(s,guard,tag,32)&&fi_store_ks_guard(s,p,id,tag)&&
        api->weave_keystore_generate(KS_NS,label,algorithm,password,32,generated,size)==WeaveSecurityOk&&fi_store_ks_commit(&e,generated,e.key)&&fi_keystore_ready(&e)&&
        api->weave_keystore_public(KS_NS,label,algorithm,password,32,pub,size)==WeaveSecurityOk&&fi_equal(generated,pub,size)&&
        fi_store_entry_write_at(s,path,p,id,master,&e)&&fi_store_entry_read_at(s,path,p,id,master,&check)&&fi_equal((uint8_t*)&e,(uint8_t*)&check,sizeof e);
    fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(pub,sizeof pub);fi_wipe(generated,sizeof generated);fi_wipe(&e,sizeof e);fi_wipe(&check,sizeof check);if(!ok)id[0]=0;return ok;
}

FI_CODE_SECTION(".fi_keys_audit") bool fi_keystore_create_role(Storage* s,const FiWeave* api,const char* p,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,uint32_t created,char id[FI_ID]){
    return fi_keystore_create_algorithm(s,api,p,master,name,kind,role,0,created,id);
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_rsa_public(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],uint8_t modulus[FI_RSA_MAX]){
    FiEntry e={0};char label[33];uint8_t password[32]={0};fi_wipe(modulus,FI_RSA_MAX);
    bool ok=fi_store_ks_load(s,api,p,id,master,&e,label,password,modulus)&&fi_rsa_width(&e)&&!fi_keystore_derive_role(e.kind,e.alg);
    fi_wipe(password,32);fi_wipe(&e,sizeof e);if(!ok)fi_wipe(modulus,FI_RSA_MAX);return ok;
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_rsa_sign(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],bool pss,WeaveDigest digest,const uint8_t* hash,size_t size,uint8_t signature[FI_RSA_MAX]){
    FiEntry e={0};char label[33];uint8_t password[32]={0},pub[FI_RSA_MAX]={0};fi_wipe(signature,FI_RSA_MAX);
    size_t expected=digest==WeaveDigestSha256?32u:digest==WeaveDigestSha384?48u:digest==WeaveDigestSha512?64u:0u,width=0;
    bool ok=hash&&expected&&size==expected&&api&&api->weave_security_rsa_verify&&fi_store_ks_load(s,api,p,id,master,&e,label,password,pub)&&(width=fi_rsa_width(&e))&&!fi_keystore_derive_role(e.kind,e.alg)&&
        api->weave_keystore_sign(KS_NS,label,fi_store_ks_algorithm(&e),password,32,pss,digest,hash,size,signature,width)==WeaveSecurityOk&&api->weave_security_rsa_verify(pss,digest,pub,width,hash,size,signature,width);
    fi_wipe(password,32);fi_wipe(pub,sizeof pub);fi_wipe(&e,sizeof e);if(!ok)fi_wipe(signature,FI_RSA_MAX);return ok;
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_ed_sign(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],const uint8_t* message,size_t size,uint8_t signature[64]){
    FiEntry e={0};char label[33];uint8_t password[32]={0},pub[FI_RSA_MAX]={0};fi_wipe(signature,64);
    bool ok=(!size||message)&&api&&api->weave_security_ed25519_verify&&fi_store_ks_load(s,api,p,id,master,&e,label,password,pub)&&e.kind==FI_OPENPGP&&e.reserved[0]==FI_PGP_ED25519&&e.alg<=FI_PGP_AUTH&&
        api->weave_keystore_sign(KS_NS,label,WeaveKeyEd25519,password,32,false,0,message,size,signature,64)==WeaveSecurityOk&&api->weave_security_ed25519_verify(pub,32,message,size,signature,64);
    fi_wipe(password,32);fi_wipe(pub,sizeof pub);fi_wipe(&e,sizeof e);if(!ok)fi_wipe(signature,64);return ok;
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_create(Storage* s,const FiWeave* api,const char* p,const uint8_t master[32],const char* name,char id[FI_ID]){
    return fi_keystore_create_role(s,api,p,master,name,FI_PKI,0,0,id);
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_sign(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],const uint8_t digest[32],uint8_t signature[64]){
    fi_wipe(signature,64);FiEntry e={0};char label[33];uint8_t password[32]={0},tag[32]={0},pub[65]={0};
    bool ok=fi_keystore_available(api)&&digest&&fi_entry_read(s,p,id,master,&e)&&fi_keystore_ref(&e)&&!fi_fido_kind(&e)&&!e.reserved[0]&&!fi_keystore_derive_role(e.kind,e.alg)&&e.key[0]==4&&
        fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag)&&
        api->weave_keystore_public(KS_NS,label,WeaveKeyP256Sign,password,32,pub,65)==WeaveSecurityOk&&fi_equal(e.key,pub,65)&&
        api->weave_keystore_sign(KS_NS,label,WeaveKeyP256Sign,password,32,false,WeaveDigestSha256,digest,32,signature,64)==WeaveSecurityOk&&
        api->weave_security_ecdsa_verify(WeaveCurveP256,e.key,65,digest,32,signature,64);
    fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(pub,65);fi_wipe(&e,sizeof e);if(!ok)fi_wipe(signature,64);return ok;
}

FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_derive(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],const uint8_t peer[65],uint8_t secret[32]){
    fi_wipe(secret,32);FiEntry e={0};char label[33];uint8_t password[32]={0},tag[32]={0},pub[65]={0},zero[32]={0};
    bool ok=fi_keystore_available(api)&&api->weave_keystore_derive&&peer&&peer[0]==4&&fi_entry_read(s,p,id,master,&e)&&fi_keystore_ref(&e)&&!e.reserved[0]&&fi_keystore_derive_role(e.kind,e.alg)&&e.key[0]==4&&
        fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag)&&
        api->weave_keystore_public(KS_NS,label,WeaveKeyP256Derive,password,32,pub,65)==WeaveSecurityOk&&fi_equal(e.key,pub,65)&&
        api->weave_keystore_derive(KS_NS,label,WeaveKeyP256Derive,password,32,peer,65,secret,32)==WeaveSecurityOk&&!fi_equal(secret,zero,32);
    fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(pub,65);fi_wipe(&e,sizeof e);if(!ok)fi_wipe(secret,32);return ok;
}
