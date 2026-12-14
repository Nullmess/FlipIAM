FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_export_public(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],char output[FI_ID]){
    output[0]=0;FiEntry e={0};char label[33],path[100];uint8_t password[32]={0},tag[32]={0};
    /* SPKI P-256 canonique (SEC1 non compressé) ; aucune opé privée ce rôle */
    uint8_t der[91]={0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00};
    bool ok=fi_keystore_available(api)&&fi_entry_read(s,p,id,master,&e)&&fi_keystore_ref(&e)&&!e.reserved[0]&&e.kind==FI_PIV&&e.alg==FI_PIV_9D&&e.key[0]==4&&
        fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag)&&
        api->weave_keystore_public(KS_NS,label,WeaveKeyP256Derive,password,32,der+26,65)==WeaveSecurityOk&&fi_equal(der+26,e.key,65)&&fi_store_mkdir_ok(s,FI_EXT "/csr");
    if(ok){
        fi_store_id_new(output);snprintf(path,sizeof path,FI_EXT "/csr/%s.der",output);
        File* f=storage_file_alloc(s);bool opened=storage_file_open(f,path,FSAM_WRITE,FSOM_CREATE_NEW);
        ok=opened&&storage_file_write(f,der,sizeof der)==sizeof der&&storage_file_sync(f);
        if(opened&&!storage_file_close(f))ok=false;
        storage_file_free(f);if(opened&&!ok)(void)storage_common_remove(s,path);
    }
    fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(der,sizeof der);fi_wipe(&e,sizeof e);if(!ok)output[0]=0;return ok;
}
