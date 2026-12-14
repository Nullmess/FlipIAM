/* Largeur fixe disque ; queue RSA-2048 = padding zéro chiffré ; pas d'update */
typedef struct {uint8_t magic[4],nonce[12],data[FI_RSA_MAX],tag[16];} DiskRsa;

static void rsa_aad(const char* p,const char* id,const FiEntry* e,uint8_t aad[71]){
    memcpy(aad,"FIRK",4);memcpy(aad+4,p,16);memcpy(aad+20,id,16);
    aad[36]=e->kind;aad[37]=e->alg;aad[38]=e->reserved[0];memcpy(aad+39,e->key,32);
}
bool fi_rsa_entry_create(Storage* s,const char* p,const uint8_t master[32],const FiEntry* e,const uint8_t* private_key,size_t size,char id[FI_ID]){
    id[0]=0;size_t width=fi_rsa_width(e);
    if(fi_keystore_ref(e)||!width||size!=width||!private_key||!fi_store_valid_id(p)||!fi_store_entry_valid(e)||!fi_store_no_pending_restore(s,p))return false;
    char candidate[FI_ID],dir[80],path[112],ent[100];fi_store_id_new(candidate);fi_store_entry_path(ent,p,candidate);
    if(!fi_store_rsa_path(p,candidate,dir,path)||!fi_store_mkdir_ok(s,dir)||storage_common_stat(s,ent,NULL)!=FSE_NOT_EXIST||!fi_store_clean_path(s,ent)||storage_common_stat(s,path,NULL)!=FSE_NOT_EXIST||!fi_store_clean_path(s,path))return false;
    DiskRsa disk;uint8_t plain[FI_RSA_MAX]={0},aad[71];memcpy(plain,private_key,size);memcpy(disk.magic,"FIRK",4);furi_hal_random_fill_buf(disk.nonce,12);rsa_aad(p,candidate,e,aad);
    bool ok=furi_hal_crypto_gcm_encrypt_and_tag(master,disk.nonce,aad,sizeof aad,plain,disk.data,sizeof plain,disk.tag)==FuriHalCryptoGCMStateOk&&fi_store_write_atomic(s,path,&disk,sizeof disk);
    fi_wipe(plain,sizeof plain);fi_wipe(&disk,sizeof disk);
    if(ok)ok=fi_store_entry_write_at(s,ent,p,candidate,master,e);
    /* Commit coupé ; garder sidecar ; orpheline inutilisable sans FIE1 */
    if(ok)memcpy(id,candidate,FI_ID);
    return ok;
}
bool fi_rsa_entry_read(Storage* s,const char* p,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t private_key[FI_RSA_MAX]){
    fi_wipe(private_key,FI_RSA_MAX);size_t width=fi_rsa_width(e);char dir[80],path[112];
    if(fi_keystore_ref(e)||!width||!fi_store_rsa_path(p,id,dir,path)||!fi_store_no_pending_restore(s,p)||!fi_store_clean_path(s,path))return false;
    FiEntry current={0};bool ok=fi_entry_read(s,p,id,master,&current)&&!fi_keystore_ref(&current)&&current.kind==e->kind&&current.alg==e->alg&&current.reserved[0]==e->reserved[0]&&fi_equal(current.key,e->key,32);
    fi_wipe(&current,sizeof current);if(!ok)return false;
    DiskRsa disk;uint8_t aad[71];rsa_aad(p,id,e,aad);
    ok=fi_store_read_exact(s,path,&disk,sizeof disk)&&!memcmp(disk.magic,"FIRK",4)&&furi_hal_crypto_gcm_decrypt_and_verify(master,disk.nonce,aad,sizeof aad,disk.data,private_key,FI_RSA_MAX,disk.tag)==FuriHalCryptoGCMStateOk;
    for(size_t i=width;ok&&i<FI_RSA_MAX;i++)if(private_key[i])ok=false;
    fi_wipe(&disk,sizeof disk);if(!ok)fi_wipe(private_key,FI_RSA_MAX);return ok;
}
