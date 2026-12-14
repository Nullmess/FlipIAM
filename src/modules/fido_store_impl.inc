/* FIU2 AES-GCM AAD lie profil, ID, hash RP, handle ; sidecar avant FIE1 */
typedef struct {uint8_t magic[4],nonce[12],data[FI_FIDO_USER_MAX],tag[16];} DiskUser;

static void user_aad(uint8_t aad[101],const char* profile,const char* id,const FiEntry* entry){
    memcpy(aad,"FIU2",4);memcpy(aad+4,profile,16);memcpy(aad+20,id,16);
    memcpy(aad+36,entry->key+32,64);aad[100]=entry->reserved[1];
}

/* UTF-8 strict borné ; rejeter caractères de contrôle et encodages malformés */
bool fi_fido_text_valid(const char* text,size_t cap){
    size_t i=0;while(i<cap&&text[i]){
        uint8_t c=(uint8_t)text[i++];uint32_t v;unsigned n;
        if(c<0x80){if(c<0x20||c==0x7f)return false;continue;}
        if(c>=0xc2&&c<=0xdf){v=c&31u;n=1;}else if(c>=0xe0&&c<=0xef){v=c&15u;n=2;}else if(c>=0xf0&&c<=0xf4){v=c&7u;n=3;}else return false;
        unsigned total=n;while(n--){if(i>=cap)return false;uint8_t b=(uint8_t)text[i++];if((b&0xc0)!=0x80)return false;v=(v<<6)|(b&63u);}
        if((total==1&&v<0x80)||(total==2&&v<0x800)||(total==3&&v<0x10000)||v>0x10ffff||(v>=0xd800&&v<=0xdfff)||(v>=0x80&&v<=0x9f))return false;
    }return i<cap;
}
typedef struct {uint8_t magic[4],nonce[12],data[sizeof(FiFidoUser)],tag[16];} DiskUser3;
static bool user_meta_valid(const FiFidoUser* u,const FiEntry* e){
    if(!fi_fido_text_valid(u->rp,sizeof u->rp)||!fi_fido_text_valid(u->name,sizeof u->name)||!fi_fido_text_valid(u->display,sizeof u->display))return false;
    /* Metadata RP doit coller au hash RP immuable */
    if(u->rp[0]){uint8_t digest[32];bool ok=fi_hash(FI_SHA256,(const uint8_t*)u->rp,strlen(u->rp),digest)&&fi_equal(digest,e->key+32,32);fi_wipe(digest,sizeof digest);if(!ok)return false;}
    for(size_t i=e->reserved[1];i<sizeof u->user;i++)if(u->user[i])return false;
    return true;
}
static bool user3_write(Storage* s,const char* path,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,const FiFidoUser* user){
    DiskUser3 d={0};uint8_t aad[101];user_aad(aad,profile,id,e);memcpy(aad,"FIU3",4);memcpy(d.magic,"FIU3",4);furi_hal_random_fill_buf(d.nonce,12);
    bool ok=user_meta_valid(user,e)&&furi_hal_crypto_gcm_encrypt_and_tag(master,d.nonce,aad,sizeof aad,(const uint8_t*)user,d.data,sizeof d.data,d.tag)==FuriHalCryptoGCMStateOk&&fi_store_write_atomic(s,path,&d,sizeof d);
    fi_wipe(&d,sizeof d);return ok;
}
bool fi_fido_user_meta_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,FiFidoUser* user){
    fi_wipe(user,sizeof *user);char dir[80],path[112];DiskUser d={0};DiskUser3 d3={0};uint8_t aad[101];bool ok=false;
    if((e->kind!=FI_FIDO&&e->kind!=FI_SSH_SK)||e->reserved[0]!=FI_FIDO_RESIDENT||!fi_store_entry_valid(e)||!fi_store_resident_path(profile,id,dir,path)||!fi_store_no_pending_restore(s,profile)||!fi_store_clean_path(s,path))return false;
    user_aad(aad,profile,id,e);
    if(fi_store_read_exact(s,path,&d3,sizeof d3)&&!memcmp(d3.magic,"FIU3",4)){
        memcpy(aad,"FIU3",4);ok=furi_hal_crypto_gcm_decrypt_and_verify(master,d3.nonce,aad,sizeof aad,d3.data,(uint8_t*)user,sizeof d3.data,d3.tag)==FuriHalCryptoGCMStateOk&&user_meta_valid(user,e);
    }else if(fi_store_read_exact(s,path,&d,sizeof d)&&!memcmp(d.magic,"FIU2",4)){
        ok=furi_hal_crypto_gcm_decrypt_and_verify(master,d.nonce,aad,sizeof aad,d.data,user->user,FI_FIDO_USER_MAX,d.tag)==FuriHalCryptoGCMStateOk&&user_meta_valid(user,e);
    }
    if(!ok)fi_wipe(user,sizeof *user);
    fi_wipe(&d,sizeof d);fi_wipe(&d3,sizeof d3);return ok;
}
bool fi_fido_user_meta_update(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,const FiFidoUser* user){
    FiFidoUser old;char dir[80],path[112];bool ok=user_meta_valid(user,e)&&fi_fido_user_meta_read(s,profile,id,master,e,&old)&&fi_equal(old.user,user->user,sizeof old.user)&&(!old.rp[0]||!strcmp(old.rp,user->rp))&&fi_store_resident_path(profile,id,dir,path)&&user3_write(s,path,profile,id,master,e,user);fi_wipe(&old,sizeof old);return ok;
}
bool fi_fido_user_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t user[FI_FIDO_USER_MAX],size_t* size){
    FiFidoUser meta;*size=0;fi_wipe(user,FI_FIDO_USER_MAX);bool ok=fi_fido_user_meta_read(s,profile,id,master,e,&meta);if(ok){memcpy(user,meta.user,FI_FIDO_USER_MAX);*size=e->reserved[1];}fi_wipe(&meta,sizeof meta);return ok;
}
typedef struct {uint8_t magic[4],nonce[12],data[FI_FIDO_BLOB_MAX],tag[16];} DiskBlob;

static void blob_aad(uint8_t aad[101],const char* profile,const char* id,const FiEntry* e){
    memcpy(aad,"FIC1",4);memcpy(aad+4,profile,16);memcpy(aad+20,id,16);
    memcpy(aad+36,e->key+32,64);aad[100]=e->reserved[3];
}

bool fi_fido_blob_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t blob[FI_FIDO_BLOB_MAX],size_t* size){
    *size=0;fi_wipe(blob,FI_FIDO_BLOB_MAX);char dir[80],path[112];DiskBlob d;uint8_t aad[101];
    if((e->kind!=FI_FIDO&&e->kind!=FI_SSH_SK)||e->alg==FI_FIDO_U2F_ALG||!fi_store_entry_valid(e)||!fi_store_blob_path(profile,id,dir,path)||!fi_store_no_pending_restore(s,profile))return false;
    if(!e->reserved[3])return true; /* Credential legacy ; pas de blob */
    blob_aad(aad,profile,id,e);
    bool ok=fi_store_clean_path(s,path)&&fi_store_read_exact(s,path,&d,sizeof d)&&!memcmp(d.magic,"FIC1",4)&&furi_hal_crypto_gcm_decrypt_and_verify(master,d.nonce,aad,sizeof aad,d.data,blob,sizeof d.data,d.tag)==FuriHalCryptoGCMStateOk;
    if(ok)*size=e->reserved[3]-1u;else fi_wipe(blob,FI_FIDO_BLOB_MAX);fi_wipe(&d,sizeof d);return ok;
}
/* Sidecar mutable auth à part ; blob opaque pour FlipIAM */
typedef struct {uint8_t magic[4],nonce[12],data[FI_FIDO_LARGE_MAX+8],tag[16];} DiskLarge;

static void large_aad(uint8_t aad[100],const char* profile,const char* id,const FiEntry* e){
    memcpy(aad,"FIL1",4);memcpy(aad+4,profile,16);memcpy(aad+20,id,16);memcpy(aad+36,e->key+32,64);
}

static bool large_entry(const FiEntry* e){return (e->kind==FI_FIDO||e->kind==FI_SSH_SK)&&e->alg!=FI_FIDO_U2F_ALG&&fi_store_entry_valid(e);}
FiLargeResult fi_fido_large_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t blob[FI_FIDO_LARGE_MAX],size_t* size,uint32_t* original){
    *size=0;*original=0;fi_wipe(blob,FI_FIDO_LARGE_MAX);char dir[80],path[112];DiskLarge d;uint8_t aad[100],plain[FI_FIDO_LARGE_MAX+8];FiLargeResult result=FI_LARGE_ERROR;
    if(!large_entry(e)||!fi_store_large_path(profile,id,dir,path)||!fi_store_no_pending_restore(s,profile)||!fi_store_clean_path(s,path))return result;
    FS_Error st=storage_common_stat(s,path,NULL);if(st==FSE_NOT_EXIST)return FI_LARGE_ABSENT;if(st!=FSE_OK)return result;
    large_aad(aad,profile,id,e);
    if(fi_store_read_exact(s,path,&d,sizeof d)&&!memcmp(d.magic,"FIL1",4)&&furi_hal_crypto_gcm_decrypt_and_verify(master,d.nonce,aad,sizeof aad,d.data,plain,sizeof plain,d.tag)==FuriHalCryptoGCMStateOk){
        size_t n=((size_t)plain[0]<<8)|plain[1];uint32_t o=0;for(unsigned i=2;i<6;i++)o=(o<<8)|plain[i];
        if(n<=FI_FIDO_LARGE_MAX&&o<=FI_FIDO_LARGE_ORIGINAL_MAX&&!plain[6]&&!plain[7]){memcpy(blob,plain+8,n);*size=n;*original=o;result=FI_LARGE_OK;}
    }
    fi_wipe(&d,sizeof d);fi_wipe(plain,sizeof plain);return result;
}
bool fi_fido_large_write(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,const uint8_t* blob,size_t size,uint32_t original){
    char dir[80],path[112];DiskLarge d;uint8_t aad[100],plain[FI_FIDO_LARGE_MAX+8]={0};bool ok=false;
    if(!blob||size>FI_FIDO_LARGE_MAX||original>FI_FIDO_LARGE_ORIGINAL_MAX||!large_entry(e)||!fi_store_large_path(profile,id,dir,path)||!fi_store_no_pending_restore(s,profile)||!fi_store_mkdir_ok(s,dir)||!fi_store_clean_path(s,path))return false;
    /* Ne pas écraser un record existant non auth ou illisible */
    size_t prior_size=0;uint32_t prior_original=0;FiLargeResult prior=fi_fido_large_read(s,profile,id,master,e,plain,&prior_size,&prior_original);fi_wipe(plain,sizeof plain);if(prior==FI_LARGE_ERROR)return false;
    plain[0]=(uint8_t)(size>>8);plain[1]=(uint8_t)size;for(unsigned i=0;i<4;i++)plain[5-i]=(uint8_t)(original>>(8*i));memcpy(plain+8,blob,size);
    memcpy(d.magic,"FIL1",4);furi_hal_random_fill_buf(d.nonce,12);large_aad(aad,profile,id,e);
    ok=furi_hal_crypto_gcm_encrypt_and_tag(master,d.nonce,aad,sizeof aad,plain,d.data,sizeof plain,d.tag)==FuriHalCryptoGCMStateOk&&fi_store_write_atomic(s,path,&d,sizeof d);
    fi_wipe(&d,sizeof d);fi_wipe(plain,sizeof plain);return ok;
}
static bool register_meta_at(Storage* s,const char* profile,const char* native_id,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t size,const uint8_t* blob,size_t blob_size,const FiFidoUser* meta,char created[FI_ID]){
    if(created)created[0]=0;
    if((meta&&!user)||(!!user!=!!size)||size>FI_FIDO_USER_MAX||(!blob&&blob_size)||blob_size>FI_FIDO_BLOB_MAX||(entry->kind!=FI_FIDO&&entry->kind!=FI_SSH_SK)||entry->alg==FI_FIDO_U2F_ALG||!fi_store_valid_id(profile)||!fi_store_no_pending_restore(s,profile))return false;
    FiEntry e=*entry;e.reserved[0]=user?FI_FIDO_RESIDENT:0;e.reserved[1]=(uint8_t)size;e.reserved[3]=blob?(uint8_t)(blob_size+1):0;
    char id[FI_ID]={0},dir[80],upath[112],bpath[112],lpath[112],ent[100];if(native_id)memcpy(id,native_id,FI_ID);else fi_store_id_new(id);fi_store_entry_path(ent,profile,id);
    DiskUser d={0};DiskBlob b={0};uint8_t aad[101],plain[FI_FIDO_USER_MAX]={0};bool ok=false,uw=false,bw=false;
    if(!fi_store_entry_valid(&e)||!fi_store_resident_path(profile,id,dir,upath)||!fi_store_blob_path(profile,id,dir,bpath)||!fi_store_large_path(profile,id,dir,lpath)||storage_common_stat(s,ent,NULL)!=(native_id?FSE_OK:FSE_NOT_EXIST)||!fi_store_clean_path(s,ent))goto end;
    if(storage_common_stat(s,lpath,NULL)!=FSE_NOT_EXIST||!fi_store_clean_path(s,lpath))goto end;
    if(user||blob){if(!fi_store_mkdir_ok(s,dir)||storage_common_stat(s,upath,NULL)!=FSE_NOT_EXIST||storage_common_stat(s,bpath,NULL)!=FSE_NOT_EXIST||!fi_store_clean_path(s,upath)||!fi_store_clean_path(s,bpath))goto end;}
    if(user){
        memcpy(d.magic,"FIU2",4);furi_hal_random_fill_buf(d.nonce,12);memcpy(plain,user,size);user_aad(aad,profile,id,&e);
        uw=meta?(fi_equal(meta->user,plain,sizeof plain)&&user3_write(s,upath,profile,id,master,&e,meta)):(furi_hal_crypto_gcm_encrypt_and_tag(master,d.nonce,aad,sizeof aad,plain,d.data,sizeof plain,d.tag)==FuriHalCryptoGCMStateOk&&fi_store_write_atomic(s,upath,&d,sizeof d));
        if(!uw)goto end;
    }
    if(blob){
        fi_wipe(plain,sizeof plain);memcpy(plain,blob,blob_size);memcpy(b.magic,"FIC1",4);furi_hal_random_fill_buf(b.nonce,12);blob_aad(aad,profile,id,&e);
        bw=furi_hal_crypto_gcm_encrypt_and_tag(master,b.nonce,aad,sizeof aad,plain,b.data,sizeof b.data,b.tag)==FuriHalCryptoGCMStateOk&&fi_store_write_atomic(s,bpath,&b,sizeof b);
        if(!bw)goto end;
    }
    ok=native_id?fi_keystore_fido_commit(s,profile,id,master,&e):fi_entry_write(s,profile,id,master,&e);
    if(ok&&created)memcpy(created,id,FI_ID);
end:
    /* Jamais jeter sidecars si résultat commit incertain */
    if(!ok&&(uw||bw)&&storage_common_stat(s,ent,NULL)==FSE_NOT_EXIST&&fi_store_clean_path(s,ent)){
        if(uw)(void)fi_store_resident_remove(s,profile,id);
        if(bw)(void)fi_store_blob_remove(s,profile,id);
    }
    fi_wipe(&d,sizeof d);fi_wipe(&b,sizeof b);fi_wipe(plain,sizeof plain);fi_wipe(&e,sizeof e);return ok;
}
bool fi_fido_register_meta(Storage* s,const char* profile,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t size,const uint8_t* blob,size_t blob_size,const FiFidoUser* meta){
    return !fi_keystore_ref(entry)&&register_meta_at(s,profile,NULL,master,entry,user,size,blob,blob_size,meta,NULL);
}
#ifdef FI_RUNTIME_SCOPE
bool fi_runtime_register_meta(Storage* s,const char* p,const uint8_t master[32],const FiEntry* e,const uint8_t* user,size_t size,const uint8_t* blob,size_t blob_size,const FiFidoUser* meta,char created[FI_ID]){
    return created&&fi_scope_create(p,e->kind)&&!fi_keystore_ref(e)&&register_meta_at(s,p,NULL,master,e,user,size,blob,blob_size,meta,created);
}
#endif
bool fi_fido_register_native_meta(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t size,const uint8_t* blob,size_t blob_size,const FiFidoUser* meta){
    FiEntry pending={0};bool ok=fi_keystore_ready(entry)&&fi_entry_read(s,profile,id,master,&pending)&&fi_keystore_ref(&pending)&&!fi_keystore_ready(&pending)&&fi_fido_kind(&pending);
    if(ok){memcpy(pending.key,entry->key,32);ok=fi_equal((uint8_t*)&pending,(const uint8_t*)entry,sizeof pending);}
    fi_wipe(&pending,sizeof pending);return ok&&register_meta_at(s,profile,id,master,entry,user,size,blob,blob_size,meta,NULL);
}
bool fi_fido_register(Storage* s,const char* profile,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t size,const uint8_t* blob,size_t blob_size){
    return fi_fido_register_meta(s,profile,master,entry,user,size,blob,blob_size,NULL);
}
bool fi_fido_resident_write(Storage* s,const char* profile,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t size){
    return user&&size&&fi_fido_register(s,profile,master,entry,user,size,NULL,0);
}

/* Appelé avec clé profil autorisée ; scan complet, fail closed */
bool fi_fido_candidates(Storage* s,const char* profile,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiFidoCandidate out[FI_FIDO_CANDIDATE_MAX],size_t* matches,const uint8_t* user,size_t user_size,bool* duplicate){
    *matches=0;*duplicate=false;
    if(out)fi_wipe(out,sizeof(FiFidoCandidate)*FI_FIDO_CANDIDATE_MAX);
    if(!fi_store_valid_id(profile)||id_count>FI_FIDO_CANDIDATE_MAX||(!ids&&id_count)||user_size>FI_FIDO_USER_MAX||(!user&&user_size))return false;
#ifdef FI_RUNTIME_SCOPE
    if(!fi_scope_profile(profile))return false;
#endif
    if(!fi_store_restore_recover(s,profile,master))return false;
    char path[80],name[80];fi_store_dir_path(path,profile);FileInfo info;size_t total=0;
    File* d=storage_file_alloc(s);bool ok=storage_dir_open(d,path);
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        size_t n=strlen(name);if(n==24&&!strcmp(name+16,".ent.tmp")){ok=false;break;}
        if(n!=20||strcmp(name+16,".ent"))continue;
        name[16]=0;FiEntry e={0};uint8_t handle[FI_FIDO_USER_MAX]={0};size_t len=0;
        if(++total>FI_MAX_ENTRIES||!fi_entry_read(s,profile,name,master,&e)){ok=false;goto next;}
#ifdef FI_RUNTIME_SCOPE
        if(!fi_scope_record(profile,name,e.kind))goto next;
#endif
        if((fi_keystore_ref(&e)&&!fi_keystore_ready(&e))||!((e.kind==FI_FIDO&&e.alg!=FI_FIDO_U2F_ALG)||e.kind==FI_SSH_SK)||!fi_equal(e.key+32,rp,32))goto next;
        bool match=!id_count&&e.reserved[0]==FI_FIDO_RESIDENT;
        for(size_t i=0;i<id_count;i++)if(fi_equal(e.key+64,ids+i*32,32))match=true;
        if(!match)goto next;
        if(e.reserved[0]==FI_FIDO_RESIDENT&&!fi_fido_user_read(s,profile,name,master,&e,handle,&len)){ok=false;goto next;}
        if(user&&user_size==len&&fi_equal(user,handle,len))*duplicate=true;
        if(*matches>=FI_FIDO_CANDIDATE_MAX){ok=false;goto next;}
        if(out){
            FiFidoCandidate* c=&out[*matches];memcpy(c->handle,e.key+64,32);
            /* Préfixe handle court stable visible même si nom tronqué ; nom local renommable par owner */
            snprintf(c->label,sizeof c->label,"%02x%02x%02x %.16s",e.key[64],e.key[65],e.key[66],e.name);
        }
        ++*matches;
next:   fi_wipe(handle,sizeof handle);fi_wipe(&e,sizeof e);
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);
    if(!ok){*matches=0;*duplicate=false;if(out)fi_wipe(out,sizeof(FiFidoCandidate)*FI_FIDO_CANDIDATE_MAX);}
    return ok;
}

