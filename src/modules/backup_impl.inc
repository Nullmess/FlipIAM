#include <stdlib.h>
/* FIB1 master wrappé PIN, salt 128 bits, header auth, nonce = ordinal */
typedef struct {
    uint8_t magic[4],source[16],salt[16],nonce[12],wrapped[32],tag[16],domain[16];
    uint32_t rounds,count;
    uint8_t auth[32];
} BackupHeader;
typedef struct {uint8_t id[16],entry[sizeof(FiEntry)],tag[16];} BackupRecord;
_Static_assert(sizeof(BackupHeader)==152,"FIB1 header layout");
_Static_assert(sizeof(FiEntry)==144,"FIB1 record layout");
static void backup_path(char path[112],const char* id){snprintf(path,112,FI_BACKUPS "/%s.fiam",id);}
static bool backup_key(const BackupHeader* h,const uint8_t master[32],uint8_t key[32]) {
    uint8_t input[20];memcpy(input,"FIB1",4);memcpy(input+4,h->domain,16);
    bool ok=fi_hmac(FI_SHA256,master,32,input,sizeof input,key);fi_wipe(input,sizeof input);return ok;
}
static bool backup_auth(const BackupHeader* h,const uint8_t key[32],uint8_t out[32]){
    return fi_hmac(FI_SHA256,key,32,(const uint8_t*)h,offsetof(BackupHeader,auth),out);
}
static void backup_aad(const BackupHeader* h,uint32_t index,uint8_t nonce[12],uint8_t aad[52],const uint8_t id[16]) {
    memset(nonce,0,12);
    for(unsigned j=0;j<4;j++)nonce[8+j]=(uint8_t)(index>>(24-8*j));
    memcpy(aad,h->auth,32);memcpy(aad+32,nonce+8,4);memcpy(aad+36,id,16);
}
static bool dir_empty(Storage* s,const char* path) {
    File* f=storage_file_alloc(s);char n[80];FileInfo info;
    bool ok=storage_dir_open(f,path);
    if(ok){ok=!storage_dir_read(f,&info,n,sizeof n)&&storage_file_get_error(f)==FSE_NOT_EXIST;storage_dir_close(f);}
    storage_file_free(f);return ok;
}
/* Marker FIR1 legacy ; restores vides coupés jetés seulement après auth du marker */
static bool marker_auth(const char* p,const uint8_t master[32],uint8_t tag[32]){
    uint8_t message[20];memcpy(message,"FIR1",4);memcpy(message+4,p,16);
    bool ok=fi_hmac(FI_SHA256,master,32,message,sizeof message,tag);fi_wipe(message,sizeof message);return ok;
}
static bool recover_staged(Storage* s,const char* p,const uint8_t master[32]);
bool fi_backup_recover(Storage* s,const char* p,const uint8_t master[32]){
    char marker[80],dest[80];fi_store_marker_path(marker,p);fi_store_dir_path(dest,p);
    FS_Error state=storage_common_stat(s,marker,NULL);
    if(state==FSE_NOT_EXIST)return true;
    if(state!=FSE_OK||fi_vault_pending(s,p))return false;
    FileInfo info;if(storage_common_stat(s,marker,&info)!=FSE_OK)return false;
    if(info.size!=32)return recover_staged(s,p,master);
    if(fi_vault_native_any(s,p)||fi_keystore_any(s,p))return false;
    uint8_t tag[32],actual[32];
    bool ok=marker_auth(p,master,tag)&&fi_store_read_exact(s,marker,actual,sizeof actual)&&fi_equal(tag,actual,32);
    fi_wipe(tag,sizeof tag);fi_wipe(actual,sizeof actual);
    if(!ok)return false;
    /* Marker créé seulement pour profil vide ; le garder jusqu'à purge des données partielles */
    state=storage_common_stat(s,dest,NULL);
    if(state==FSE_OK&&!storage_simply_remove_recursive(s,dest))return false;
    if(state!=FSE_OK&&state!=FSE_NOT_EXIST)return false;
    return fi_store_mkdir_ok(s,dest)&&storage_common_remove(s,marker)==FSE_OK;
}
/* Records comptés et streamés en 2 passes ; pas de 2e index profil si worker/GUI actifs */
static bool backup_record_name(char name[80],bool* record){
    *record=false;size_t len=strlen(name);
    if(len==24&&!strcmp(name+16,".ent.tmp"))return false;
    if(len!=20||strcmp(name+16,".ent"))return true;
    name[16]=0;*record=true;return fi_store_valid_id(name);
}
static bool backup_count(Storage* s,const char* profile,const uint8_t master[32],uint32_t* count){
    *count=0;char path[80],name[80];fi_store_dir_path(path,profile);FileInfo info;
    File* d=storage_file_alloc(s);bool ok=storage_dir_open(d,path);
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        bool record;ok=backup_record_name(name,&record);
        if(ok&&record){FiEntry e;ok=fi_entry_read(s,profile,name,master,&e);if(ok&&fi_entry_portable(e.kind)&&++*count>FI_MAX_ENTRIES)ok=false;fi_wipe(&e,sizeof e);}
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);return ok;
}
/* Relire le snapshot auth complet ; rename copie+suppr réussi ≠ preuve de backup valide */
static bool verify_export(Storage* s,const char* path,const BackupHeader* expected,const uint8_t key[32]){
    File* f=storage_file_alloc(s);BackupHeader h;
    bool opened=storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING);
    bool ok=opened&&storage_file_size(f)==sizeof h+(uint64_t)expected->count*sizeof(BackupRecord)&&
        storage_file_read(f,&h,sizeof h)==sizeof h&&fi_equal(&h,expected,sizeof h);
    for(uint32_t i=0;ok&&i<expected->count;i++){
        BackupRecord r;FiEntry e;uint8_t nonce[12],aad[52];char id[FI_ID];
        ok=storage_file_read(f,&r,sizeof r)==sizeof r;
        if(ok){memcpy(id,r.id,16);id[16]=0;backup_aad(expected,i+1,nonce,aad,r.id);
            ok=fi_store_valid_id(id)&&furi_hal_crypto_gcm_decrypt_and_verify(key,nonce,aad,sizeof aad,r.entry,(uint8_t*)&e,sizeof e,r.tag)==FuriHalCryptoGCMStateOk&&fi_store_entry_valid(&e)&&fi_entry_portable(e.kind);
        }
        fi_wipe(&e,sizeof e);fi_wipe(&r,sizeof r);
    }
    if(opened&&!storage_file_close(f))ok=false;
    storage_file_free(f);fi_wipe(&h,sizeof h);return ok;
}
bool fi_backup_export(Storage* s,const char* profile,const uint8_t master[32],char backup[FI_ID],FiKdfProgress progress,void* context){
    FiMeta m;BackupHeader h={0};_Alignas(4) uint8_t key[32];
    bool ok=false;File* f=NULL;char path[112],tmp[120];bool opened=false;
    backup[0]=0;
    if(fi_vault_pending(s,profile)||fi_vault_import_pending(s,profile)||!fi_vault_native_index_valid(s,profile,master)||!fi_meta_read(s,profile,&m)||!fi_backup_recover(s,profile,master)||!backup_count(s,profile,master,&h.count)||!fi_store_mkdir_ok(s,FI_BACKUPS))goto end;
    memcpy(h.magic,"FIB1",4);memcpy(h.source,profile,16);memcpy(h.salt,m.salt,16);memcpy(h.nonce,m.nonce,12);memcpy(h.wrapped,m.wrapped,32);memcpy(h.tag,m.tag,16);
    h.rounds=m.rounds;furi_hal_random_fill_buf(h.domain,16);
    if(!backup_key(&h,master,key)||!backup_auth(&h,key,h.auth))goto end;
    fi_store_id_new(backup);backup_path(path,backup);snprintf(tmp,sizeof tmp,"%s.tmp",path);
    if(storage_common_stat(s,path,NULL)!=FSE_NOT_EXIST||storage_common_stat(s,tmp,NULL)!=FSE_NOT_EXIST)goto end;
    f=storage_file_alloc(s);opened=storage_file_open(f,tmp,FSAM_WRITE,FSOM_CREATE_NEW);if(!opened)goto end;
    ok=storage_file_write(f,&h,sizeof h)==sizeof h;
    if(ok){
        char dir[80],name[80];fi_store_dir_path(dir,profile);FileInfo info;uint32_t i=0;
        File* d=storage_file_alloc(s);ok=storage_dir_open(d,dir);
        while(ok&&storage_dir_read(d,&info,name,sizeof name)){
            bool record;ok=backup_record_name(name,&record);
            if(!ok)break;
            if(!record)continue;
            FiEntry e;if(!fi_entry_read(s,profile,name,master,&e)){ok=false;break;}
            if(!fi_entry_portable(e.kind)){fi_wipe(&e,sizeof e);continue;}
            if(i>=h.count){fi_wipe(&e,sizeof e);ok=false;break;}
            BackupRecord r;uint8_t nonce[12],aad[52];memcpy(r.id,name,16);backup_aad(&h,++i,nonce,aad,r.id);
            ok=furi_hal_crypto_gcm_encrypt_and_tag(key,nonce,aad,sizeof aad,(const uint8_t*)&e,r.entry,sizeof e,r.tag)==FuriHalCryptoGCMStateOk&&storage_file_write(f,&r,sizeof r)==sizeof r;
            fi_wipe(&e,sizeof e);fi_wipe(&r,sizeof r);if(progress)progress(context,i,h.count);
        }
        if(ok&&(i!=h.count||(storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)))ok=false;
        storage_dir_close(d);storage_file_free(d);
    }
    if(ok)ok=storage_file_sync(f);
    if(!storage_file_close(f))ok=false;
    opened=false;
    if(ok)ok=verify_export(s,tmp,&h,key);
    if(ok){
        ok=storage_common_rename(s,tmp,path)==FSE_OK&&verify_export(s,path,&h,key);
        /* ID neuf absent avant publication ; pas de snapshot final partiel visible ds le browser */
        if(!ok)storage_common_remove(s,path);
    }
    if(!ok)storage_common_remove(s,tmp);
    if(ok&&progress)progress(context,1,1);
end:
    if(f){if(opened)storage_file_close(f);
    storage_file_free(f);}
    fi_wipe(&m,sizeof m);fi_wipe(&h,sizeof h);fi_wipe(key,sizeof key);
    if(!ok)backup[0]=0;
    return ok;
}
/* Helper public legacy = staging auth comme Merge/Replace ; récup FIR1 gardée (vieux jobs) */
FiResult fi_backup_restore_empty(Storage* s,const char* profile,const uint8_t master[32],const char* backup,const char pin[6],FiKdfProgress progress,void* context,const FiKdfBackend* backend){
    return fi_backup_restore(s,profile,master,backup,pin,FI_RESTORE_EMPTY,progress,context,backend);
}

/* FIR2/FIR3 image stagée auth ; live intouché avant marker commit ; replay du staging */
typedef struct {uint8_t magic[4];uint32_t count;uint8_t digest[32],auth[32];} RestorePlan;
/* FIR4 = FIR3 auth + liste exacte IDs Vault importés ; écriture native après vérif */
typedef struct {RestorePlan base;uint32_t imports;char ids[FI_MAX_ENTRIES][FI_ID];uint8_t auth[32];} RestoreNativePlan;
static bool native_plan_auth(const uint8_t master[32],const RestoreNativePlan* plan,uint8_t out[32]){
    return fi_hmac(FI_SHA256,master,32,(const uint8_t*)plan,offsetof(RestoreNativePlan,auth),out);
}
static void stage_path(char path[80],const char* p){snprintf(path,80,FI_EXT "/%s.stage",p);}
static void record_at(char path[112],const char* dir,const char* id){snprintf(path,112,"%s/%.16s.ent",dir,id);}
static bool clear_dir(Storage* s,const char* dir){
    FS_Error st=storage_common_stat(s,dir,NULL);
    return st==FSE_NOT_EXIST||(st==FSE_OK&&storage_simply_remove_recursive(s,dir));
}
/* Trier les IDs bornés, puis hasher les records chiffrés dans un ordre déterministe */
static bool snapshot_ids(Storage* s,const char* dir,char ids[FI_MAX_ENTRIES][FI_ID],size_t* count){
    *count=0;File* d=storage_file_alloc(s);FileInfo info;char name[80];bool ok=storage_dir_open(d,dir);
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        bool record;if(!backup_record_name(name,&record)||!record||*count>=FI_MAX_ENTRIES){ok=false;break;}
        size_t i=*count;while(i&&strcmp(ids[i-1],name)>0){memcpy(ids[i],ids[i-1],FI_ID);i--;}
        if(i&&!strcmp(ids[i-1],name)){ok=false;break;}memcpy(ids[i],name,FI_ID);(*count)++;
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);return ok;
}
static bool snapshot_digest(Storage* s,const char* dir,const char* p,const uint8_t master[32],uint8_t digest[32],uint32_t* count){
    char ids[FI_MAX_ENTRIES][FI_ID],path[112];size_t n=0;
    if(!snapshot_ids(s,dir,ids,&n)||!fi_store_snapshot_guards(s,dir,p,master))return false;
    uint8_t seed[20];memcpy(seed,"FIR2",4);memcpy(seed+4,p,16);
    bool ok=fi_hmac(FI_SHA256,master,32,seed,sizeof seed,digest);
    for(size_t i=0;ok&&i<n;i++){
        struct {uint8_t previous[32],id[16];DiskEntry disk;} data;
        uint8_t next[32];FiEntry e;bool protected;record_at(path,dir,ids[i]);memcpy(data.previous,digest,32);memcpy(data.id,ids[i],16);
        ok=fi_store_read_exact(s,path,&data.disk,sizeof data.disk)&&fi_store_snapshot_read(s,path,p,ids[i],master,&e,&protected)&&fi_hmac(FI_SHA256,master,32,(const uint8_t*)&data,sizeof data,next);
        if(ok)memcpy(digest,next,32);
        fi_wipe(&e,sizeof e);fi_wipe(&data,sizeof data);fi_wipe(next,sizeof next);
    }
    *count=(uint32_t)n;return ok;
}
static bool plan_auth(const char* p,const uint8_t master[32],const RestorePlan* plan,uint8_t out[32]){
    uint8_t input[16+offsetof(RestorePlan,auth)];memcpy(input,p,16);memcpy(input+16,plan,offsetof(RestorePlan,auth));
    bool ok=fi_hmac(FI_SHA256,master,32,input,sizeof input,out);fi_wipe(input,sizeof input);return ok;
}
static bool plan_matches(Storage* s,const char* dir,const char* p,const uint8_t master[32],const RestorePlan* plan){
    uint8_t hash[32];uint32_t count=0;bool ok=snapshot_digest(s,dir,p,master,hash,&count)&&count==plan->count&&fi_equal(hash,plan->digest,32);
    fi_wipe(hash,sizeof hash);return ok;
}
/* Réserver les high-water HOTP restaurés avant exposition ; peut avancer, jamais reculer */
static bool reserve_snapshot_counters(Storage* s,const char* dir,const char* p,const uint8_t master[32]){
    char ids[FI_MAX_ENTRIES][FI_ID],path[112];size_t n=0;
    if(!snapshot_ids(s,dir,ids,&n))return false;
    for(size_t i=0;i<n;i++){
        FiEntry e;bool protected;record_at(path,dir,ids[i]);
        bool ok=fi_store_snapshot_read(s,path,p,ids[i],master,&e,&protected);
        if(ok&&e.kind==FI_HOTP)ok=fi_store_hotp_ledger(s,p,master,&e,true);
        fi_wipe(&e,sizeof e);if(!ok)return false;
    }
    return true;
}
static bool recover_image(Storage* s,const char* p,const uint8_t master[32],const RestoreNativePlan* native){
    char marker[80],stage[80],dest[80],from[112],to[112];fi_store_marker_path(marker,p);stage_path(stage,p);fi_store_dir_path(dest,p);
    RestorePlan plan;uint8_t tag[32];
    bool ok=(native?(plan=native->base,true):fi_store_read_exact(s,marker,&plan,sizeof plan))&&((native&&!memcmp(plan.magic,"FIR4",4))||!memcmp(plan.magic,"FIR3",4)||(!memcmp(plan.magic,"FIR2",4)&&!fi_vault_native_any(s,p)&&!fi_keystore_any(s,p)))&&plan.count<=FI_MAX_ENTRIES&&plan_auth(p,master,&plan,tag)&&fi_equal(tag,plan.auth,32);
    fi_wipe(tag,sizeof tag);
    if(!ok)return false;
    /* Coupure après copie finale vérifiée, avant suppr marker ; pas de 2e copie destructive */
    if(!plan_matches(s,dest,p,master,&plan)){
        /* Vérifier tout le staging + réserver compteurs avant suppr du live ; marker gardé */
        if(!plan_matches(s,stage,p,master,&plan)||!reserve_snapshot_counters(s,stage,p,master))return false;
        if(!clear_dir(s,dest)||!fi_store_mkdir_ok(s,dest))return false;
        char ids[FI_MAX_ENTRIES][FI_ID];size_t n=0;
        if(!snapshot_ids(s,stage,ids,&n)||n!=plan.count)return false;
        for(size_t i=0;i<n;i++){
            DiskEntry disk;record_at(from,stage,ids[i]);record_at(to,dest,ids[i]);
            ok=fi_store_read_exact(s,from,&disk,sizeof disk)&&fi_store_write_atomic(s,to,&disk,sizeof disk);fi_wipe(&disk,sizeof disk);if(!ok)return false;
        }
        if(!plan_matches(s,dest,p,master,&plan))return false;
    }
    /* Couvrir aussi journaux anciennes versions et image live terminée */
    if(!reserve_snapshot_counters(s,dest,p,master))return false;
    if(native&&!fi_vault_import_schedule(s,p,master,native->ids,native->imports))return false;
    if(storage_common_remove(s,marker)!=FSE_OK)return false;
    /* Commit terminé ; staging orphelin inoffensif, nettoyable plus tard */
    clear_dir(s,stage);return true;
}
static bool recover_staged(Storage* s,const char* p,const uint8_t master[32]){
    char marker[80],stage_dir[80];fi_store_marker_path(marker,p);stage_path(stage_dir,p);FileInfo info;
    if(storage_common_stat(s,marker,&info)!=FSE_OK)return false;
    if(info.size==sizeof(RestorePlan))return recover_image(s,p,master,NULL);
    if(info.size!=sizeof(RestoreNativePlan)) {
        /* Marker synchro avant écriture live ; marker incomplet = restore jamais démarré */
        if(info.size==32||info.size>=sizeof(RestoreNativePlan)||storage_common_remove(s,marker)!=FSE_OK)return false;
        clear_dir(s,stage_dir);return true;
    }
    RestoreNativePlan* plan=calloc(1,sizeof *plan);if(!plan)return false;
    uint8_t tag[32];bool ok=fi_store_read_exact(s,marker,plan,sizeof *plan)&&!memcmp(plan->base.magic,"FIR4",4)&&
        plan->imports>0&&plan->imports<=FI_MAX_ENTRIES&&plan->imports<=plan->base.count&&native_plan_auth(master,plan,tag)&&fi_equal(tag,plan->auth,32)&&recover_image(s,p,master,plan);
    fi_wipe(tag,32);fi_wipe(plan,sizeof *plan);free(plan);return ok;
}
static bool stage_copy(Storage* s,const char* p,const uint8_t master[32],const char* dest,const char* stage,FiRestoreMode mode,size_t* count){
    char ids[FI_MAX_ENTRIES][FI_ID],from[112],to[112];size_t n;
    *count=0;if(!snapshot_ids(s,dest,ids,&n)||!fi_store_snapshot_guards(s,dest,p,master))return false;
    for(size_t i=0;i<n;i++){
        FiEntry e;record_at(from,dest,ids[i]);record_at(to,stage,ids[i]);
        bool protected;bool ok=fi_store_snapshot_read(s,from,p,ids[i],master,&e,&protected)&&fi_store_hotp_ledger(s,p,master,&e,false);
        /* Replace = credentials portables non natifs seuls ; réfs natives intactes */
        if(ok&&(protected||mode==FI_RESTORE_MERGE||!fi_entry_portable(e.kind))){
            if(protected){DiskEntry disk;ok=fi_store_read_exact(s,from,&disk,sizeof disk)&&fi_store_write_atomic(s,to,&disk,sizeof disk);fi_wipe(&disk,sizeof disk);}
            else ok=fi_store_entry_write_at(s,to,p,ids[i],master,&e);
            if(ok)(*count)++;
        }
        fi_wipe(&e,sizeof e);if(!ok)return false;
    }return true;
}
/* Garder plus grand compteur si secret HOTP live identique ; seeds dupliqués = rejet merge */
static bool hotp_guard(Storage* s,const char* dir,const char* p,const uint8_t master[32],const char* id,FiEntry* incoming,bool reject_duplicate){
    if(incoming->kind!=FI_HOTP)return true;
    if(!fi_store_hotp_ledger(s,p,master,incoming,false))return false;
    char path[112],name[80];FileInfo info;File* d=storage_file_alloc(s);bool ok=storage_dir_open(d,dir);
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        bool record;ok=backup_record_name(name,&record)&&record;if(!ok)break;
        FiEntry old;bool protected;record_at(path,dir,name);ok=fi_store_snapshot_read(s,path,p,name,master,&old,&protected);
        if(ok&&old.kind==FI_HOTP&&old.key_len==incoming->key_len&&fi_equal(old.key,incoming->key,old.key_len)){
            if(reject_duplicate&&strcmp(id,name))ok=false;
            if(old.counter>incoming->counter)incoming->counter=old.counter;
        }
        fi_wipe(&old,sizeof old);
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);return ok;
}
FiResult fi_backup_restore(Storage* s,const char* p,const uint8_t master[32],const char* backup,const char pin[6],FiRestoreMode mode,FiKdfProgress progress,void* context,const FiKdfBackend* backend){
    bool native_mode=mode==FI_RESTORE_NATIVE_MERGE||mode==FI_RESTORE_NATIVE_REPLACE;
    if(native_mode)mode=mode==FI_RESTORE_NATIVE_MERGE?FI_RESTORE_MERGE:FI_RESTORE_REPLACE;
    if((mode!=FI_RESTORE_EMPTY&&mode!=FI_RESTORE_MERGE&&mode!=FI_RESTORE_REPLACE)||!fi_store_valid_id(p)||!fi_store_valid_id(backup)||fi_vault_pending(s,p)||!fi_backup_recover(s,p,master)||fi_vault_import_pending(s,p))return FI_IO;
    char dest[80],stage[80],marker[80],path[112];fi_store_dir_path(dest,p);stage_path(stage,p);fi_store_marker_path(marker,p);backup_path(path,backup);
    if(mode==FI_RESTORE_EMPTY&&!dir_empty(s,dest))return FI_IO;
    BackupHeader h;_Alignas(4) uint8_t kek[32],source[32],key[32];uint8_t auth[32];
    File* f=storage_file_alloc(s);bool opened=storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING),staged=false,committed=false;
    FiResult result=FI_IO;size_t count=0;char imported[FI_MAX_ENTRIES][FI_ID];
    RestoreNativePlan* native=native_mode?calloc(1,sizeof *native):NULL;if(native_mode&&!native)goto end;
    if(!opened||storage_file_read(f,&h,sizeof h)!=sizeof h||memcmp(h.magic,"FIB1",4)||h.rounds<10000||h.rounds>2000000||h.count>FI_MAX_ENTRIES||storage_file_size(f)!=sizeof h+(uint64_t)h.count*sizeof(BackupRecord))goto end;
    if(!fi_store_derive(backend,pin,h.salt,h.rounds,kek,progress,context))goto end;
    FuriHalCryptoGCMState status=furi_hal_crypto_gcm_decrypt_and_verify(kek,h.nonce,h.source,16,h.wrapped,source,32,h.tag);
    if(status!=FuriHalCryptoGCMStateOk){result=status==FuriHalCryptoGCMStateAuthFailure?FI_BAD_PIN:FI_IO;goto end;}
    if(!backup_key(&h,source,key)||!backup_auth(&h,key,auth)||!fi_equal(auth,h.auth,32))goto end;
    if(mode==FI_RESTORE_EMPTY&&!dir_empty(s,dest))goto end;
    if(!clear_dir(s,stage)||!fi_store_mkdir_ok(s,stage))goto end;
    staged=true;if(!stage_copy(s,p,master,dest,stage,mode,&count))goto end;
    for(uint32_t i=0;i<h.count;i++){
        BackupRecord r;FiEntry e,old;uint8_t nonce[12],aad[52];char id[FI_ID],to[112];
        bool ok=storage_file_read(f,&r,sizeof r)==sizeof r;
        if(ok){memcpy(id,r.id,16);id[16]=0;backup_aad(&h,i+1,nonce,aad,r.id);
            ok=fi_store_valid_id(id)&&furi_hal_crypto_gcm_decrypt_and_verify(key,nonce,aad,sizeof aad,r.entry,(uint8_t*)&e,sizeof e,r.tag)==FuriHalCryptoGCMStateOk&&fi_store_entry_valid(&e)&&fi_entry_portable(e.kind);
            /* Snapshots legacy peuvent garder des octets au-delà d'un secret raccourci */
            if(ok&&(e.kind==FI_SECRET||e.kind==FI_STATIC))fi_wipe(e.key+e.key_len,sizeof e.key-e.key_len);
        }
        if(ok){for(uint32_t j=0;j<i;j++)if(!strcmp(imported[j],id))ok=false;memcpy(imported[i],id,FI_ID);}
        if(ok)ok=hotp_guard(s,dest,p,master,id,&e,mode==FI_RESTORE_MERGE)&&hotp_guard(s,stage,p,master,id,&e,true);
        if(ok){record_at(to,stage,id);FS_Error st=storage_common_stat(s,to,NULL);
            if(st==FSE_OK){
                bool protected;ok=fi_store_snapshot_read(s,to,p,id,master,&old,&protected);
                if(ok&&old.kind==FI_HOTP&&e.kind==FI_HOTP&&old.key_len==e.key_len&&fi_equal(old.key,e.key,e.key_len)&&old.digits==e.digits){
                    /* Garder metadata live, avancer seulement le compteur */
                    if(e.counter>old.counter){old.counter=e.counter;ok=fi_store_entry_write_at(s,to,p,id,master,&old);}
                }else if(ok&&!fi_equal(&old,&e,sizeof e)){ok=false;result=FI_CONFLICT;}
            }else if(st==FSE_NOT_EXIST&&count<FI_MAX_ENTRIES){ok=fi_store_entry_write_at(s,to,p,id,master,&e);if(ok)count++;}
            else ok=false;
        }
        if(ok&&native&&(e.kind==FI_SECRET||e.kind==FI_STATIC))memcpy(native->ids[native->imports++],id,FI_ID);
        fi_wipe(&r,sizeof r);fi_wipe(&e,sizeof e);fi_wipe(&old,sizeof old);if(!ok)goto end;
    }
    if(!storage_file_close(f)){opened=false;goto end;}opened=false;
    RestorePlan plan={.magic={'F','I','R','3'}};
    if(native&&native->imports)memcpy(plan.magic,"FIR4",4);
    if(!snapshot_digest(s,stage,p,master,plan.digest,&plan.count)||plan.count!=count||!plan_auth(p,master,&plan,plan.auth))goto end;
    /* Committed avant écriture marker ; marker partiel = fail closed, staging gardé */
    const void* record=&plan;size_t record_size=sizeof plan;
    if(native&&native->imports){native->base=plan;if(!native_plan_auth(master,native,native->auth))goto end;record=native;record_size=sizeof *native;}
    committed=true;File* m=storage_file_alloc(s);bool mo=storage_file_open(m,marker,FSAM_WRITE,FSOM_CREATE_NEW);
    bool ok=mo&&storage_file_write(m,record,record_size)==record_size&&storage_file_sync(m);
    if(mo&&!storage_file_close(m))ok=false;
    storage_file_free(m);
    /* Échec pré-commit synchrone = rollback possible ; marker non supprimé = garder staging */
    if(!ok){
        if(mo&&storage_common_remove(s,marker)==FSE_OK)committed=false;
        goto end;
    }
    if(!recover_staged(s,p,master))goto end;
    result=FI_OK;
end:
    if(opened)storage_file_close(f);
    storage_file_free(f);
    if(staged&&!committed)clear_dir(s,stage);
    if(native){fi_wipe(native,sizeof *native);free(native);}
    fi_wipe(&h,sizeof h);fi_wipe(kek,sizeof kek);fi_wipe(source,sizeof source);fi_wipe(key,sizeof key);fi_wipe(auth,sizeof auth);
    return result;
}

