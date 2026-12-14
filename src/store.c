#include "compact.h"
#ifdef FI_RUNTIME_SCOPE
#include "runtime/scope.h"
#endif
#include "store.h"
#include "backends/weave/backend.h"
#include "modules/store_private.h"
#ifdef FI_STORE_CORE
#define FI_STORE_PRIVATE
#else
#define FI_STORE_PRIVATE static
#endif
#include <furi_hal.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <stdlib.h>
#define TAG "FlipIAM"
FI_STORE_PRIVATE bool fi_store_restore_recover(Storage* s,const char* profile,const uint8_t master[32]);
FI_STORE_PRIVATE bool fi_store_resident_remove(Storage* s,const char* profile,const char* id);
FI_STORE_PRIVATE bool fi_store_blob_remove(Storage* s,const char* profile,const char* id);
static bool large_remove(Storage* s,const char* profile,const char* id);
static bool rsa_remove(Storage* s,const char* profile,const char* id);
FI_STORE_PRIVATE bool fi_store_resident_path(const char*,const char*,char[80],char[112]);
FI_STORE_PRIVATE bool fi_store_blob_path(const char*,const char*,char[80],char[112]);
FI_STORE_PRIVATE bool fi_store_large_path(const char*,const char*,char[80],char[112]);

FI_STORE_PRIVATE bool fi_store_ks_material(const char*,const char*,const uint8_t[32],char[33],uint8_t[32],uint8_t[32]);
FI_STORE_PRIVATE bool fi_store_ks_guard(Storage*,const char*,const char*,const uint8_t[32]);
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_valid_id(const char* id){
    if(!id)return false;
    for(unsigned i=0;i<16;i++)if(!id[i]||!strchr("0123456789abcdef",id[i]))return false;
    return id[16]==0;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_name_ok(const char* n){
    /* Scan borné ; strnlen non exporté par l'API FAP Flipper */
    size_t len=0;
    while(len<FI_NAME && n[len]!='\0')len++;
    if(!len||len==FI_NAME)return false;
    for(size_t i=0;i<len;i++)if((unsigned char)n[i]<32||(unsigned char)n[i]>126)return false;
    return true;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") void fi_store_id_new(char out[FI_ID]){
    uint8_t b[8];
    furi_hal_random_fill_buf(b,sizeof b);
    for(unsigned i=0;i<8;i++)snprintf(out+2*i,3,"%02x",b[i]);
}
static FI_CODE_SECTION(".fi_store") void meta_path(char* p,const char* id){
    snprintf(p,80,FI_INT "/%s.meta",id);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") void fi_store_dir_path(char* p,const char* id){
    snprintf(p,80,FI_EXT "/%s",id);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") void fi_store_entry_path(char* p,const char* prof,const char* id){
    snprintf(p,100,FI_EXT "/%s/%s.ent",prof,id);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_mkdir_ok(Storage* s,const char* p){
    return storage_simply_mkdir(s,p);
}
FI_CODE_SECTION(".fi_store") bool fi_init_storage(Storage* s){
    return fi_store_mkdir_ok(s,FI_INT)&&fi_store_mkdir_ok(s,"/ext/apps_data")&&fi_store_mkdir_ok(s,FI_EXT);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_read_exact(Storage* s,const char* path,void* dst,size_t n){
    File* f=storage_file_alloc(s);
    bool ok=false;
    if(f){
        bool opened=storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING);
        if(opened){
            uint8_t extra=0;
            ok=storage_file_size(f)==n&&storage_file_read(f,dst,n)==n&&storage_file_get_error(f)==FSE_OK&&
                storage_file_read(f,&extra,1)==0&&storage_file_get_error(f)==FSE_OK&&storage_file_size(f)==n;
            fi_wipe(&extra,sizeof extra);
            if(!storage_file_close(f))ok=false;
        }
        storage_file_free(f);
    }
    if(!ok)fi_wipe(dst,n);
    return ok;
}
/* Jamais écraser écriture en attente ; commit raté = investigation, pas rollback compteur */
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_write_atomic(Storage* s,const char* path,const void* src,size_t n){
    char temp[128];
    if(snprintf(temp,sizeof temp,"%s.tmp",path)>=(int)sizeof temp)return false;
    if(storage_common_stat(s,temp,NULL)!=FSE_NOT_EXIST)return false;
    File* f=storage_file_alloc(s);
    if(!f)return false;
    bool opened=storage_file_open(f,temp,FSAM_WRITE,FSOM_CREATE_NEW);
    bool ok=opened&&storage_file_write(f,src,n)==n&&storage_file_sync(f);
    bool closed=opened&&storage_file_close(f);
    storage_file_free(f);
    return ok&&closed&&storage_common_rename(s,temp,path)==FSE_OK;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_clean_path(Storage* s,const char* p){
    char tmp[128];
    if(snprintf(tmp,sizeof tmp,"%s.tmp",p)>=(int)sizeof tmp)return false;
    return storage_common_stat(s,tmp,NULL)==FSE_NOT_EXIST;
}
/* Correction UTC locale non secrète ; jamais ds les backups profil */
#define FI_CLOCK_PATH FI_INT "/clock.cfg"
FI_CODE_SECTION(".fi_store") bool fi_clock_read(Storage* s,int32_t* correction){
    *correction=FI_CLOCK_UNSET;
    if(!fi_store_clean_path(s,FI_CLOCK_PATH))return false;
    FS_Error state=storage_common_stat(s,FI_CLOCK_PATH,NULL);
    if(state==FSE_NOT_EXIST){*correction=0;return true;}
    uint8_t data[8];
    if(state!=FSE_OK||!fi_store_read_exact(s,FI_CLOCK_PATH,data,sizeof data)||memcmp(data,"FIT1",4))return false;
    uint32_t v=(uint32_t)data[4]|((uint32_t)data[5]<<8)|((uint32_t)data[6]<<16)|((uint32_t)data[7]<<24);
    if(v>2u*FI_TOTP_OFFSET_MAX)return false;
    *correction=(int32_t)v-FI_TOTP_OFFSET_MAX;return true;
}
FI_CODE_SECTION(".fi_store") bool fi_clock_configured(Storage* s){return storage_common_stat(s,FI_CLOCK_PATH,NULL)==FSE_OK;}
FI_CODE_SECTION(".fi_store") bool fi_clock_write(Storage* s,int32_t correction){
    if(correction < -FI_TOTP_OFFSET_MAX||correction>FI_TOTP_OFFSET_MAX)return false;
    uint32_t v=(uint32_t)(correction+FI_TOTP_OFFSET_MAX);
    uint8_t data[8]={'F','I','T','1',0,0,0,0};
    for(unsigned i=0;i<4;i++)data[4+i]=(uint8_t)(v>>(i*8u));
    /* Re-save local explicite peut jeter une écriture settings interrompue */
    FS_Error pending=storage_common_stat(s,FI_CLOCK_PATH ".tmp",NULL);
    if(pending!=FSE_NOT_EXIST&&(pending!=FSE_OK||storage_common_remove(s,FI_CLOCK_PATH ".tmp")!=FSE_OK))return false;
    int32_t check;
    return fi_store_write_atomic(s,FI_CLOCK_PATH,data,sizeof data)&&fi_clock_read(s,&check)&&check==correction;
}
/* FVT1 magic + entry ID + MAC domain/profil/entrée ; intent commit avant modif Weave */
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_meta") void fi_store_vault_path(char p[80],const char* id){snprintf(p,80,FI_INT "/%s.vault",id);}
FI_CODE_SECTION(".fi_vault_meta") bool fi_vault_pending(Storage* s,const char* profile){
    if(!fi_store_valid_id(profile))return true;
    char p[80];fi_store_vault_path(p,profile);
    return storage_common_stat(s,p,NULL)!=FSE_NOT_EXIST||!fi_store_clean_path(s,p);
}
static FI_CODE_SECTION(".fi_vault_meta") bool vault_record(const char* profile,const char* id,const uint8_t master[32],uint8_t record[52]){
    uint8_t context[36];memcpy(context,"FVT1",4);memcpy(context+4,profile,16);memcpy(context+20,id,16);
    memcpy(record,"FVT1",4);memcpy(record+4,id,16);
    bool ok=fi_hmac(FI_SHA256,master,32,context,sizeof context,record+20);fi_wipe(context,sizeof context);return ok;
}
FI_CODE_SECTION(".fi_vault_meta") FiVaultJournal fi_vault_journal_read(Storage* s,const char* profile,const uint8_t master[32],char id[FI_ID]){
    fi_wipe(id,FI_ID);if(!fi_store_valid_id(profile)||!master)return FI_VAULT_ERROR;
    char p[80],tmp[88];fi_store_vault_path(p,profile);snprintf(tmp,sizeof tmp,"%s.tmp",p);
    FS_Error state=storage_common_stat(s,p,NULL),temp=storage_common_stat(s,tmp,NULL);
    if(state==FSE_NOT_EXIST){
        if(temp==FSE_NOT_EXIST)return FI_VAULT_NONE;
        if(temp==FSE_OK&&storage_common_remove(s,tmp)==FSE_OK&&storage_common_stat(s,tmp,NULL)==FSE_NOT_EXIST)return FI_VAULT_NONE;
        return FI_VAULT_ERROR;
    }
    if(state!=FSE_OK||temp!=FSE_NOT_EXIST)return FI_VAULT_ERROR;
    uint8_t record[52]={0},expected[52]={0};
    bool ok=fi_store_read_exact(s,p,record,sizeof record)&&!memcmp(record,"FVT1",4);
    if(ok){memcpy(id,record+4,16);ok=fi_store_valid_id(id)&&vault_record(profile,id,master,expected)&&fi_equal(record,expected,sizeof record);}
    fi_wipe(record,sizeof record);fi_wipe(expected,sizeof expected);
    if(!ok)fi_wipe(id,FI_ID);
    return ok?FI_VAULT_READY:FI_VAULT_ERROR;
}
FI_CODE_SECTION(".fi_vault_meta") bool fi_vault_journal_begin(Storage* s,const char* profile,const char* id,const uint8_t master[32]){
    if(!fi_store_valid_id(profile)||!fi_store_valid_id(id)||!master||fi_vault_pending(s,profile)||fi_vault_import_pending(s,profile)||fi_restore_pending(s,profile))return false;
    char p[80],check[FI_ID];fi_store_vault_path(p,profile);uint8_t record[52]={0};
    bool ok=vault_record(profile,id,master,record)&&fi_store_write_atomic(s,p,record,sizeof record)&&
        fi_vault_journal_read(s,profile,master,check)==FI_VAULT_READY&&!strcmp(check,id);
    fi_wipe(record,sizeof record);fi_wipe(check,sizeof check);return ok;
}
FI_CODE_SECTION(".fi_vault_meta") bool fi_vault_journal_finish(Storage* s,const char* profile,const char* id,const uint8_t master[32]){
    char check[FI_ID],p[80];
    bool ok=fi_store_valid_id(id)&&fi_vault_journal_read(s,profile,master,check)==FI_VAULT_READY&&!strcmp(check,id);
    fi_wipe(check,sizeof check);if(!ok)return false;
    fi_store_vault_path(p,profile);return storage_common_remove(s,p)==FSE_OK&&!fi_vault_pending(s,profile);
}
/* Records activation internes (hors SD) ; FVN1 séparé de FVT1 */
static FiVaultRead native_read;
static void* native_context;
FI_CODE_SECTION(".fi_vault_meta") void fi_vault_bind(FiVaultRead read,void* context){native_read=read;native_context=read?context:NULL;}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_meta") void fi_store_native_dir(char path[80],const char* profile){snprintf(path,80,FI_INT "/%s.native",profile);}
static FI_CODE_SECTION(".fi_vault_meta") void native_path(char path[112],const char* profile,const char* id){snprintf(path,112,FI_INT "/%s.native/%s.ref",profile,id);}
static FI_CODE_SECTION(".fi_vault_meta") bool native_record(const char* profile,const char* id,const uint8_t master[32],uint8_t record[52]){
    uint8_t data[36];memcpy(data,"FVN1",4);memcpy(data+4,profile,16);memcpy(data+20,id,16);
    memcpy(record,"FVN1",4);memcpy(record+4,id,16);
    bool ok=fi_hmac(FI_SHA256,master,32,data,sizeof data,record+20);fi_wipe(data,sizeof data);return ok;
}
static bool crud_intent(Storage* s,const char* p,const char* id,const uint8_t master[32]);
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_meta") bool fi_store_legacy_intent(Storage* s,const char* p,const char* id,const uint8_t master[32]){
    char pending[FI_ID];return fi_vault_journal_read(s,p,master,pending)==FI_VAULT_READY&&!strcmp(pending,id);
}
static FI_CODE_SECTION(".fi_vault_meta") bool native_intent(Storage* s,const char* p,const char* id,const uint8_t master[32]){
    return crud_intent(s,p,id,master)||fi_store_legacy_intent(s,p,id,master);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_meta") bool fi_store_native_absent(Storage* s,const char* p,const char* id){
    char path[112];native_path(path,p,id);return fi_store_clean_path(s,path)&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST;
}
FI_CODE_SECTION(".fi_vault_meta") FiVaultJournal fi_vault_native_state(Storage* s,const char* p,const char* id,const uint8_t master[32]){
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!master)return FI_VAULT_ERROR;
    char path[112];native_path(path,p,id);if(!fi_store_clean_path(s,path))return FI_VAULT_ERROR;
    FS_Error state=storage_common_stat(s,path,NULL);if(state==FSE_NOT_EXIST)return FI_VAULT_NONE;if(state!=FSE_OK)return FI_VAULT_ERROR;
    uint8_t record[52],expected[52];bool ok=fi_store_read_exact(s,path,record,sizeof record)&&native_record(p,id,master,expected)&&fi_equal(record,expected,sizeof record);
    fi_wipe(record,sizeof record);fi_wipe(expected,sizeof expected);return ok?FI_VAULT_READY:FI_VAULT_ERROR;
}
FI_CODE_SECTION(".fi_vault_meta") bool fi_vault_native_any(Storage* s,const char* p){
    if(!fi_store_valid_id(p))return true;
    char dir[80],name[80];fi_store_native_dir(dir,p);FS_Error state=storage_common_stat(s,dir,NULL);
    if(state==FSE_NOT_EXIST)return false;
    if(state!=FSE_OK)return true;
    File* d=storage_file_alloc(s);FileInfo info;bool opened=storage_dir_open(d,dir),any=true;
    if(opened){any=storage_dir_read(d,&info,name,sizeof name)||storage_file_get_error(d)!=FSE_NOT_EXIST;storage_dir_close(d);}
    storage_file_free(d);return any;
}
FI_CODE_SECTION(".fi_vault_meta") bool fi_vault_native_recover_marker(Storage* s,const char* p,const char* id,const uint8_t master[32]){
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!native_intent(s,p,id,master))return false;
    char path[112],tmp[128];native_path(path,p,id);snprintf(tmp,sizeof tmp,"%s.tmp",path);
    FS_Error state=storage_common_stat(s,tmp,NULL);if(state==FSE_NOT_EXIST)return true;
    /* Seul un marker d'activation non commit peut être supprimé */
    return state==FSE_OK&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST&&storage_common_remove(s,tmp)==FSE_OK&&fi_store_clean_path(s,path);
}
FI_CODE_SECTION(".fi_vault_meta") bool fi_vault_native_set(Storage* s,const char* p,const char* id,const uint8_t master[32],bool active){
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!native_intent(s,p,id,master))return false;
    FiVaultJournal state=fi_vault_native_state(s,p,id,master);if(state==FI_VAULT_ERROR)return false;
    char path[112],dir[80];native_path(path,p,id);fi_store_native_dir(dir,p);
    if(!active)return state==FI_VAULT_NONE||(storage_common_remove(s,path)==FSE_OK&&fi_store_native_absent(s,p,id));
    if(state==FI_VAULT_READY)return true;
    uint8_t record[52];bool ok=native_record(p,id,master,record)&&fi_store_mkdir_ok(s,dir)&&fi_store_write_atomic(s,path,record,sizeof record)&&fi_vault_native_state(s,p,id,master)==FI_VAULT_READY;
    fi_wipe(record,sizeof record);return ok;
}
/* Vérif chaque réf interne, même si entrée SD disparue */
FI_CODE_SECTION(".fi_vault_meta") bool fi_vault_native_index_valid(Storage* s,const char* p,const uint8_t master[32]){
    if(!fi_store_valid_id(p)||!master)return false;
    char dir[80],name[80],path[100];fi_store_native_dir(dir,p);FS_Error state=storage_common_stat(s,dir,NULL);
    if(state==FSE_NOT_EXIST)return true;
    if(state!=FSE_OK)return false;
    File* d=storage_file_alloc(s);FileInfo info;bool ok=storage_dir_open(d,dir);size_t n=0;
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        if(++n>FI_MAX_ENTRIES||strlen(name)!=20||strcmp(name+16,".ref")){ok=false;break;}
        name[16]=0;ok=fi_vault_native_state(s,p,name,master)==FI_VAULT_READY;
        if(ok){fi_store_entry_path(path,p,name);ok=fi_store_clean_path(s,path)&&storage_common_stat(s,path,NULL)==FSE_OK;}
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);return ok;
}
static FI_CODE_SECTION(".fi_vault_meta") bool meta_valid(const FiMeta* m){
    return !memcmp(m->magic,"FIM1",4)&&fi_store_name_ok(m->name)&&m->rounds>=10000&&m->rounds<=2000000&&m->auto_lock<=3600;
}
/* Tmp complet synchro ; même clé = compteur seul ; changement PIN jamais deviné */
static FI_CODE_SECTION(".fi_vault_meta") bool meta_recover(Storage* s,const char* id){
    char p[80],tmp[88];
    meta_path(p,id);
    snprintf(tmp,sizeof tmp,"%s.tmp",p);
    FS_Error pending=storage_common_stat(s,tmp,NULL);
    if(pending==FSE_NOT_EXIST)return true;
    if(pending!=FSE_OK)return false;
    FiMeta t,c;
    bool ok=fi_store_read_exact(s,tmp,&t,sizeof t)&&meta_valid(&t);
    if(ok){
        FS_Error live=storage_common_stat(s,p,NULL);
        if(live==FSE_OK){
            ok=fi_store_read_exact(s,p,&c,sizeof c)&&meta_valid(&c)&&!memcmp(t.salt,c.salt,sizeof t.salt)&&
                !memcmp(t.nonce,c.nonce,sizeof t.nonce)&&!memcmp(t.wrapped,c.wrapped,sizeof t.wrapped)&&
                !memcmp(t.tag,c.tag,sizeof t.tag)&&t.rounds==c.rounds;
        }else ok=live==FSE_NOT_EXIST;
    }
    fi_wipe(&t,sizeof t);fi_wipe(&c,sizeof c);
    return ok&&storage_common_rename(s,tmp,p)==FSE_OK;
}
FI_CODE_SECTION(".fi_vault_meta") bool fi_meta_read(Storage* s,const char* id,FiMeta* m){
    if(!fi_store_valid_id(id))return false;
    char p[80];
    meta_path(p,id);
    return meta_recover(s,id)&&fi_store_clean_path(s,p)&&fi_store_read_exact(s,p,m,sizeof *m)&&meta_valid(m);
}
FI_CODE_SECTION(".fi_profiles") bool fi_meta_write(Storage* s,const char* id,const FiMeta* m){
    if(!fi_store_valid_id(id))return false;
    char p[80];
    meta_path(p,id);
    return fi_store_write_atomic(s,p,m,sizeof *m);
}
FI_CODE_SECTION(".fi_profiles") bool fi_profiles(Storage* s,FiProfile* out,size_t cap,size_t* count){
    bool retry=true;
    for(;;) {
        *count=0;
        char orphan[FI_ID]= {0};
        File* d=storage_file_alloc(s);
        bool ok=storage_dir_open(d,FI_INT);
        char name[80];
        FileInfo info;
        while(ok&&storage_dir_read(d,&info,name,sizeof name)) {
            if(strlen(name)==25&&!strcmp(name+16,".meta.tmp")&&!orphan[0]) {
                name[16]=0;
                if(fi_store_valid_id(name))memcpy(orphan,name,17);
                continue;
            }
            if(strlen(name)!=21||strcmp(name+16,".meta"))continue;
            name[16]=0;
            if(!fi_store_valid_id(name)||*count==cap) {
                ok=false;
                break;
            }
            FiMeta m;
            /* 1 profil illisible ne doit pas cacher les autres */
            if(!fi_meta_read(s,name,&m))continue;
            strcpy(out[*count].id,name);
            strcpy(out[*count].name,m.name);
            (*count)++;
        }
        if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
        storage_dir_close(d);
        storage_file_free(d);
        /* Récup seulement après fermeture du dossier, puis relister */
        if(ok&&orphan[0]&&retry&&meta_recover(s,orphan)) {
            retry=false;
            continue;
        }
        return ok;
    }
}
FI_CODE_SECTION(".fi_profiles") uint32_t fi_delay(uint32_t f){
    static const uint32_t delays[]= {
        0,0,0,0,5,30,60,300,900,3600,21600,86400
    };
    return delays[f>11?11:f];
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_profiles") bool fi_store_derive(const FiKdfBackend* backend,const char pin[6],const uint8_t salt[16],uint32_t rounds,
                   uint8_t out[32],FiKdfProgress progress,void* context){
    return backend&&backend->derive?backend->derive(backend->provider,pin,salt,rounds,out,progress,context):
        fi_kdf_progress(pin,salt,rounds,out,progress,context);
}
static FI_CODE_SECTION(".fi_profiles") bool wrap(const char* id,const char pin[6],FiMeta* m,const uint8_t master[32],FiKdfProgress progress,void* context,const FiKdfBackend* backend){
    _Alignas(4) uint8_t kek[32];
    furi_hal_random_fill_buf(m->salt,16);
    furi_hal_random_fill_buf(m->nonce,12);
    if(m->rounds<FI_ROUNDS)m->rounds=FI_ROUNDS;
    FURI_LOG_I(TAG,"Deriving PIN key");
    bool ok=fi_store_derive(backend,pin,m->salt,m->rounds,kek,progress,context);
    if(ok) {
        FURI_LOG_I(TAG,"Wrapping profile key");
        ok=furi_hal_crypto_gcm_encrypt_and_tag(kek,m->nonce,(const uint8_t*)id,16,master,m->wrapped,32,m->tag)==FuriHalCryptoGCMStateOk;
    }
    fi_wipe(kek,sizeof kek);
    return ok;
}
FI_CODE_SECTION(".fi_profiles") bool fi_create_progress(Storage* s,const char* name,const char pin[6],FiProfile* p,uint8_t master[32],FiKdfProgress progress,void* context,const FiKdfBackend* backend){
    fi_wipe(master,32);
    if(!fi_store_name_ok(name))return false;
    FiMeta m= {
        0
    };
    memcpy(m.magic,"FIM1",4);
    strcpy(m.name,name);
    m.auto_lock=60;
    char path[80];
    fi_store_id_new(p->id);
    meta_path(path,p->id);
    if(storage_common_stat(s,path,NULL)!=FSE_NOT_EXIST)return false;
    fi_store_dir_path(path,p->id);
    if(storage_common_mkdir(s,path)!=FSE_OK)return false;
    furi_hal_random_fill_buf(master,32);
    bool ok=wrap(p->id,pin,&m,master,progress,context,backend);
    if(ok) {
        FURI_LOG_I(TAG,"Committing profile metadata");
        ok=fi_meta_write(s,p->id,&m);
    }
    if(ok)strcpy(p->name,name);
    else fi_wipe(master,32);
    fi_wipe(&m,sizeof m);
    return ok;
}
/* Tentative persistée AVANT KDF, même si PIN bon ; coupure = pas de retry gratuit */
FI_CODE_SECTION(".fi_profiles") FiResult fi_unlock_progress(Storage* s,const char* id,const char pin[6],uint8_t master[32],uint32_t* failed,FiKdfProgress progress,void* context,const FiKdfBackend* backend){
    FiMeta m;
    _Alignas(4) uint8_t kek[32];
    fi_wipe(master,32);
    if(!fi_meta_read(s,id,&m))return FI_IO;
    if(m.failed<UINT32_MAX)m.failed++;
    *failed=m.failed;
    if(!fi_meta_write(s,id,&m))return FI_IO;
    FURI_LOG_I(TAG,"Deriving PIN key");
    if(!fi_store_derive(backend,pin,m.salt,m.rounds,kek,progress,context)) {
        fi_wipe(kek,32);
        return FI_IO;
    }
    FURI_LOG_I(TAG,"Unwrapping profile key");
    FuriHalCryptoGCMState status=furi_hal_crypto_gcm_decrypt_and_verify(kek,m.nonce,(const uint8_t*)id,16,m.wrapped,master,32,m.tag);
    fi_wipe(kek,32);
    if(status!=FuriHalCryptoGCMStateOk) {
        fi_wipe(master,32);
        return status==FuriHalCryptoGCMStateAuthFailure?FI_BAD_PIN:FI_IO;
    }
    if(!fi_store_restore_recover(s,id,master)){fi_wipe(master,32);return FI_IO;}
    m.failed=0;
    if(!fi_meta_write(s,id,&m)) {
        fi_wipe(master,32);
        return FI_IO;
    }
    *failed=0;
    return FI_OK;
}
FI_CODE_SECTION(".fi_profiles") bool fi_rewrap_progress(Storage* s,const char* id,const char pin[6],const uint8_t master[32],FiKdfProgress progress,void* context,const FiKdfBackend* backend){
    FiMeta m;
    if(!fi_meta_read(s,id,&m))return false;
    bool ok=wrap(id,pin,&m,master,progress,context,backend)&&fi_meta_write(s,id,&m);
    fi_wipe(&m,sizeof m);
    return ok;
}
FI_CODE_SECTION(".fi_profiles") bool fi_create(Storage* s,const char* name,const char pin[6],FiProfile* p,uint8_t master[32]){
    return fi_create_progress(s,name,pin,p,master,NULL,NULL,NULL);
}
FI_CODE_SECTION(".fi_profiles") FiResult fi_unlock(Storage* s,const char* id,const char pin[6],uint8_t master[32],uint32_t* failed){
    return fi_unlock_progress(s,id,pin,master,failed,NULL,NULL,NULL);
}
FI_CODE_SECTION(".fi_profiles") bool fi_rewrap(Storage* s,const char* id,const char pin[6],const uint8_t master[32]){
    return fi_rewrap_progress(s,id,pin,master,NULL,NULL,NULL);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_meta") void fi_store_ks_dir(char path[80],const char* p){snprintf(path,80,FI_INT "/%s.keys",p);}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_meta") void fi_store_ks_path(char path[112],const char* p,const char* id){snprintf(path,112,FI_INT "/%s.keys/%s.ref",p,id);}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_meta") bool fi_store_ks_absent(Storage* s,const char* p,const char* id){char path[112];fi_store_ks_path(path,p,id);return fi_store_clean_path(s,path)&&storage_common_stat(s,path,NULL)==FSE_NOT_EXIST;}
FI_CODE_SECTION(".fi_store") bool fi_keystore_any(Storage* s,const char* p){
    if(!fi_store_valid_id(p))return true;
    char dir[80],name[80];fi_store_ks_dir(dir,p);FS_Error state=storage_common_stat(s,dir,NULL);
    if(state==FSE_NOT_EXIST)return false;
    if(state!=FSE_OK)return true;
    File* d=storage_file_alloc(s);FileInfo info;bool any=true;
    if(storage_dir_open(d,dir)){any=storage_dir_read(d,&info,name,sizeof name)||storage_file_get_error(d)!=FSE_NOT_EXIST;storage_dir_close(d);}
    storage_file_free(d);return any;
}
FI_CODE_SECTION(".fi_store") bool fi_delete_profile(Storage* s,const char* id){
    if(!fi_store_valid_id(id)||fi_vault_pending(s,id)||fi_vault_import_pending(s,id)||fi_restore_pending(s,id)||fi_vault_native_any(s,id)||fi_keystore_any(s,id))return false;
    char kd[80];fi_store_ks_dir(kd,id);FS_Error kstate=storage_common_stat(s,kd,NULL);
    if(kstate!=FSE_NOT_EXIST&&(kstate!=FSE_OK||storage_common_remove(s,kd)!=FSE_OK))return false;
    char p[80];
    fi_store_native_dir(p,id);FS_Error native=storage_common_stat(s,p,NULL);
    if(native!=FSE_NOT_EXIST&&(native!=FSE_OK||storage_common_remove(s,p)!=FSE_OK))return false;
    meta_path(p,id);
    if(!fi_store_clean_path(s,p)||storage_common_remove(s,p)!=FSE_OK)return false;
    fi_store_dir_path(p,id);
    bool ok=storage_simply_remove_recursive(s,p);
    snprintf(p,sizeof p,FI_INT "/%s.restore",id);
    FS_Error marker=storage_common_stat(s,p,NULL);
    ok=ok&&(marker==FSE_NOT_EXIST||(marker==FSE_OK&&storage_common_remove(s,p)==FSE_OK));
    snprintf(p,sizeof p,FI_EXT "/%s.stage",id);
    FS_Error stage=storage_common_stat(s,p,NULL);
    ok=ok&&(stage==FSE_NOT_EXIST||(stage==FSE_OK&&storage_simply_remove_recursive(s,p)));
    snprintf(p,sizeof p,FI_INT "/%s.hotp",id);
    FS_Error ledger=storage_common_stat(s,p,NULL);
    ok=ok&&(ledger==FSE_NOT_EXIST||(ledger==FSE_OK&&storage_simply_remove_recursive(s,p)));
    snprintf(p,sizeof p,FI_INT "/%s.u2f",id);
    FS_Error hints=storage_common_stat(s,p,NULL);
    ok=ok&&(hints==FSE_NOT_EXIST||(hints==FSE_OK&&storage_simply_remove_recursive(s,p)));
    snprintf(p,sizeof p,FI_EXT "/%s.certs",id);
    FS_Error certs=storage_common_stat(s,p,NULL);
    ok=ok&&(certs==FSE_NOT_EXIST||(certs==FSE_OK&&storage_simply_remove_recursive(s,p)));
    snprintf(p,sizeof p,FI_CERT_PENDING_FMT,id);
    FS_Error incoming=storage_common_stat(s,p,NULL);
    ok=ok&&(incoming==FSE_NOT_EXIST||(incoming==FSE_OK&&storage_common_remove(s,p)==FSE_OK));
    snprintf(p,sizeof p,FI_UPLOAD_TEMP_FMT,id);
    incoming=storage_common_stat(s,p,NULL);
    ok=ok&&(incoming==FSE_NOT_EXIST||(incoming==FSE_OK&&storage_common_remove(s,p)==FSE_OK));
    snprintf(p,sizeof p,FI_EXT "/%s.rsa",id);
    FS_Error rsa=storage_common_stat(s,p,NULL);
    return ok&&(rsa==FSE_NOT_EXIST||(rsa==FSE_OK&&storage_simply_remove_recursive(s,p)));
}

FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") void fi_store_aad_make(uint8_t aad[36],const char* p,const char* id){
    memcpy(aad,"FIE1",4);
    memcpy(aad+4,p,16);
    memcpy(aad+20,id,16);
}
FI_CODE_SECTION(".fi_store") bool fi_entry_portable(uint8_t kind){return kind==FI_TOTP||kind==FI_HOTP||kind==FI_SECRET||kind==FI_STATIC||kind==FI_CHALLENGE;}
FI_CODE_SECTION(".fi_store") size_t fi_rsa_width(const FiEntry* e){
    if(!e||e->key_len!=32||!((e->kind==FI_PKI&&!e->alg)||(e->kind==FI_PIV&&e->alg<=FI_PIV_9D)||(e->kind==FI_OPENPGP&&e->alg<=FI_PGP_DEC)))return 0;
    return e->reserved[0]==FI_RSA_2048?256u:e->reserved[0]==FI_RSA_3072?384u:0u;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_entry_valid(const FiEntry* e){
    if(!fi_store_name_ok(e->name)||!e->key_len||e->key_len>sizeof e->key)return false;
    if(e->kind==FI_SECRET||e->kind==FI_STATIC) {
        for(size_t i=0;i<e->key_len;i++)if(e->key[i]<32||e->key[i]>126)return false;
        return true;
    }
    if(e->kind==FI_FIDO||e->kind==FI_SSH_SK){
        if(e->reserved[3]>FI_FIDO_BLOB_MAX+1u||(e->alg==FI_FIDO_U2F_ALG&&e->reserved[3]))return false;
        if(e->reserved[0]==FI_FIDO_RESIDENT&&(e->alg==FI_FIDO_U2F_ALG||!e->reserved[1]||e->reserved[1]>FI_FIDO_USER_MAX))return false;
        if(fi_keystore_ref(e)&&(e->digits||e->period||e->reserved[4]||e->reserved[5]||
            (e->reserved[0]&&e->reserved[0]!=FI_FIDO_RESIDENT)||(!e->reserved[0]&&e->reserved[1])||
            (e->reserved[2]&&e->reserved[2]!=0x48u)||(e->alg==FI_FIDO_U2F_ALG&&e->reserved[2])||
            (e->alg==FI_FIDO_U2F_ALG?e->counter>UINT32_MAX:e->counter!=0)))return false;
        return e->key_len==96&&(e->alg==0||e->alg==FI_FIDO_EDDSA_ALG||(e->kind==FI_FIDO&&e->alg==FI_FIDO_U2F_ALG));
    }
    if(fi_keystore_ref(e)){
        uint8_t zero[65]={0},flags[7]={0,0,0,0,0,0,FI_PKI_NATIVE};
        bool role=(e->kind==FI_PKI&&!e->alg)||(e->kind==FI_PIV&&e->alg<=FI_PIV_9D)||(e->kind==FI_OPENPGP&&e->alg<=FI_PGP_DEC);
        flags[0]=e->reserved[0];
        if(!role||e->digits||(e->kind!=FI_OPENPGP&&e->period)||e->counter||!fi_equal(e->reserved,flags,7))return false;
        if(!flags[0])return e->key_len==65&&(e->key[0]==4||fi_equal(e->key,zero,65))&&fi_equal(e->key+65,zero,31);
        return !fi_keystore_derive_role(e->kind,e->alg)&&e->key_len==32&&fi_equal(e->key+32,zero,64)&&
            (fi_rsa_width(e)||(e->kind==FI_OPENPGP&&flags[0]==FI_PGP_ED25519));
    }
    if(e->kind==FI_OPENPGP)return fi_rsa_width(e)||(e->key_len==96&&e->alg<=FI_PGP_DEC&&!e->reserved[0])||(e->key_len==64&&e->alg<=FI_PGP_AUTH&&e->reserved[0]==FI_PGP_ED25519);
    if(e->kind==FI_PIV)return e->key_len==32&&e->alg<=FI_PIV_9D&&(!e->reserved[0]||fi_rsa_width(e));
    if(e->kind==FI_PKI)return e->key_len==32&&!e->alg&&e->reserved[6]!=FI_PKI_NATIVE&&(!e->reserved[0]||fi_rsa_width(e));
    if(e->kind==FI_YUBICO)return e->key_len>=23&&e->key_len<=38&&e->counter<=FI_YUBICO_SESSION_MAX;
    if(e->kind==FI_CHALLENGE)return e->key_len==20&&e->alg==FI_SHA1;
    int32_t offset; if(e->kind==FI_TOTP&&!fi_totp_offset(e,&offset))return false;
    return (e->kind==FI_TOTP||e->kind==FI_HOTP)&&fi_digest_size(e->alg)&&e->digits>=6&&e->digits<=8&&e->period>=1&&e->period<=86400&&(e->kind!=FI_HOTP||e->alg==FI_SHA1);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") void fi_store_marker_path(char path[80],const char* id){snprintf(path,80,FI_INT "/%s.restore",id);}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_no_pending_restore(Storage* s,const char* id){char path[80];fi_store_marker_path(path,id);return storage_common_stat(s,path,NULL)==FSE_NOT_EXIST;}
FI_CODE_SECTION(".fi_store") bool fi_restore_pending(Storage* s,const char* profile){return !fi_store_valid_id(profile)||!fi_store_no_pending_restore(s,profile);}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_entry_read_raw(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e){
    DiskEntry d;
    uint8_t aad[36];
    fi_store_aad_make(aad,p,id);
    bool ok=fi_store_read_exact(s,path,&d,sizeof d)&&!memcmp(d.magic,"FIE1",4)&&furi_hal_crypto_gcm_decrypt_and_verify(master,d.nonce,aad,sizeof aad,d.data,(uint8_t*)e,sizeof *e,d.tag)==FuriHalCryptoGCMStateOk&&fi_store_entry_valid(e);
    fi_wipe(&d,sizeof d);
    if(!ok)fi_wipe(e,sizeof *e);
    else if(e->kind==FI_SECRET||e->kind==FI_STATIC)fi_wipe(e->key+e->key_len,sizeof e->key-e->key_len);
    return ok;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_entry_read_at(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e){
    if(!fi_store_clean_path(s,path)){fi_wipe(e,sizeof *e);return false;}
    return fi_store_entry_read_raw(s,path,p,id,master,e);
}
/* Récup seulement si réf native non commit ; sinon suppression explicite */
static FI_CODE_SECTION(".fi_keys_meta") bool ks_recover_temps(Storage* s,const char* p,const uint8_t master[32]){
    char dir[80],name[80],path[100],tmp[128];fi_store_dir_path(dir,p);
    for(size_t attempt=0;attempt<=FI_MAX_ENTRIES;attempt++){
        File* d=storage_file_alloc(s);FileInfo info;bool ok=storage_dir_open(d,dir),found=false;
        while(ok&&storage_dir_read(d,&info,name,sizeof name)){
            if(strlen(name)==24&&!strcmp(name+16,".ent.tmp")){name[16]=0;found=true;break;}
        }
        if(ok&&!found&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
        storage_dir_close(d);storage_file_free(d);
        if(!ok||!found)return ok;
        if(attempt==FI_MAX_ENTRIES||!fi_store_valid_id(name))return false;
        fi_store_entry_path(path,p,name);snprintf(tmp,sizeof tmp,"%s.tmp",path);
        FS_Error state=storage_common_stat(s,path,NULL);FiEntry e={0},candidate={0};
        bool recoverable=fi_store_entry_read_raw(s,tmp,p,name,master,&candidate)&&fi_keystore_ready(&candidate)&&!fi_fido_kind(&candidate);
        fi_wipe(&candidate,sizeof candidate);
        if(recoverable)return false; /* Exige vérif native authentifiée */
        if(state==FSE_OK)ok=fi_store_entry_read_raw(s,path,p,name,master,&e);
        else if(state==FSE_NOT_EXIST&&fi_store_ks_absent(s,p,name))ok=fi_store_entry_read_raw(s,tmp,p,name,master,&e);
        else ok=false;
        ok=ok&&fi_keystore_ref(&e)&&(!fi_keystore_ready(&e)||(state==FSE_OK&&fi_fido_kind(&e)));fi_wipe(&e,sizeof e);
        if(!ok||storage_common_remove(s,tmp)!=FSE_OK||!fi_store_clean_path(s,path))return false;
    }
    return false;
}
/* Ledger HOTP high-water en interne (pas SD) ; OTP jamais réutilisé */
#define FI_HOTP_LEDGER_MAX 128u
static FI_CODE_SECTION(".fi_counters") const char* counter_magic(const FiEntry* e){return e->kind==FI_HOTP?"FIH1":e->kind==FI_YUBICO?"FIY1":"FIU1";}
static FI_CODE_SECTION(".fi_counters") bool hotp_ledger_path(const char* p,const uint8_t master[32],const FiEntry* e,char dir[80],char path[112],uint8_t fingerprint[32]){
    uint8_t msg[100];size_t key_size=e->kind==FI_YUBICO?22u:e->key_len;
    memcpy(msg,counter_magic(e),4);memcpy(msg+4,e->key,key_size);
    bool ok=fi_hmac(FI_SHA256,master,32,msg,4u+key_size,fingerprint);fi_wipe(msg,sizeof msg);
    if(!ok)return false;
    char name[33];for(size_t i=0;i<16;i++)snprintf(name+i*2,3,"%02x",fingerprint[i]);
    snprintf(dir,80,FI_INT "/%.16s.hotp",p);snprintf(path,112,FI_INT "/%.16s.hotp/%.32s.ctr",p,name);return true;
}
static FI_CODE_SECTION(".fi_counters") bool hotp_ledger_room(Storage* s,const char* dir){
    File* d=storage_file_alloc(s);FileInfo info;char name[80];size_t count=0;bool ok=storage_dir_open(d,dir);
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        if(strlen(name)!=36||strcmp(name+32,".ctr")||++count>=FI_HOTP_LEDGER_MAX){ok=false;break;}
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);return ok;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_counters") bool fi_store_hotp_ledger(Storage* s,const char* p,const uint8_t master[32],FiEntry* e,bool advance){
    if(e->kind!=FI_HOTP&&e->kind!=FI_YUBICO&&!(e->kind==FI_FIDO&&e->alg==FI_FIDO_U2F_ALG))return true;
    if(fi_keystore_ref(e)&&!fi_keystore_ready(e))return !advance;
    char dir[80],path[112];uint8_t fingerprint[32],record[76],tag[32];
    bool ok=hotp_ledger_path(p,master,e,dir,path,fingerprint);uint64_t high=0;
    if(!ok)goto end;
    FS_Error state=storage_common_stat(s,path,NULL);bool existing=state==FSE_OK;
    if((state!=FSE_OK&&state!=FSE_NOT_EXIST)||!fi_store_clean_path(s,path)){ok=false;goto end;}
    if(existing){
        ok=fi_store_read_exact(s,path,record,sizeof record)&&!memcmp(record,counter_magic(e),4)&&fi_equal(record+4,fingerprint,32)&&fi_hmac(FI_SHA256,master,32,record,44,tag)&&fi_equal(tag,record+44,32);
        if(!ok)goto end;
        for(unsigned i=0;i<8;i++)high=(high<<8)|record[36+i];
    }
    if((e->kind==FI_FIDO&&high>UINT32_MAX)||(e->kind==FI_YUBICO&&high>FI_YUBICO_SESSION_MAX)){ok=false;goto end;}
    if(e->counter<high)e->counter=high;
    if(!advance||(existing&&e->counter==high))goto end;
    if(!existing&&(!fi_store_mkdir_ok(s,dir)||!hotp_ledger_room(s,dir))){ok=false;goto end;}
    memcpy(record,counter_magic(e),4);memcpy(record+4,fingerprint,32);
    for(unsigned i=0;i<8;i++)record[36+i]=(uint8_t)(e->counter>>(56-i*8));
    ok=fi_hmac(FI_SHA256,master,32,record,44,tag);
    if(ok){memcpy(record+44,tag,32);ok=fi_store_write_atomic(s,path,record,sizeof record);}
end:
    fi_wipe(record,sizeof record);fi_wipe(fingerprint,sizeof fingerprint);fi_wipe(tag,sizeof tag);return ok;
}
/* FIE2 domaine AEAD indép., commitment keyed plutôt qu'un secret */
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_io") bool fi_store_vault_commitment(const char* p,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t tag[32]){
    uint8_t data[134]={0};memcpy(data,"FIE2",4);memcpy(data+4,p,16);memcpy(data+20,id,16);
    data[36]=e->kind;data[37]=e->key_len;memcpy(data+38,e->key,e->key_len);
    bool ok=fi_hmac(FI_SHA256,master,32,data,38u+e->key_len,tag);fi_wipe(data,sizeof data);return ok;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_io") bool fi_store_vault_ref_read(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e){
    DiskEntry d;uint8_t aad[36];fi_store_aad_make(aad,p,id);memcpy(aad,"FIE2",4);
    bool ok=fi_store_read_exact(s,path,&d,sizeof d)&&!memcmp(d.magic,"FIE2",4)&&
        furi_hal_crypto_gcm_decrypt_and_verify(master,d.nonce,aad,sizeof aad,d.data,(uint8_t*)e,sizeof *e,d.tag)==FuriHalCryptoGCMStateOk&&
        fi_store_name_ok(e->name)&&(e->kind==FI_SECRET||e->kind==FI_STATIC)&&e->key_len&&e->key_len<=sizeof e->key;
    if(ok)for(size_t i=32;i<sizeof e->key;i++)if(e->key[i])ok=false;
    fi_wipe(&d,sizeof d);if(!ok)fi_wipe(e,sizeof *e);return ok;
}
static FI_CODE_SECTION(".fi_vault_io") bool vault_resolve(const char* p,const char* id,const uint8_t master[32],FiEntry* e,bool reference){
    uint8_t expected[32]={0},actual[32]={0};if(reference){memcpy(expected,e->key,32);fi_wipe(e->key,sizeof e->key);}
    bool ok=native_read&&native_read(native_context,p,id,master,e,reference)&&fi_store_entry_valid(e);
    if(ok&&reference)ok=fi_store_vault_commitment(p,id,master,e,actual)&&fi_equal(expected,actual,32);
    fi_wipe(expected,sizeof expected);fi_wipe(actual,sizeof actual);if(!ok)fi_wipe(e,sizeof *e);return ok;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_io") bool fi_store_vault_source(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e,bool active,bool* reference){
    *reference=false;
    if(fi_store_entry_read_raw(s,path,p,id,master,e))return (e->kind==FI_SECRET||e->kind==FI_STATIC)&&(!active||vault_resolve(p,id,master,e,false));
    if(!active||!fi_store_vault_ref_read(s,path,p,id,master,e))return false;
    *reference=true;return vault_resolve(p,id,master,e,true);
}
#ifndef FI_STORE_CORE
#include "modules/backup_legacy.inc"
#endif
/* FVT2 = redo intent chiffré lié au profil ; clair en RAM seul ; jamais FIE1 pour CRUD */

FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_crud") bool fi_store_crud_value(const FiEntry* e){return (e->kind==FI_SECRET||e->kind==FI_STATIC)&&fi_store_entry_valid(e);}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_crud") bool fi_store_crud_valid(const VaultCrud* t){
    return fi_store_valid_id(t->id)&&((t->op==FI_VAULT_CREATE&&fi_store_crud_value(&t->next))||
        (t->op==FI_VAULT_UPDATE&&fi_store_crud_value(&t->old)&&fi_store_crud_value(&t->next)&&t->old.kind==t->next.kind)||
        (t->op==FI_VAULT_DELETE&&fi_store_crud_value(&t->old))||
        (t->op==FI_VAULT_IMPORT&&fi_store_crud_value(&t->old)&&fi_equal(&t->old,&t->next,sizeof t->old)));
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_crud") void fi_store_crud_aad(uint8_t aad[20],const char* p){memcpy(aad,"FVT2",4);memcpy(aad+4,p,16);}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_crud") FiVaultJournal fi_store_crud_read(Storage* s,const char* p,const uint8_t master[32],VaultCrud* t){
    fi_wipe(t,sizeof *t);if(!fi_store_valid_id(p)||!master)return FI_VAULT_ERROR;
    char path[80];fi_store_vault_path(path,p);FS_Error state=storage_common_stat(s,path,NULL);
    if(state==FSE_NOT_EXIST)return FI_VAULT_NONE;
    if(state!=FSE_OK||!fi_store_clean_path(s,path))return FI_VAULT_ERROR;
    uint8_t legacy[52];bool v1=fi_store_read_exact(s,path,legacy,sizeof legacy)&&!memcmp(legacy,"FVT1",4);fi_wipe(legacy,sizeof legacy);
    if(v1)return FI_VAULT_NONE; /* Récup legacy authentifie FVT1 lui-même */
    VaultCrudDisk d;uint8_t aad[20];fi_store_crud_aad(aad,p);
    bool ok=fi_store_read_exact(s,path,&d,sizeof d)&&!memcmp(d.magic,"FVT2",4)&&
        furi_hal_crypto_gcm_decrypt_and_verify(master,d.nonce,aad,sizeof aad,d.data,(uint8_t*)t,sizeof *t,d.tag)==FuriHalCryptoGCMStateOk&&fi_store_crud_valid(t);
    fi_wipe(&d,sizeof d);if(!ok)fi_wipe(t,sizeof *t);return ok?FI_VAULT_READY:FI_VAULT_ERROR;
}
static FI_CODE_SECTION(".fi_vault_crud") bool crud_intent(Storage* s,const char* p,const char* id,const uint8_t master[32]){
    VaultCrud t;bool ok=fi_store_crud_read(s,p,master,&t)==FI_VAULT_READY&&!strcmp(t.id,id);fi_wipe(&t,sizeof t);return ok;
}

/* Records activés pré-FIE2 éditables aussi ; ancien FIE1 vérifié = prédécesseur seul */

FI_CODE_SECTION(".fi_vault_crud") bool fi_entry_read(Storage* s,const char* p,const char* id,const uint8_t master[32],FiEntry* e){
    fi_wipe(e,sizeof *e);
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||fi_vault_pending(s,p)||fi_vault_import_pending(s,p)||!fi_store_no_pending_restore(s,p))return false;
    char path[100];fi_store_entry_path(path,p,id);
    FiVaultJournal state=fi_vault_native_state(s,p,id,master);bool reference=false;
    bool ok=state==FI_VAULT_READY?(fi_store_clean_path(s,path)&&fi_store_vault_source(s,path,p,id,master,e,true,&reference)):
        state==FI_VAULT_NONE&&fi_store_entry_read_at(s,path,p,id,master,e)&&fi_store_hotp_ledger(s,p,master,e,false);
    if(ok&&!fi_keystore_ref(e)&&!fi_store_ks_absent(s,p,id))ok=false;
    if(!ok)fi_wipe(e,sizeof *e);
    return ok;
}
#ifndef FI_STORE_CORE
#include "modules/backup_snapshot.inc"
#endif
/* FIMV lie secrets restaurés au profil cible ; FIR4 commit avant FVT2 */

FI_STORE_PRIVATE FI_CODE_SECTION(".fi_vault_import") void fi_store_import_path(char path[80],const char* p){snprintf(path,80,FI_INT "/%s.import",p);}
FI_CODE_SECTION(".fi_vault_import") bool fi_vault_import_pending(Storage* s,const char* p){
    if(!fi_store_valid_id(p))return true;
    char path[80];fi_store_import_path(path,p);return storage_common_stat(s,path,NULL)!=FSE_NOT_EXIST||!fi_store_clean_path(s,path);
}

/* U2F CHECK ONLY ; preuve de possession ciblée du handle, pas énumération */
static FI_CODE_SECTION(".fi_entries") bool u2f_hint_path(const char* profile,const uint8_t app[32],const uint8_t handle[32],char dir[80],char path[112]){
    if(!fi_store_valid_id(profile))return false;
    uint8_t input[48],digest[32];memcpy(input,"FlipIAM U2F hint",16);memcpy(input+16,app,32);
    bool ok=fi_hmac(FI_SHA256,handle,32,input,sizeof input,digest);fi_wipe(input,sizeof input);
    if(!ok)return false;
    char hex[65];for(size_t i=0;i<32;i++)snprintf(hex+2*i,3,"%02x",digest[i]);fi_wipe(digest,sizeof digest);
    snprintf(dir,80,FI_INT "/%.16s.u2f",profile);snprintf(path,112,FI_INT "/%.16s.u2f/%.64s.idx",profile,hex);return true;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_entries") bool fi_store_u2f_hint_write(Storage* s,const char* profile,const char* id,const FiEntry* e){
    char dir[80],path[112],current[FI_ID]={0};
    if(e->kind!=FI_FIDO||e->alg!=FI_FIDO_U2F_ALG||(fi_keystore_ref(e)&&!fi_keystore_ready(e)))return true;
    if(!fi_store_valid_id(id)||!u2f_hint_path(profile,e->key+32,e->key+64,dir,path)||!fi_store_clean_path(s,path))return false;
    FS_Error state=storage_common_stat(s,path,NULL);
    if(state==FSE_OK)return fi_store_read_exact(s,path,current,16)&&!memcmp(current,id,16);
    return state==FSE_NOT_EXIST&&fi_store_mkdir_ok(s,dir)&&fi_store_write_atomic(s,path,id,16);
}
FI_CODE_SECTION(".fi_entries") bool fi_u2f_hint_match(Storage* s,const char* profile,const uint8_t app[32],const uint8_t handle[32]){
    char dir[80],path[112],id[FI_ID]={0},ent[100];FiMeta meta;
    if(!u2f_hint_path(profile,app,handle,dir,path)||!fi_store_no_pending_restore(s,profile)||!fi_meta_read(s,profile,&meta)||!fi_store_clean_path(s,path)||!fi_store_read_exact(s,path,id,16)||!fi_store_valid_id(id))return false;
#ifdef FI_RUNTIME_SCOPE
    if(!fi_scope_entry(profile,id))return false;
#endif
    fi_store_entry_path(ent,profile,id);return fi_store_clean_path(s,ent)&&storage_common_stat(s,ent,NULL)==FSE_OK;
}
static FI_CODE_SECTION(".fi_entries") bool u2f_hint_remove(Storage* s,const char* profile,const char* id){
    char dir[80];snprintf(dir,sizeof dir,FI_INT "/%.16s.u2f",profile);
    FS_Error state=storage_common_stat(s,dir,NULL);if(state==FSE_NOT_EXIST)return true;if(state!=FSE_OK)return false;
    /* Fermer l'itérateur avant suppression ; certains backends l'invalident */
    File* d=storage_file_alloc(s);FileInfo info;char name[80],found[112]={0};size_t count=0;bool ok=storage_dir_open(d,dir);
    while(ok&&storage_dir_read(d,&info,name,sizeof name)){
        if(++count>FI_MAX_ENTRIES||strlen(name)!=68||strcmp(name+64,".idx")){ok=false;break;}
        char path[112],record[FI_ID]={0};snprintf(path,sizeof path,FI_INT "/%.16s.u2f/%.68s",profile,name);
        if(!fi_store_clean_path(s,path)||!fi_store_read_exact(s,path,record,16)||!fi_store_valid_id(record)){ok=false;break;}
        if(!memcmp(record,id,16)){if(found[0]){ok=false;break;}memcpy(found,path,strlen(path)+1);}
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);storage_file_free(d);
    return ok&&(!found[0]||storage_common_remove(s,found)==FSE_OK);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_entries") bool fi_store_entry_write_at(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],const FiEntry* e){
    DiskEntry d;
    memcpy(d.magic,"FIE1",4);
    furi_hal_random_fill_buf(d.nonce,12);
    uint8_t aad[36];
    fi_store_aad_make(aad,p,id);
    bool ok=furi_hal_crypto_gcm_encrypt_and_tag(master,d.nonce,aad,sizeof aad,(const uint8_t*)e,d.data,sizeof *e,d.tag)==FuriHalCryptoGCMStateOk&&fi_store_write_atomic(s,path,&d,sizeof d);
    fi_wipe(&d,sizeof d);
    return ok;
}
FI_CODE_SECTION(".fi_entries") bool fi_entry_write(Storage* s,const char* p,char id[FI_ID],const uint8_t master[32],const FiEntry* e){
    if(!fi_store_valid_id(p)||!fi_store_entry_valid(e)||!fi_store_no_pending_restore(s,p)||fi_rsa_width(e)||fi_vault_pending(s,p)||fi_vault_import_pending(s,p))return false;
    char path[100];
    if(fi_keystore_ref(e)){
        FiEntry old={0};char label[33];uint8_t password[32]={0},tag[32]={0};
        bool ok=fi_fido_kind(e)&&fi_keystore_ready(e)&&fi_entry_read(s,p,id,master,&old)&&fi_keystore_ready(&old)&&fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag);
        if(ok){memcpy(old.name,e->name,sizeof old.name);ok=fi_equal((uint8_t*)&old,(const uint8_t*)e,sizeof old);}
        if(ok){fi_store_entry_path(path,p,id);ok=fi_store_entry_write_at(s,path,p,id,master,e);}
        fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(&old,sizeof old);return ok;
    }
    if(!*id) {
        fi_store_id_new(id);
        fi_store_entry_path(path,p,id);
        if(storage_common_stat(s,path,NULL)!=FSE_NOT_EXIST)return false;
    }
    if(!fi_store_valid_id(id)||!fi_store_native_absent(s,p,id)||!fi_store_ks_absent(s,p,id))return false;
    fi_store_entry_path(path,p,id);
    /* Identités clés privées immuables ; seuls nom et compteur U2F modifiables */
    FS_Error state=storage_common_stat(s,path,NULL);
    if(state==FSE_OK){
        FiEntry old={0};
        bool writable=fi_store_entry_read_at(s,path,p,id,master,&old)&&!fi_rsa_width(&old)&&old.kind==e->kind;
        if(writable&&(old.kind==FI_FIDO||old.kind==FI_SSH_SK||old.kind==FI_PKI||old.kind==FI_PIV||old.kind==FI_OPENPGP)){
            writable=old.alg==e->alg&&old.digits==e->digits&&old.key_len==e->key_len&&old.period==e->period&&
                fi_equal(old.key,e->key,old.key_len)&&fi_equal(old.reserved,e->reserved,sizeof old.reserved)&&
                ((old.kind==FI_FIDO&&old.alg==FI_FIDO_U2F_ALG)?e->counter>=old.counter:e->counter==old.counter);
        }
        fi_wipe(&old,sizeof old);if(!writable)return false;
    }else if(state!=FSE_NOT_EXIST)return false;
    FiEntry normalized=*e;
    if(normalized.kind==FI_SECRET||normalized.kind==FI_STATIC)
        fi_wipe(normalized.key+normalized.key_len,sizeof normalized.key-normalized.key_len);
    bool ok=fi_store_hotp_ledger(s,p,master,&normalized,true)&&fi_store_entry_write_at(s,path,p,id,master,&normalized);
    /* Indice best-effort ; échec ne doit pas faire paraître clé committée comme échec */
    if(ok)(void)fi_store_u2f_hint_write(s,p,id,&normalized);
    fi_wipe(&normalized,sizeof normalized);return ok;
}
FI_CODE_SECTION(".fi_entries") bool fi_hotp_reserve(Storage* s,const char* profile,char id[FI_ID],const uint8_t master[32],FiEntry* e,uint64_t* moving){
    if(!fi_entry_read(s,profile,id,master,e)||e->kind!=FI_HOTP||e->counter==UINT64_MAX)return false;
    uint64_t value=e->counter++;
    if(!fi_entry_write(s,profile,id,master,e))return false;
    *moving=value;return true;
}
FI_CODE_SECTION(".fi_entries") bool fi_yubico_reserve(Storage* s,const char* profile,char id[FI_ID],const uint8_t master[32],FiEntry* e,uint16_t* session){
    if(!fi_entry_read(s,profile,id,master,e)||e->kind!=FI_YUBICO||e->counter>=FI_YUBICO_SESSION_MAX)return false;
    e->counter++;
    if(!fi_entry_write(s,profile,id,master,e))return false;
    *session=(uint16_t)e->counter;return true;
}
FI_CODE_SECTION(".fi_entries") bool fi_entries(Storage* s,const char* p,const uint8_t master[32],FiEntryRef* out,size_t cap,size_t* count){
    *count=0;
    if(!fi_store_valid_id(p)||fi_vault_pending(s,p)||!fi_store_restore_recover(s,p,master)||fi_vault_import_pending(s,p)||!fi_vault_native_index_valid(s,p,master)||!ks_recover_temps(s,p,master))return false;
    char path[80],name[80];
    fi_store_dir_path(path,p);
    File* d=storage_file_alloc(s);
    bool ok=storage_dir_open(d,path);
    FileInfo info;
    while(ok&&storage_dir_read(d,&info,name,sizeof name)) {
        if(strlen(name)==24&&!strcmp(name+16,".ent.tmp")) {
            ok=false;
            break;
        }
        if(strlen(name)!=20||strcmp(name+16,".ent"))continue;
        name[16]=0;
        if(*count==cap) {
            ok=false;
            break;
        }
        FiEntry e;
        if(!fi_entry_read(s,p,name,master,&e)) {
            ok=false;
            break;
        }
        /* Indexer lazy les credentials U2F legacy après déverrouillage */
        (void)fi_store_u2f_hint_write(s,p,name,&e);
        strcpy(out[*count].id,name);
        strcpy(out[*count].name,e.name);
        out[*count].kind=e.kind;
        (*count)++;
        fi_wipe(&e,sizeof e);
    }
    if(ok&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
    storage_dir_close(d);
    storage_file_free(d);
    return ok;
}
#ifndef FI_STORE_CORE
#include "modules/fido_lookup.inc"
#endif
FI_CODE_SECTION(".fi_entries") bool fi_entry_delete(Storage* s,const char* p,const char* id){
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!fi_store_no_pending_restore(s,p)||fi_vault_pending(s,p)||fi_vault_import_pending(s,p)||!fi_store_native_absent(s,p,id)||!fi_store_ks_absent(s,p,id))return false;
    char path[100];
    fi_store_entry_path(path,p,id);
    if(!fi_store_clean_path(s,path)||!fi_cert_remove(s,p,id)||!fi_store_resident_remove(s,p,id)||!fi_store_blob_remove(s,p,id)||!large_remove(s,p,id)||!rsa_remove(s,p,id)||storage_common_remove(s,path)!=FSE_OK)return false;
    (void)u2f_hint_remove(s,p,id); /* Cache de routage non fiable, pas autoritaire */
    return true;
}
/* Intent FIK1 auth écrit avant génération ; coupure = réf pending, suppr = récup */
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_audit") bool fi_store_ks_material(const char* p,const char* id,const uint8_t master[32],char label[33],uint8_t password[32],uint8_t tag[32]){
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id)||!master)return false;
    uint8_t data[36];memcpy(data,"FIK1",4);memcpy(data+4,p,16);memcpy(data+20,id,16);
    memcpy(label,p,16);memcpy(label+16,id,16);label[32]=0;
    bool ok=fi_hmac(FI_SHA256,master,32,data,sizeof data,tag);
    memcpy(data,"FIKP",4);ok=ok&&fi_hmac(FI_SHA256,master,32,data,sizeof data,password);fi_wipe(data,sizeof data);return ok;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_audit") bool fi_store_ks_guard(Storage* s,const char* p,const char* id,const uint8_t tag[32]){
    char path[112];fi_store_ks_path(path,p,id);uint8_t data[32]={0};
    bool ok=fi_store_clean_path(s,path)&&fi_store_read_exact(s,path,data,32)&&fi_equal(data,tag,32);fi_wipe(data,32);return ok;
}
FI_CODE_SECTION(".fi_keys_audit") bool fi_keystore_available(const FiWeave* api){
    return api&&api->keystore&&api->weave_keystore_generate&&api->weave_keystore_public&&api->weave_keystore_sign&&api->weave_keystore_delete&&api->weave_security_ecdsa_verify;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_audit") WeaveKeyAlgorithm fi_store_ks_algorithm(const FiEntry* e){
    if(fi_fido_kind(e))return e->alg==FI_FIDO_EDDSA_ALG?WeaveKeyEd25519:WeaveKeyP256Sign;
    if(e->reserved[0]==FI_RSA_2048)return WeaveKeyRsa2048Sign;
    if(e->reserved[0]==FI_RSA_3072)return WeaveKeyRsa3072Sign;
    if(e->reserved[0]==FI_PGP_ED25519)return WeaveKeyEd25519;
    return fi_keystore_derive_role(e->kind,e->alg)?WeaveKeyP256Derive:WeaveKeyP256Sign;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_audit") size_t fi_store_ks_public_size(const FiEntry* e){if(fi_fido_kind(e))return e->alg==FI_FIDO_EDDSA_ALG?32u:65u;size_t width=fi_rsa_width(e);return width?width:e->reserved[0]==FI_PGP_ED25519?32u:65u;}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_audit") bool fi_store_ks_commit(const FiEntry* e,const uint8_t* pub,uint8_t out[96]){
    size_t size=fi_store_ks_public_size(e);memset(out,0,96);
    if(fi_fido_kind(e))return (size==32||pub[0]==4)&&fi_hash(FI_SHA256,pub,size,out);
    if(fi_rsa_width(e))return (pub[0]&0x80)&&(pub[size-1]&1)&&fi_hash(FI_SHA256,pub,size,out);
    if(size==65&&pub[0]!=4)return false;
    memcpy(out,pub,size);return true;
}
static FI_CODE_SECTION(".fi_keys_audit") bool ks_matches(const FiEntry* e,const uint8_t* pub){uint8_t commit[96];bool ok=fi_store_ks_commit(e,pub,commit)&&fi_equal(e->key,commit,fi_fido_kind(e)?32u:96u);fi_wipe(commit,96);return ok;}
/* Audit indép. de la récup ; erreur auth/stockage ≠ absence ; pas d'adoption */
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_audit") FiKsStatus fi_store_ks_check_entry(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],const FiEntry* e){
    uint8_t password[32]={0},tag[32]={0},pub[FI_RSA_MAX]={0};char label[33];
    FiKsStatus result=FI_KS_GUARD_ERROR;
    if(fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag)){
        if(!api||!api->keystore||!api->weave_keystore_public)result=FI_KS_UNAVAILABLE;
        else {
            WeaveSecurityResult r=api->weave_keystore_public(KS_NS,label,fi_store_ks_algorithm(e),password,32,pub,fi_store_ks_public_size(e));
            if(r==WeaveSecurityNotFound)result=FI_KS_MISSING;
            else if(r!=WeaveSecurityOk)result=FI_KS_UNAVAILABLE;
            else if(!fi_keystore_ready(e))result=FI_KS_PENDING;
            else result=ks_matches(e,pub)?FI_KS_VERIFIED:FI_KS_MISMATCH;
        }
    }
    fi_wipe(password,sizeof password);fi_wipe(tag,sizeof tag);fi_wipe(pub,sizeof pub);return result;
}
/* Récup carte seulement si réf chiffrée finale + commitment OK ; jamais pending zéro */
FI_CODE_SECTION(".fi_keys_audit") bool fi_keystore_recover(Storage* s,const FiWeave* api,const char* p,const uint8_t master[32]){
    if(!master||!fi_store_valid_id(p)||fi_restore_pending(s,p)||fi_vault_pending(s,p)||fi_vault_import_pending(s,p))return false;
    char dir[80],name[80],path[100],tmp[128],selected[FI_ID];fi_store_dir_path(dir,p);
    for(size_t attempt=0;attempt<=FI_MAX_ENTRIES;attempt++){
        File* d=storage_file_alloc(s);if(!d)return false;
        FileInfo info;bool opened=storage_dir_open(d,dir),ok=opened,found=false;size_t seen=0;
        while(ok&&storage_dir_read(d,&info,name,sizeof name)){
            if(++seen>FI_MAX_ENTRIES*8u){ok=false;break;}
            if(strlen(name)!=24||strcmp(name+16,".ent.tmp"))continue;
            name[16]=0;if(!fi_store_valid_id(name)){ok=false;break;}
            fi_store_entry_path(path,p,name);snprintf(tmp,sizeof tmp,"%s.tmp",path);
            FiEntry candidate;bool ready=fi_store_entry_read_raw(s,tmp,p,name,master,&candidate)&&fi_keystore_ready(&candidate)&&!fi_fido_kind(&candidate);
            fi_wipe(&candidate,sizeof candidate);if(ready){memcpy(selected,name,FI_ID);found=true;break;}
        }
        if(ok&&!found&&storage_file_get_error(d)!=FSE_NOT_EXIST&&storage_file_get_error(d)!=FSE_OK)ok=false;
        if(opened&&!storage_dir_close(d))ok=false;
        storage_file_free(d);if(!ok||!found)return ok;
        if(attempt==FI_MAX_ENTRIES)return false;
        fi_store_entry_path(path,p,selected);snprintf(tmp,sizeof tmp,"%s.tmp",path);
        FiEntry candidate={0},old={0},check={0};
        ok=fi_store_entry_read_raw(s,tmp,p,selected,master,&candidate)&&fi_keystore_ready(&candidate)&&!fi_fido_kind(&candidate)&&fi_store_native_absent(s,p,selected)&&fi_store_ks_check_entry(s,api,p,selected,master,&candidate)==FI_KS_VERIFIED;
        FS_Error state=storage_common_stat(s,path,NULL);
        if(ok&&state==FSE_OK){
            ok=fi_store_entry_read_raw(s,path,p,selected,master,&old)&&fi_keystore_ref(&old);
            if(ok&&!fi_keystore_ready(&old))memcpy(old.key,candidate.key,sizeof old.key);
            if(ok)ok=fi_equal(&old,&candidate,sizeof old);
        }else if(ok)ok=state==FSE_NOT_EXIST;
        if(ok)ok=storage_common_rename(s,tmp,path)==FSE_OK&&fi_store_clean_path(s,path)&&fi_store_entry_read_raw(s,path,p,selected,master,&check)&&fi_equal(&candidate,&check,sizeof check);
        fi_wipe(&candidate,sizeof candidate);fi_wipe(&old,sizeof old);fi_wipe(&check,sizeof check);
        if(!ok)return false;
    }
    return false;
}
FI_CODE_SECTION(".fi_keys_audit") FiKsStatus fi_keystore_check(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32]){
    FiEntry e={0};FiKsStatus result=FI_KS_UNREADABLE;
    if(master&&fi_entry_read(s,p,id,master,&e)&&fi_keystore_ref(&e))result=fi_store_ks_check_entry(s,api,p,id,master,&e);
    fi_wipe(&e,sizeof e);return result;
}

FI_STORE_PRIVATE FI_CODE_SECTION(".fi_keys_ops") bool fi_store_ks_load(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],FiEntry* e,char label[33],uint8_t password[32],uint8_t pub[FI_RSA_MAX]){
    uint8_t tag[32]={0};bool ok=fi_keystore_available(api)&&fi_entry_read(s,p,id,master,e)&&fi_keystore_ready(e)&&fi_store_ks_material(p,id,master,label,password,tag)&&fi_store_ks_guard(s,p,id,tag)&&
        api->weave_keystore_public(KS_NS,label,fi_store_ks_algorithm(e),password,32,pub,fi_store_ks_public_size(e))==WeaveSecurityOk&&ks_matches(e,pub);
    fi_wipe(tag,32);return ok;
}

#ifndef FI_STORE_CORE
#include "modules/card_public.inc"
#endif
FI_CODE_SECTION(".fi_keys_ops") bool fi_keystore_delete(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32]){
    FiEntry e={0};char label[33],guard[112],dir[80];uint8_t password[32]={0},tag[32]={0},pub[FI_RSA_MAX]={0};
    bool ok=fi_keystore_available(api)&&fi_entry_read(s,p,id,master,&e)&&fi_keystore_ref(&e)&&fi_store_ks_material(p,id,master,label,password,tag);
    if(ok){
        WeaveKeyAlgorithm algorithm=fi_store_ks_algorithm(&e);size_t size=fi_store_ks_public_size(&e);
        fi_store_ks_path(guard,p,id);fi_store_ks_dir(dir,p);
        /* Garde tmp sans garde commit = pas de génération ; nettoyer réf pending auth seule */
        if(!fi_keystore_ready(&e)&&storage_common_stat(s,guard,NULL)==FSE_NOT_EXIST&&!fi_store_clean_path(s,guard)){
            char temp[128];snprintf(temp,sizeof temp,"%s.tmp",guard);
            if(storage_common_stat(s,temp,NULL)==FSE_OK)(void)storage_common_remove(s,temp);
        }
        bool guarded=fi_store_ks_guard(s,p,id,tag),absent=fi_store_ks_absent(s,p,id);
        if(!guarded&&!absent)ok=false;
        else {
            WeaveSecurityResult r=api->weave_keystore_public(KS_NS,label,algorithm,password,32,pub,size);
            if(r==WeaveSecurityOk&&guarded&&(!fi_keystore_ready(&e)||ks_matches(&e,pub))){
                r=api->weave_keystore_delete(KS_NS,label);
                ok=(r==WeaveSecurityOk||r==WeaveSecurityNotFound)&&api->weave_keystore_public(KS_NS,label,algorithm,password,32,pub,size)==WeaveSecurityNotFound;
            }else ok=r==WeaveSecurityNotFound;
            if(ok&&fi_fido_kind(&e)){
                char side[112],temp[128],folder[80];
                for(unsigned i=0;i<3&&ok;i++){
                    ok=(i==0?fi_store_resident_path(p,id,folder,side):i==1?fi_store_blob_path(p,id,folder,side):fi_store_large_path(p,id,folder,side));
                    if(ok){snprintf(temp,sizeof temp,"%s.tmp",side);FS_Error st=storage_common_stat(s,temp,NULL);ok=st==FSE_NOT_EXIST||(st==FSE_OK&&storage_common_remove(s,temp)==FSE_OK);}
                }
            }
            if(ok&&guarded)ok=storage_common_remove(s,guard)==FSE_OK&&fi_store_ks_absent(s,p,id);
            if(ok)ok=fi_entry_delete(s,p,id);
            if(ok)(void)storage_common_remove(s,dir); /* Réussit seulement si vide */
        }
    }
    fi_wipe(password,32);fi_wipe(tag,32);fi_wipe(pub,sizeof pub);fi_wipe(&e,sizeof e);return ok;
}
#ifndef FI_FIDO_EXCLUSIVE
#include "modules/vault_crud.inc"
#endif
#ifndef FI_STORE_CORE
#include "modules/native_fido.inc"
#include "modules/native_cards.inc"
#include "modules/native_maintenance.inc"
#endif
#ifdef FI_STORE_CORE
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_restore_recover(Storage* s,const char* p,const uint8_t master[32]){
    if(fi_store_no_pending_restore(s,p))return true;
#ifdef FI_FIDO_EXCLUSIVE
    (void)master;return false; /* Récup = rôle du FAP management */
#else
    return fi_backup_recover(s,p,master);
#endif
}
#else
#include "modules/backup_impl.inc"
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_store") bool fi_store_restore_recover(Storage* s,const char* p,const uint8_t master[32]){
    return fi_backup_recover(s,p,master);
}
#endif
FI_CODE_SECTION(".fi_sidecars") bool fi_backup_list(Storage* s,char (*ids)[FI_ID],size_t cap,size_t* count){
    *count=0;if(!fi_store_mkdir_ok(s,FI_BACKUPS))return false;
    File* f=storage_file_alloc(s);char name[80];FileInfo info;
    bool ok=storage_dir_open(f,FI_BACKUPS);
    while(ok&&storage_dir_read(f,&info,name,sizeof name)){
        if(strlen(name)!=21||strcmp(name+16,".fiam"))continue;
        name[16]=0;if(!fi_store_valid_id(name))continue;
        if(*count==cap){ok=false;break;}memcpy(ids[(*count)++],name,FI_ID);
    }
    if(ok&&storage_file_get_error(f)!=FSE_NOT_EXIST&&storage_file_get_error(f)!=FSE_OK)ok=false;
    storage_dir_close(f);storage_file_free(f);return ok;
}
static FI_CODE_SECTION(".fi_sidecars") bool cert_path(const char* profile,const char* id,char dir[80],char path[112]){
    if(!fi_store_valid_id(profile)||!fi_store_valid_id(id))return false;
    snprintf(dir,80,FI_EXT "/%.16s.certs",profile);
    snprintf(path,112,FI_EXT "/%.16s.certs/%.16s.crt",profile,id);return true;
}
static FI_CODE_SECTION(".fi_sidecars") bool cert_mac(const char* profile,const char* id,const uint8_t master[32],const uint8_t* der,size_t n,uint8_t tag[32]){
    uint8_t domain[36],key[32];memcpy(domain,"FIC1",4);memcpy(domain+4,profile,16);memcpy(domain+20,id,16);
    bool ok=fi_hmac(FI_SHA256,master,32,domain,sizeof domain,key)&&fi_hmac(FI_SHA256,key,32,der,n,tag);fi_wipe(key,sizeof key);return ok;
}
FI_CODE_SECTION(".fi_sidecars") FiCertResult fi_cert_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],uint8_t* der,size_t* n){
    *n=0;char dir[80],path[112];uint8_t header[36],tag[32];
    if(!cert_path(profile,id,dir,path)||!fi_store_no_pending_restore(s,profile)||!fi_store_clean_path(s,path))return FI_CERT_ERROR;
    FS_Error state=storage_common_stat(s,path,NULL);if(state==FSE_NOT_EXIST)return FI_CERT_ABSENT;if(state!=FSE_OK)return FI_CERT_ERROR;
    File* f=storage_file_alloc(s);bool ok=storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING);uint64_t len=ok?storage_file_size(f):0;
    ok=ok&&len>sizeof header&&len<=sizeof header+FI_CERT_MAX&&storage_file_read(f,header,sizeof header)==sizeof header&&!memcmp(header,"FIC1",4);
    size_t size=ok?(size_t)(len-sizeof header):0;
    ok=ok&&storage_file_read(f,der,size)==size&&cert_mac(profile,id,master,der,size,tag)&&fi_equal(tag,header+4,32);
    storage_file_close(f);storage_file_free(f);fi_wipe(tag,sizeof tag);fi_wipe(header,sizeof header);
    if(ok){*n=size;return FI_CERT_OK;}fi_wipe(der,size);return FI_CERT_ERROR;
}
FI_CODE_SECTION(".fi_sidecars") bool fi_cert_write(Storage* s,const char* profile,const char* id,const uint8_t master[32],const uint8_t* der,size_t n){
    char dir[80],path[112];uint8_t record[36+FI_CERT_MAX];
    if(!n||n>FI_CERT_MAX||!cert_path(profile,id,dir,path)||!fi_store_no_pending_restore(s,profile)||!fi_store_mkdir_ok(s,dir))return false;
    memcpy(record,"FIC1",4);memcpy(record+36,der,n);
    bool ok=cert_mac(profile,id,master,der,n,record+4)&&fi_store_write_atomic(s,path,record,36+n);fi_wipe(record,sizeof record);return ok;
}
FI_CODE_SECTION(".fi_sidecars") bool fi_cert_remove(Storage* s,const char* profile,const char* id){
    char dir[80],path[112];if(!cert_path(profile,id,dir,path)||!fi_store_no_pending_restore(s,profile)||!fi_store_clean_path(s,path))return false;
    FS_Error state=storage_common_stat(s,path,NULL);return state==FSE_NOT_EXIST||(state==FSE_OK&&storage_common_remove(s,path)==FSE_OK);
}

FI_STORE_PRIVATE FI_CODE_SECTION(".fi_sidecars") bool fi_store_resident_path(const char* profile,const char* id,char dir[80],char path[112]){
    if(!fi_store_valid_id(profile)||!fi_store_valid_id(id))return false;
    snprintf(dir,80,FI_EXT "/%.16s.certs",profile);
    snprintf(path,112,FI_EXT "/%.16s.certs/%.16s.usr",profile,id);return true;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_sidecars") bool fi_store_resident_remove(Storage* s,const char* profile,const char* id){
    char dir[80],path[112];if(!fi_store_resident_path(profile,id,dir,path)||!fi_store_clean_path(s,path))return false;
    FS_Error st=storage_common_stat(s,path,NULL);return st==FSE_NOT_EXIST||(st==FSE_OK&&storage_common_remove(s,path)==FSE_OK);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_sidecars") bool fi_store_blob_path(const char* profile,const char* id,char dir[80],char path[112]){
    if(!fi_store_valid_id(profile)||!fi_store_valid_id(id))return false;
    snprintf(dir,80,FI_EXT "/%.16s.certs",profile);
    snprintf(path,112,FI_EXT "/%.16s.certs/%.16s.blb",profile,id);return true;
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_sidecars") bool fi_store_blob_remove(Storage* s,const char* profile,const char* id){
    char dir[80],path[112];if(!fi_store_blob_path(profile,id,dir,path)||!fi_store_clean_path(s,path))return false;
    FS_Error st=storage_common_stat(s,path,NULL);return st==FSE_NOT_EXIST||(st==FSE_OK&&storage_common_remove(s,path)==FSE_OK);
}
FI_STORE_PRIVATE FI_CODE_SECTION(".fi_sidecars") bool fi_store_large_path(const char* profile,const char* id,char dir[80],char path[112]){
    if(!fi_store_valid_id(profile)||!fi_store_valid_id(id))return false;
    snprintf(dir,80,FI_EXT "/%.16s.certs",profile);
    snprintf(path,112,FI_EXT "/%.16s.certs/%.16s.lrg",profile,id);return true;
}
static FI_CODE_SECTION(".fi_sidecars") bool large_remove(Storage* s,const char* profile,const char* id){
    char dir[80],path[112];if(!fi_store_large_path(profile,id,dir,path)||!fi_store_clean_path(s,path))return false;
    FS_Error st=storage_common_stat(s,path,NULL);return st==FSE_NOT_EXIST||(st==FSE_OK&&storage_common_remove(s,path)==FSE_OK);
}
#ifndef FI_STORE_CORE
#include "modules/fido_store_impl.inc"
#endif

FI_STORE_PRIVATE FI_CODE_SECTION(".fi_sidecars") bool fi_store_rsa_path(const char* p,const char* id,char dir[80],char path[112]){
    if(!fi_store_valid_id(p)||!fi_store_valid_id(id))return false;
    snprintf(dir,80,FI_EXT "/%.16s.rsa",p);
    snprintf(path,112,FI_EXT "/%.16s.rsa/%.16s.key",p,id);return true;
}
#ifndef FI_STORE_CORE
#include "modules/rsa_store_impl.inc"
#endif
static FI_CODE_SECTION(".fi_sidecars") bool rsa_remove(Storage* s,const char* p,const char* id){
    char dir[80],path[112];if(!fi_store_rsa_path(p,id,dir,path)||!fi_store_clean_path(s,path))return false;
    FS_Error state=storage_common_stat(s,path,NULL);return state==FSE_NOT_EXIST||(state==FSE_OK&&storage_common_remove(s,path)==FSE_OK);
}
