#pragma once
#include "call.h"
#include <furi.h>
#include <storage/storage.h>
#include "crypto.h"
#include "backends/weave/backend.h"
#define FI_MAX_PROFILES 24 /* Borne mémoire provisoire ; ne pas cacher le dépassement */
#define FI_MAX_ENTRIES 64
#define FI_NAME 25
#define FI_ID 17
#define FI_FIDO_U2F_ALG 0x80u
#define FI_FIDO_EDDSA_ALG 0x81u
#define FI_PIV_9E 0u
#define FI_PIV_9A 1u
#define FI_PIV_9C 2u
#define FI_PIV_9D 3u
#define FI_PGP_SIGN 0u
#define FI_PGP_AUTH 1u
#define FI_PGP_DEC 2u
#define FI_RSA_2048 2u
#define FI_RSA_3072 3u
#define FI_RSA_MAX 384u
#define FI_PKI_NATIVE 0x4bu /* reserved[6], réf clé publique seule */
#define FI_PGP_ED25519 1u /* reserved[0], zéro legacy = P-256 */
#define FI_FIDO_RESIDENT 0x52u
#define FI_FIDO_USER_MAX 64u
#define FI_FIDO_RP_MAX 48u
#define FI_FIDO_TEXT_MAX 64u
typedef struct {
    uint8_t user[FI_FIDO_USER_MAX];
    char rp[FI_FIDO_RP_MAX+1],name[FI_FIDO_TEXT_MAX+1],display[FI_FIDO_TEXT_MAX+1];
} FiFidoUser;
FI_SHORT_CALL bool fi_fido_text_valid(const char* text,size_t cap);
#define FI_FIDO_BLOB_MAX 32u
#define FI_FIDO_LARGE_MAX 512u
#define FI_FIDO_LARGE_ORIGINAL_MAX 65536u
#define FI_ROUNDS 150000u /* Provisoire ; benchmark STM32 avant release */
#define FI_INT "/int/flipiam"
#define FI_EXT "/ext/apps_data/flipiam"
typedef struct {char id[FI_ID];char name[FI_NAME];} FiProfile;
typedef struct {uint8_t magic[4],salt[16],nonce[12],wrapped[32],tag[16];char name[FI_NAME];uint8_t reserved[3];uint32_t rounds,failed,auto_lock;} FiMeta;
typedef enum {FI_TOTP=1,FI_HOTP=2,FI_SECRET=3,FI_STATIC=4,FI_CHALLENGE=5,FI_FIDO=6,FI_PKI=7,FI_SSH_SK=8,FI_PIV=9,FI_OPENPGP=10,FI_YUBICO=11} FiKind;
/* Pour OpenPGP, period = date UTC création clé (zéro = inconnue) */
typedef struct {uint8_t kind,alg,digits,key_len;uint32_t period;uint64_t counter;char name[FI_NAME];uint8_t key[96];uint8_t reserved[7];} FiEntry;
/* Offset signé TOTP seul taggé ; garde tailles records FIE1/FIB1 */
#define FI_TOTP_OFFSET_MAX 86400
#define FI_CLOCK_UNSET INT32_MIN /* Config horloge device invalide/illisible */
FI_SHORT_CALL bool fi_clock_read(Storage* s,int32_t* correction);
/* Faux tant que la réf UTC n'a jamais été enregistrée. */
FI_SHORT_CALL bool fi_clock_configured(Storage* s);
FI_SHORT_CALL bool fi_clock_write(Storage* s,int32_t correction);
/* Legacy = ajust. effectif seul ; calib affichage ds les 7 o chiffrés */
#define FI_TOTP_LOCAL_MARK 0x4cu
#define FI_TOTP_CLOCK_MASK 0x3ffffu
static inline bool fi_totp_clock_parts(const FiEntry* e,int32_t* seconds,int32_t* calibration,bool* local){
    *seconds=0;*calibration=0;*local=false;if(e->kind!=FI_TOTP)return false;
    if(e->reserved[4]!=0x54u)return true;
    uint32_t v=(uint32_t)e->reserved[0]|((uint32_t)e->reserved[1]<<8)|((uint32_t)e->reserved[2]<<16)|((uint32_t)e->reserved[3]<<24);
    if(e->reserved[5]==FI_TOTP_LOCAL_MARK){
        uint32_t b=(v>>18)|((uint32_t)e->reserved[6]<<14);
        v&=FI_TOTP_CLOCK_MASK;
        if(b>2u*FI_TOTP_OFFSET_MAX||v>2u*FI_TOTP_OFFSET_MAX)return false;
        *calibration=(int32_t)b-FI_TOTP_OFFSET_MAX;*local=true;
    }else if(e->reserved[5]||e->reserved[6]||v>2u*FI_TOTP_OFFSET_MAX)return false;
    *seconds=(int32_t)v-FI_TOTP_OFFSET_MAX;return true;
}
static inline bool fi_totp_offset(const FiEntry* e,int32_t* seconds){
    int32_t calibration;bool local;return fi_totp_clock_parts(e,seconds,&calibration,&local);
}
static inline bool fi_totp_set_offset(FiEntry* e,int32_t seconds){
    if(e->kind!=FI_TOTP||seconds < -FI_TOTP_OFFSET_MAX||seconds>FI_TOTP_OFFSET_MAX)return false;
    for(unsigned i=0;i<sizeof e->reserved;i++)e->reserved[i]=0;
    if(seconds){uint32_t v=(uint32_t)(seconds+FI_TOTP_OFFSET_MAX);for(unsigned i=0;i<4;i++)e->reserved[i]=(uint8_t)(v>>(8u*i));e->reserved[4]=0x54u;}
    return true;
}
static inline bool fi_totp_set_local_offset(FiEntry* e,int32_t seconds,int32_t calibration){
    if(e->kind!=FI_TOTP||seconds < -FI_TOTP_OFFSET_MAX||seconds>FI_TOTP_OFFSET_MAX||calibration < -FI_TOTP_OFFSET_MAX||calibration>FI_TOTP_OFFSET_MAX)return false;
    if(!seconds&&!calibration)return fi_totp_set_offset(e,0);
    uint32_t b=(uint32_t)(calibration+FI_TOTP_OFFSET_MAX);
    uint32_t v=(uint32_t)(seconds+FI_TOTP_OFFSET_MAX)|(b<<18);
    for(unsigned i=0;i<4;i++)e->reserved[i]=(uint8_t)(v>>(8u*i));
    e->reserved[4]=0x54u;e->reserved[5]=FI_TOTP_LOCAL_MARK;e->reserved[6]=(uint8_t)(b>>14);
    return true;
}
typedef struct {char id[FI_ID];char name[FI_NAME];uint8_t kind;} FiEntryRef;
typedef enum {FI_OK,FI_BAD_PIN,FI_IO,FI_LOCKED,FI_CONFLICT} FiResult;
FI_SHORT_CALL bool fi_init_storage(Storage* s);
FI_SHORT_CALL bool fi_profiles(Storage* s,FiProfile* out,size_t cap,size_t* count);
FI_SHORT_CALL bool fi_meta_read(Storage* s,const char* id,FiMeta* m);
FI_SHORT_CALL bool fi_meta_write(Storage* s,const char* id,const FiMeta* m);
FI_SHORT_CALL uint32_t fi_delay(uint32_t failures);
FI_SHORT_CALL bool fi_create_progress(Storage* s,const char* name,const char pin[6],FiProfile* p,uint8_t master[32],FiKdfProgress progress,void* context,const FiKdfBackend* backend);
FI_SHORT_CALL FiResult fi_unlock_progress(Storage* s,const char* id,const char pin[6],uint8_t master[32],uint32_t* failed,FiKdfProgress progress,void* context,const FiKdfBackend* backend);
FI_SHORT_CALL bool fi_rewrap_progress(Storage* s,const char* id,const char pin[6],const uint8_t master[32],FiKdfProgress progress,void* context,const FiKdfBackend* backend);
FI_SHORT_CALL bool fi_create(Storage* s,const char* name,const char pin[6],FiProfile* p,uint8_t master[32]);
FI_SHORT_CALL FiResult fi_unlock(Storage* s,const char* id,const char pin[6],uint8_t master[32],uint32_t* failed);
FI_SHORT_CALL bool fi_rewrap(Storage* s,const char* id,const char pin[6],const uint8_t master[32]);
FI_SHORT_CALL bool fi_delete_profile(Storage* s,const char* id);
FI_SHORT_CALL bool fi_entries(Storage* s,const char* profile,const uint8_t master[32],FiEntryRef* out,size_t cap,size_t* count);
/* Lecture ratée vide le record ; clés asymétriques non remplaçables */
FI_SHORT_CALL bool fi_entry_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],FiEntry* e);
FI_SHORT_CALL bool fi_entry_write(Storage* s,const char* profile,char id[FI_ID],const uint8_t master[32],const FiEntry* e);
FI_SHORT_CALL bool fi_entry_delete(Storage* s,const char* profile,const char* id);
/* Clés P-256 natives jamais ds FIE1 ; réf pending = point zéro ; auth locale fraîche */
FI_SHORT_CALL bool fi_keystore_any(Storage* s,const char* profile);
typedef struct FiWeave FiWeave;
/* Caller gère le worker réauthentifié ; réf publiques seules pour rôles carte */
static inline bool fi_fido_kind(const FiEntry* e){return e->kind==FI_FIDO||e->kind==FI_SSH_SK;}
static inline bool fi_keystore_ref(const FiEntry* e){return (fi_fido_kind(e)||e->kind==FI_PKI||e->kind==FI_PIV||e->kind==FI_OPENPGP)&&e->reserved[6]==FI_PKI_NATIVE;}
static inline bool fi_keystore_ready(const FiEntry* e){
    if(!fi_keystore_ref(e))return false;
    if(!fi_fido_kind(e)){
        if(!e->reserved[0])return e->key_len==65&&e->key[0]==4;
        if(e->key_len!=32)return false;
    }else if(e->key_len!=96)return false;
    uint8_t nonzero=0;for(size_t i=0;i<32;i++)nonzero|=e->key[i];return nonzero!=0;
}
static inline bool fi_keystore_derive_role(uint8_t kind,uint8_t role){return (kind==FI_PIV&&role==FI_PIV_9D)||(kind==FI_OPENPGP&&role==FI_PGP_DEC);}
/* Réconciliation lecture seule des réf connues, après PIN frais ; pas d'énum ni regen */
typedef enum {FI_KS_VERIFIED,FI_KS_PENDING,FI_KS_MISSING,FI_KS_MISMATCH,FI_KS_GUARD_ERROR,FI_KS_UNAVAILABLE,FI_KS_UNREADABLE,FI_KS_ORPHAN,FI_KS_STATUS_COUNT} FiKsStatus;
typedef struct {uint16_t counts[FI_KS_STATUS_COUNT];} FiKsReport;
FI_SHORT_CALL FiKsStatus fi_keystore_check(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32]);
/* False = parcours incomplet ; compteurs pas propres */
FI_SHORT_CALL bool fi_keystore_recover(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32]);
FI_SHORT_CALL bool fi_keystore_reconcile(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],FiKsReport* report);
FI_SHORT_CALL bool fi_keystore_create_role(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,uint32_t created,char id[FI_ID]);
/* Export point public PIV 9D natif vérifié en SPKI DER */
FI_SHORT_CALL bool fi_keystore_create_algorithm(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,uint8_t algorithm,uint32_t created,char id[FI_ID]);
FI_SHORT_CALL bool fi_keystore_rsa_public(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t modulus[FI_RSA_MAX]);
FI_SHORT_CALL bool fi_keystore_rsa_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],bool pss,WeaveDigest digest,const uint8_t* hash,size_t size,uint8_t signature[FI_RSA_MAX]);
FI_SHORT_CALL bool fi_keystore_ed_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t* message,size_t size,uint8_t signature[64]);
FI_SHORT_CALL bool fi_keystore_export_public(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],char output[FI_ID]);
FI_SHORT_CALL bool fi_keystore_derive(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t peer[65],uint8_t secret[32]);
FI_SHORT_CALL bool fi_keystore_available(const FiWeave* api);
FI_SHORT_CALL bool fi_keystore_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,char id[FI_ID]);
FI_SHORT_CALL bool fi_keystore_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],uint8_t signature[64]);
FI_SHORT_CALL bool fi_keystore_delete(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32]);
/* FIDO natif ; record pending avant génération, commitment public avant publication */
FI_SHORT_CALL bool fi_keystore_fido_begin(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],FiEntry* e,char id[FI_ID],uint8_t pub[65]);
FI_SHORT_CALL bool fi_keystore_fido_commit(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e);
FI_SHORT_CALL bool fi_keystore_fido_public(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t pub[65]);
FI_SHORT_CALL bool fi_keystore_fido_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t* input,size_t size,uint8_t sig[64]);
FI_SHORT_CALL bool fi_fido_register_native_meta(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t user_size,const uint8_t* blob,size_t blob_size,const FiFidoUser* meta);

/* Intent interne authentifié pour transaction Vault native ; pas de secret ds journal */
typedef enum {FI_VAULT_NONE,FI_VAULT_READY,FI_VAULT_ERROR} FiVaultJournal;
FI_SHORT_CALL bool fi_vault_pending(Storage* s,const char* profile);
FI_SHORT_CALL FiVaultJournal fi_vault_journal_read(Storage* s,const char* profile,const uint8_t master[32],char id[FI_ID]);
FI_SHORT_CALL bool fi_vault_journal_begin(Storage* s,const char* profile,const char* id,const uint8_t master[32]);
FI_SHORT_CALL bool fi_vault_journal_finish(Storage* s,const char* profile,const char* id,const uint8_t master[32]);
/* Activation native via FIE2 auth ou escrow FIE1 ; lecture = provider natif */
typedef bool (*FiVaultRead)(void* context,const char* profile,const char* id,const uint8_t master[32],FiEntry* entry,bool commitment_only);
FI_SHORT_CALL void fi_vault_bind(FiVaultRead read,void* context);
FI_SHORT_CALL FiVaultJournal fi_vault_native_state(Storage* s,const char* profile,const char* id,const uint8_t master[32]);
FI_SHORT_CALL bool fi_vault_native_any(Storage* s,const char* profile);
FI_SHORT_CALL bool fi_vault_native_index_valid(Storage* s,const char* profile,const uint8_t master[32]);
FI_SHORT_CALL bool fi_vault_native_set(Storage* s,const char* profile,const char* id,const uint8_t master[32],bool active);
FI_SHORT_CALL bool fi_vault_native_recover_marker(Storage* s,const char* profile,const char* id,const uint8_t master[32]);
/* Récup seule ; exige intent auth pour cette entrée exacte */
FI_SHORT_CALL bool fi_vault_finalize(Storage* s,const char* profile,const char* id,const uint8_t master[32],bool native_only);
/* FVT2 CRUD ; worker sérialisé + réauth ; échec possible = redo commit, récup d'abord */
typedef enum {FI_VAULT_CREATE=1,FI_VAULT_UPDATE,FI_VAULT_DELETE,FI_VAULT_IMPORT} FiVaultMutation;
typedef FiVaultStageResult (*FiVaultStageFn)(const FiWeave*,FiVaultStageAction,const char*,const char*,const uint8_t[32],FiVaultValueKind,const uint8_t*,size_t);
FI_SHORT_CALL bool fi_vault_crud(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* profile,char id[FI_ID],const uint8_t master[32],FiVaultMutation op,const FiEntry* value);
FI_SHORT_CALL FiVaultJournal fi_vault_crud_recover(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* profile,const uint8_t master[32]);
/* Import restore = 2e phase authentifiée, après image FIR live */
FI_SHORT_CALL bool fi_vault_import_pending(Storage* s,const char* profile);
FI_SHORT_CALL bool fi_vault_import_schedule(Storage* s,const char* profile,const uint8_t master[32],const char (*ids)[FI_ID],size_t count);
FI_SHORT_CALL bool fi_vault_import_resume(Storage* s,const FiWeave* api,FiVaultStageFn stage,const char* profile,const uint8_t master[32]);
FI_SHORT_CALL bool fi_vault_escrow_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],FiEntry* e);


#define FI_BACKUPS FI_EXT "/backups"
#define FI_MAX_BACKUPS 24
/* Snapshots FIB1 portables ; PIN source déverrouille wrapper ; helper = cible vide seule */
FI_SHORT_CALL bool fi_backup_list(Storage* s,char (*ids)[FI_ID],size_t cap,size_t* count);
FI_SHORT_CALL bool fi_backup_export(Storage* s,const char* profile,const uint8_t master[32],char backup[FI_ID],FiKdfProgress progress,void* context);
FI_SHORT_CALL FiResult fi_backup_restore_empty(Storage* s,const char* profile,const uint8_t master[32],const char* backup,const char pin[6],FiKdfProgress progress,void* context,const FiKdfBackend* backend);

/* Scalaire FIDO privé (32), hash RP (32), credential ID aléatoire (32) */
FI_SHORT_CALL bool fi_fido_find(Storage* s,const char* profile,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiEntry* entry,bool* found,size_t* count);

typedef enum {FI_RESTORE_EMPTY,FI_RESTORE_MERGE,FI_RESTORE_REPLACE,FI_RESTORE_NATIVE_MERGE,FI_RESTORE_NATIVE_REPLACE} FiRestoreMode;
FI_SHORT_CALL FiResult fi_backup_restore(Storage* s,const char* profile,const uint8_t master[32],const char* backup,const char pin[6],FiRestoreMode mode,FiKdfProgress progress,void* context,const FiKdfBackend* backend);

/* Clés privées auth/signature locales au device par défaut */
FI_SHORT_CALL bool fi_entry_portable(uint8_t kind);

/* Réserver + persister moving factor avant affichage/envoi OTP */
FI_SHORT_CALL bool fi_hotp_reserve(Storage* s,const char* profile,char id[FI_ID],const uint8_t master[32],FiEntry* e,uint64_t* moving);

/* Vrai si restore incomplet ou stockage interne indispo */
FI_SHORT_CALL bool fi_restore_pending(Storage* s,const char* profile);

/* Records U2F seuls, matchés par hash appli + handle */
FI_SHORT_CALL bool fi_u2f_find(Storage* s,const char* profile,const uint8_t master[32],const uint8_t rp[32],const uint8_t handle[32],FiEntry* entry,char id[FI_ID],bool* found,size_t* count);

/* Sidecars cert public authentifiés, indép. des backups portables */
#define FI_CERT_MAX 1536u
#define FI_CERT_IMPORT FI_EXT "/certificate.der"
#define FI_CERT_PENDING_FMT FI_EXT "/%.16s.incoming.der"
#define FI_UPLOAD_TEMP_FMT FI_EXT "/%.16s.incoming.tmp"
#define FI_CERT_EXPORT FI_EXT "/certificates"
typedef enum {FI_CERT_OK,FI_CERT_ABSENT,FI_CERT_ERROR} FiCertResult;
FI_SHORT_CALL FiCertResult fi_cert_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],uint8_t* der,size_t* n);
FI_SHORT_CALL bool fi_cert_write(Storage* s,const char* profile,const char* id,const uint8_t master[32],const uint8_t* der,size_t n);
FI_SHORT_CALL bool fi_cert_remove(Storage* s,const char* profile,const char* id);

/* Metadata CTAP2 discoverable chiffrée à part ; FIE1/FIB1 inchangés */
FI_SHORT_CALL bool fi_fido_find_resident(Storage* s,const char* profile,const uint8_t master[32],const uint8_t rp[32],FiEntry* entry,char id[FI_ID],bool* found,size_t* count);
FI_SHORT_CALL bool fi_fido_find_id(Storage* s,const char* profile,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiEntry* entry,char id[FI_ID],bool* found,size_t* count);
FI_SHORT_CALL bool fi_fido_resident_write(Storage* s,const char* profile,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t user_size);
FI_SHORT_CALL bool fi_fido_user_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* entry,uint8_t user[FI_FIDO_USER_MAX],size_t* user_size);

#define FI_YUBICO_SESSION_MAX 32767u
/* Persister la session logique suivante avant de produire un OTP Yubico */
FI_SHORT_CALL bool fi_yubico_reserve(Storage* s,const char* profile,char id[FI_ID],const uint8_t master[32],FiEntry* entry,uint16_t* session);

/* Sélection locale bornée ; pas de matériel clé privée ds la liste */
#define FI_FIDO_CANDIDATE_MAX 8u
typedef struct {uint8_t handle[32]; char label[FI_NAME];} FiFidoCandidate;
FI_SHORT_CALL bool fi_fido_candidates(Storage* s,const char* profile,const uint8_t master[32],const uint8_t rp[32],const uint8_t* ids,size_t id_count,FiFidoCandidate out[FI_FIDO_CANDIDATE_MAX],size_t* matches,const uint8_t* user,size_t user_size,bool* duplicate);

/* Lookup handle U2F exact ; indice de routage non secret ; n'autorise jamais signature */
FI_SHORT_CALL bool fi_u2f_hint_match(Storage* s,const char* profile,const uint8_t app[32],const uint8_t handle[32]);

/* Metadata resident étendue, authentifiée via binding credential existant */
FI_SHORT_CALL bool fi_fido_user_meta_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,FiFidoUser* user);
FI_SHORT_CALL bool fi_fido_user_meta_update(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,const FiFidoUser* user);
FI_SHORT_CALL bool fi_fido_register_meta(Storage* s,const char* profile,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t user_size,const uint8_t* blob,size_t blob_size,const FiFidoUser* meta);
/* Enregistrement avec credBlob chiffré optionnel ; user==NULL = non résident */
FI_SHORT_CALL bool fi_fido_register(Storage* s,const char* profile,const uint8_t master[32],const FiEntry* entry,const uint8_t* user,size_t user_size,const uint8_t* blob,size_t blob_size);
FI_SHORT_CALL bool fi_fido_blob_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* entry,uint8_t blob[FI_FIDO_BLOB_MAX],size_t* size);

/* largeBlob CTAP2.2 direct ; octets compressés opaques + longueur d'origine */
typedef enum {FI_LARGE_OK,FI_LARGE_ABSENT,FI_LARGE_ERROR} FiLargeResult;
FI_SHORT_CALL FiLargeResult fi_fido_large_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* entry,uint8_t blob[FI_FIDO_LARGE_MAX],size_t* size,uint32_t* original);
FI_SHORT_CALL bool fi_fido_large_write(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* entry,const uint8_t* blob,size_t size,uint32_t original);

/* Credentials RSA, commit SHA-256 du modulus ds FIE1 ; P||Q ds record AES-GCM à part */
FI_SHORT_CALL size_t fi_rsa_width(const FiEntry* e);
FI_SHORT_CALL bool fi_rsa_entry_create(Storage* s,const char* profile,const uint8_t master[32],const FiEntry* e,const uint8_t* private_key,size_t size,char id[FI_ID]);
FI_SHORT_CALL bool fi_rsa_entry_read(Storage* s,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t private_key[FI_RSA_MAX]);
