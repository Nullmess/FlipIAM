#pragma once
#include "../call.h"
#include "../store.h"
typedef struct {
    uint8_t magic[4],nonce[12],data[sizeof(FiEntry)],tag[16];
}
DiskEntry;
FI_SHORT_CALL bool fi_backup_recover(Storage* s,const char* p,const uint8_t master[32]);
typedef struct {char id[FI_ID];uint8_t op;FiEntry old,next;} VaultCrud;
typedef struct {uint8_t magic[4],nonce[12],data[sizeof(VaultCrud)],tag[16];} VaultCrudDisk;
typedef struct {uint8_t magic[4];uint32_t count;char ids[FI_MAX_ENTRIES][FI_ID];uint8_t digest[32],auth[32];} ImportPlan;
#define KS_NS "flipiam-pki"
#ifdef FI_STORE_IMPORTS
FI_SHORT_CALL void fi_store_native_dir(char path[80],const char* profile);
FI_SHORT_CALL bool fi_store_legacy_intent(Storage* s,const char* p,const char* id,const uint8_t master[32]);
FI_SHORT_CALL bool fi_store_vault_source(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e,bool active,bool* reference);
FI_SHORT_CALL bool fi_store_name_ok(const char* n);
FI_SHORT_CALL bool fi_store_native_absent(Storage* s,const char* p,const char* id);
FI_SHORT_CALL void fi_store_ks_dir(char path[80],const char* p);
FI_SHORT_CALL void fi_store_ks_path(char path[112],const char* p,const char* id);
FI_SHORT_CALL bool fi_store_ks_absent(Storage* s,const char* p,const char* id);
FI_SHORT_CALL bool fi_store_ks_material(const char* p,const char* id,const uint8_t master[32],char label[33],uint8_t password[32],uint8_t tag[32]);
FI_SHORT_CALL bool fi_store_ks_guard(Storage* s,const char* p,const char* id,const uint8_t tag[32]);
FI_SHORT_CALL WeaveKeyAlgorithm fi_store_ks_algorithm(const FiEntry* e);
FI_SHORT_CALL size_t fi_store_ks_public_size(const FiEntry* e);
FI_SHORT_CALL bool fi_store_ks_commit(const FiEntry* e,const uint8_t* pub,uint8_t out[96]);
FI_SHORT_CALL bool fi_store_ks_load(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],FiEntry* e,char label[33],uint8_t password[32],uint8_t pub[FI_RSA_MAX]);
FI_SHORT_CALL bool fi_store_u2f_hint_write(Storage* s,const char* profile,const char* id,const FiEntry* e);
FI_SHORT_CALL void fi_store_vault_path(char p[80],const char* id);
FI_SHORT_CALL bool fi_store_vault_commitment(const char* p,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t tag[32]);
FI_SHORT_CALL bool fi_store_vault_ref_read(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e);
FI_SHORT_CALL bool fi_store_entry_read_raw(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e);
FI_SHORT_CALL void fi_store_aad_make(uint8_t aad[36],const char* p,const char* id);
FI_SHORT_CALL bool fi_store_crud_value(const FiEntry* e);
FI_SHORT_CALL bool fi_store_crud_valid(const VaultCrud* t);
FI_SHORT_CALL void fi_store_crud_aad(uint8_t aad[20],const char* p);
FI_SHORT_CALL FiVaultJournal fi_store_crud_read(Storage* s,const char* p,const uint8_t master[32],VaultCrud* t);
FI_SHORT_CALL void fi_store_import_path(char path[80],const char* p);
FI_SHORT_CALL FiKsStatus fi_store_ks_check_entry(Storage* s,const FiWeave* api,const char* p,const char* id,const uint8_t master[32],const FiEntry* e);
FI_SHORT_CALL bool fi_store_valid_id(const char* id);
FI_SHORT_CALL void fi_store_id_new(char out[FI_ID]);
FI_SHORT_CALL void fi_store_dir_path(char* p,const char* id);
FI_SHORT_CALL void fi_store_entry_path(char* p,const char* prof,const char* id);
FI_SHORT_CALL bool fi_store_mkdir_ok(Storage* s,const char* p);
FI_SHORT_CALL bool fi_store_read_exact(Storage* s,const char* path,void* dst,size_t n);
FI_SHORT_CALL bool fi_store_write_atomic(Storage* s,const char* path,const void* src,size_t n);
FI_SHORT_CALL bool fi_store_clean_path(Storage* s,const char* p);
FI_SHORT_CALL bool fi_store_derive(const FiKdfBackend* backend,const char pin[6],const uint8_t salt[16],uint32_t rounds,
                   uint8_t out[32],FiKdfProgress progress,void* context);
FI_SHORT_CALL bool fi_store_entry_valid(const FiEntry* e);
FI_SHORT_CALL void fi_store_marker_path(char path[80],const char* id);
FI_SHORT_CALL bool fi_store_no_pending_restore(Storage* s,const char* id);
FI_SHORT_CALL bool fi_store_entry_read_at(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],FiEntry* e);
FI_SHORT_CALL bool fi_store_entry_write_at(Storage* s,const char* path,const char* p,const char* id,const uint8_t master[32],const FiEntry* e);
FI_SHORT_CALL bool fi_store_hotp_ledger(Storage* s,const char* p,const uint8_t master[32],FiEntry* e,bool advance);
FI_SHORT_CALL bool fi_store_resident_path(const char* profile,const char* id,char dir[80],char path[112]);
FI_SHORT_CALL bool fi_store_resident_remove(Storage* s,const char* profile,const char* id);
FI_SHORT_CALL bool fi_store_blob_path(const char* profile,const char* id,char dir[80],char path[112]);
FI_SHORT_CALL bool fi_store_blob_remove(Storage* s,const char* profile,const char* id);
FI_SHORT_CALL bool fi_store_large_path(const char* profile,const char* id,char dir[80],char path[112]);
FI_SHORT_CALL bool fi_store_rsa_path(const char* p,const char* id,char dir[80],char path[112]);
FI_SHORT_CALL bool fi_store_restore_recover(Storage* s,const char* profile,const uint8_t master[32]);
#endif
