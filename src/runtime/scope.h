#pragma once
#include "../store.h"
#include <string.h>
/* 1 credential local choisi par runtime ; scope fixé avant transport, non modifiable CTAP */
typedef struct {
    char profile[FI_ID],entry[FI_ID];
    uint8_t kind;
    bool enabled;
} FiRuntimeScope;
extern FiRuntimeScope fi_runtime_scope;
static inline bool fi_scope_id_valid(const char* id){
    if(!id||strlen(id)!=FI_ID-1)return false;
    for(unsigned i=0;i<FI_ID-1;i++)if(!strchr("0123456789abcdef",id[i]))return false;
    return true;
}
static inline bool fi_scope_profile(const char* p){return !fi_runtime_scope.enabled||!strcmp(fi_runtime_scope.profile,p);}
static inline bool fi_scope_entry(const char* p,const char* id){
    return !fi_runtime_scope.enabled||(fi_scope_profile(p)&&fi_runtime_scope.entry[0]&&!strcmp(fi_runtime_scope.entry,id));
}
static inline bool fi_scope_record(const char* p,const char* id,uint8_t kind){
    return fi_scope_entry(p,id)&&(!fi_runtime_scope.enabled||kind==fi_runtime_scope.kind);
}
static inline bool fi_scope_create(const char* p,uint8_t kind){
    return !fi_runtime_scope.enabled||(fi_scope_profile(p)&&!fi_runtime_scope.entry[0]&&kind==fi_runtime_scope.kind);
}
/* ID de stockage commit exact, sans 2e scan credentials du profil */
FI_SHORT_CALL bool fi_runtime_register_meta(Storage*,const char*,const uint8_t[32],const FiEntry*,const uint8_t*,size_t,const uint8_t*,size_t,const FiFidoUser*,char[FI_ID]);
