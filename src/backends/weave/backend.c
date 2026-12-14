#include "../../compact.h"
#include "backend.h"
#include "../../crypto.h"
#include <string.h>
#include <stddef.h>

static bool version_supported(const char* v,unsigned min_patch) {
    if(!v) return false;
    unsigned parts[3] = {0};
    for(unsigned i=0; i<3; i++) {
        if(*v<'0'||*v>'9') return false;
        do {
            if(parts[i]>6553u) return false;
            parts[i]=parts[i]*10u+(unsigned)(*v++-'0');
            if(parts[i]>65535u) return false;
        } while(*v>='0'&&*v<='9');
        if(i<2 && *v++!='.') return false;
    }
    /* Pas de prerelease ni chaîne arbitraire comme version supportée */
    if(*v) return false;
    return parts[0]>1 || (parts[0]==1 && (parts[1]>0 || parts[2]>=min_patch));
}

static bool oath_selftest(const FiWeave* api) {
    static const uint8_t key[]="12345678901234567890";
    static const uint8_t input[8]={0};
    const unsigned native[]={FI_SHA1,FI_SHA256,FI_SHA512};
    const WeaveDigest weave[]={WeaveDigestSha1,WeaveDigestSha256,WeaveDigestSha512};
    uint8_t expected[64]={0}, actual[64]={0};
    bool ok=true;
    for(unsigned i=0;i<3&&ok;i++) {
        size_t size=fi_digest_size(native[i]);
        ok=api->weave_security_digest_size(weave[i])==size &&
           fi_hmac(native[i],key,sizeof key-1,input,sizeof input,expected) &&
           api->weave_security_hmac(weave[i],key,sizeof key-1,input,sizeof input,actual,size) &&
           fi_equal(expected,actual,size);
    }
    fi_wipe(expected,sizeof expected); fi_wipe(actual,sizeof actual);
    return ok;
}

typedef struct {FiWeaveSymbol symbol;uint16_t offset;} FiImport;
_Static_assert(sizeof(FiWeave)<=UINT16_MAX,"FiWeave field offsets");
_Static_assert(sizeof(uintptr_t)==sizeof(void (*)(void)),"Function pointer ABI");
#if defined(__arm__) || defined(FI_WEAVE_HASH_IMPORTS)
#define ENTRY(name) { FI_HASH_##name, offsetof(FiWeave,name) },
#else
#define ENTRY(name) { #name, offsetof(FiWeave,name) },
#endif
static const FiImport imports_network[]={ FI_WEAVE_NETWORK_SYMBOLS(ENTRY) };
static const FiImport imports_input[]={ FI_WEAVE_INPUT_SYMBOLS(ENTRY) };
static const FiImport imports_usb[]={ FI_WEAVE_USB_SYMBOLS(ENTRY) };
static const FiImport imports_security[]={ FI_WEAVE_SECURITY_SYMBOLS(ENTRY) };
static const FiImport imports_permissions[]={ FI_WEAVE_PERMISSIONS_SYMBOLS(ENTRY) };
static const FiImport imports_security_v4[]={ FI_WEAVE_SECURITY_V4_SYMBOLS(ENTRY) };
static const FiImport imports_platform[]={ FI_WEAVE_PLATFORM_SYMBOLS(ENTRY) };
static const FiImport imports_ble[]={ FI_WEAVE_BLE_SYMBOLS(ENTRY) };
static const FiImport imports_nfc[]={ FI_WEAVE_NFC_SYMBOLS(ENTRY) };
static const FiImport imports_keystore[]={ FI_WEAVE_KEYSTORE_SYMBOLS(ENTRY) };
#undef ENTRY
static bool bind_group(FiWeave* api,FiWeaveResolve resolve,void* ctx,const FiImport* entries,size_t count){
    bool complete=true;
    for(size_t i=0;i<count;i++){
        uintptr_t address=resolve(ctx,entries[i].symbol);
        memcpy((uint8_t*)api+entries[i].offset,&address,sizeof address);
        if(!address)complete=false;
    }
    return complete;
}
#define BIND_GROUP(group) bind_group(api,resolve,ctx,imports_##group,sizeof imports_##group/sizeof imports_##group[0])
void fi_weave_probe(FiWeave* api,const char* origin,const char* version,
                    FiWeaveResolve resolve,void* ctx) {
    memset(api,0,sizeof *api);
    api->recognized=origin && strcmp(origin,"Weave")==0;
    api->version_ok=api->recognized && version_supported(version,2);
    if(!api->version_ok || !resolve) return;
    /* Groupe entier résolu avant annonce ; pas d'appel sur simple match version/symbole */

    bool complete=BIND_GROUP(network);
    api->network=complete;
    /* Saisie distante dispo depuis Weave 1.0.6, exige le groupe réseau */
    complete=BIND_GROUP(input);
    api->input=complete && api->network && version_supported(version,6);
    complete=BIND_GROUP(usb);
    api->usb=complete;
    complete=BIND_GROUP(security);
    api->security=complete;
    complete=BIND_GROUP(permissions);
    api->permissions=complete;
    complete=BIND_GROUP(security_v4);
    /* Layout job v4 fixe pour cette version d'API seulement */
    if(complete && api->security) {
        api->security_version=api->weave_security_api_version();
        if(api->security_version==4)api->kdf_mode=FiKdfPending;
    }
    if(version_supported(version,4)) {
        complete=BIND_GROUP(platform);
        api->platform=complete;
        if(api->platform) {
            api->capabilities=api->weave_platform_capabilities();
            complete=BIND_GROUP(ble);
            api->ble=complete && (api->capabilities & (WEAVE_CAP_BLE_GATT|WEAVE_CAP_BLE_INITIAL_VALUES)) ==
                (WEAVE_CAP_BLE_GATT|WEAVE_CAP_BLE_INITIAL_VALUES);
            complete=BIND_GROUP(nfc);
            api->nfc=complete && (api->capabilities & (WEAVE_CAP_NFC_ISODEP|WEAVE_CAP_NFC_SESSIONS)) ==
                (WEAVE_CAP_NFC_ISODEP|WEAVE_CAP_NFC_SESSIONS);
            complete=BIND_GROUP(keystore);
            api->keystore=complete && (api->capabilities & WEAVE_CAP_KEYSTORE);
        }
    }
#undef BIND_GROUP
    api->oath=api->security && oath_selftest(api);
}

bool fi_weave_otp(const FiWeave* api,unsigned alg,const uint8_t* key,size_t key_size,
                  uint64_t moving,unsigned digits,uint32_t* code) {
    if(!code)return false;
    *code=0;
    if(!api || !api->oath) return fi_otp(alg,key,key_size,moving,digits,code);
    if(!key || !key_size || digits<6 || digits>8) return false;
    WeaveDigest digest;
    switch(alg) {
    case FI_SHA1: digest=WeaveDigestSha1; break;
    case FI_SHA256: digest=WeaveDigestSha256; break;
    case FI_SHA512: digest=WeaveDigestSha512; break;
    default: return false;
    }
    uint8_t input[8], mac[64]={0};
    size_t size=fi_digest_size(alg);
    for(unsigned i=0;i<8;i++) input[7-i]=(uint8_t)(moving>>(8*i));
    bool ok=api->weave_security_hmac(digest,key,key_size,input,sizeof input,mac,size);
    if(ok) {
        unsigned off=mac[size-1]&15u;
        uint32_t value=((uint32_t)(mac[off]&127u)<<24)|((uint32_t)mac[off+1]<<16)|
                       ((uint32_t)mac[off+2]<<8)|mac[off+3];
        uint32_t mod=1;
        for(unsigned i=0;i<digits;i++) mod*=10u;
        *code=value%mod;
    }
    fi_wipe(mac,sizeof mac); fi_wipe(input,sizeof input);
    return ok;
}

/* Budget en itérations PRF (pas ms) ; worker PIN possède le job, GUI non bloquée */
static bool kdf_job(const FiWeave* api,const char pin[6],const uint8_t salt[16],uint32_t rounds,
                    uint8_t out[32],FiKdfProgress report,void* context) {
    WeaveSecurityJob job={0};
    bool ok=api->weave_security_job_begin_pbkdf2(&job,(const uint8_t*)pin,6,salt,16,rounds,32);
    uint64_t previous=0,done=0,total=0;
    if(ok&&report)report(context,0,rounds);
    while(ok) {
        WeaveSecurityJobState state=api->weave_security_job_step(&job,256);
        ok=(state==WeaveSecurityJobRunning||state==WeaveSecurityJobDone)&&
            api->weave_security_job_progress(&job,&done,&total)&&total==rounds&&
            done>previous&&done<=total&&done-previous<=256&&
            ((state==WeaveSecurityJobDone)==(done==total));
        if(!ok)break;
        previous=done;
        if(state==WeaveSecurityJobDone) {
            ok=api->weave_security_job_result(&job,out,32);
            if(ok&&report)report(context,rounds,rounds);
            break;
        }
        if(report)report(context,(uint32_t)done,rounds);
    }
    if(!ok) {api->weave_security_job_cancel(&job);fi_wipe(out,32);}
    fi_wipe(&job,sizeof job);
    return ok;
}
static bool kdf_selftest(const FiWeave* api) {
    static const uint8_t salt[16]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    static const uint8_t expected[32]={0xdc,0xc1,0x14,0xfd,0x6c,0xb2,0xb8,0x21,0xf3,0x19,0x62,0x52,0xc1,0xd9,0x2e,0x4f,0xf5,0xdc,0xd4,0xcc,0x9f,0xd5,0x4c,0xe4,0x9a,0x1d,0xf7,0x70,0x05,0xe1,0x78,0x2c};
    uint8_t out[32];
    bool ok=kdf_job(api,"000123",salt,10000,out,NULL,NULL)&&fi_equal(out,expected,32);
    fi_wipe(out,sizeof out);
    return ok;
}
bool fi_weave_kdf(void* provider,const char pin[6],const uint8_t salt[16],uint32_t rounds,
                  uint8_t out[32],FiKdfProgress report,void* context) {
    FiWeave* api=provider;
    if(!out)return false;
    if(!pin||!salt||rounds<10000||rounds>2000000) {fi_wipe(out,32);return false;}
    for(unsigned i=0;i<6;i++)if(pin[i]<'0'||pin[i]>'9') {fi_wipe(out,32);return false;}
    if(api&&api->kdf_mode==FiKdfPending)
        api->kdf_mode=kdf_selftest(api)?FiKdfWeave:FiKdfNative;
    if(api&&api->kdf_mode==FiKdfWeave)return kdf_job(api,pin,salt,rounds,out,report,context);
    return fi_kdf_progress(pin,salt,rounds,out,report,context);
}

bool fi_weave_vault_available(const FiWeave* api) {
    return api&&api->version_ok&&api->platform&&api->permissions&&api->security&&
        (api->capabilities&WEAVE_CAP_VAULT_RECOVERY)&&api->weave_secret_store&&
        api->weave_secret_load&&api->weave_secret_delete;
}
static bool vault_id(const char* id) {
    if(!id)return false;
    for(size_t i=0;i<16;i++)if(!id[i]||!strchr("0123456789abcdef",id[i]))return false;
    return id[16]==0;
}
static FiVaultStageResult vault_status(WeaveSecurityResult result) {
    switch(result){
    case WeaveSecurityOk:return FiVaultStageOk;
    case WeaveSecurityNotFound:return FiVaultStageMissing;
    case WeaveSecurityDenied:return FiVaultStageDenied;
    case WeaveSecurityQuotaExceeded:return FiVaultStageQuota;
    case WeaveSecurityAuthenticationFailed:case WeaveSecurityBufferTooSmall:return FiVaultStageConflict;
    default:return FiVaultStageFailed;
    }
}
/* FIV1 magic + kind + longueur ; mdp dérivé de la maître aléatoire, pas du PIN */
static FiVaultStageResult vault_operation(const FiWeave* api,FiVaultStageAction action,
    const char* profile,const char* entry,const uint8_t master[32],
    FiVaultValueKind kind,const uint8_t* value,size_t size,uint8_t* output) {
    if(action!=FiVaultStageCopy&&action!=FiVaultStageVerify&&action!=FiVaultStageDiscard)return FiVaultStageInvalid;
    bool load_only=!value&&output&&action==FiVaultStageVerify;
    if(!vault_id(profile)||!vault_id(entry)||!master||(!value&&!load_only)||!size||size>96u||
       (kind!=FiVaultSecret&&kind!=FiVaultStatic))return FiVaultStageInvalid;
    uint8_t nonzero=0;for(size_t i=0;i<32;i++)nonzero|=master[i];
    if(!nonzero)return FiVaultStageInvalid;
    if(!load_only)for(size_t i=0;i<size;i++)if(value[i]<32||value[i]>126)return FiVaultStageInvalid;
    if(!fi_weave_vault_available(api))return FiVaultStageUnavailable;
    static const char domain[]="FlipIAM native vault stage v1";
    static const char prefix[]="flipiam-stage-";
    char ns[sizeof prefix+16];
    uint8_t context[sizeof domain+32],password[32]={0},expected[102]={0},loaded[102]={0};
    size_t n=0,length=6u+size;
    FiVaultStageResult result=FiVaultStageFailed;
    memcpy(ns,prefix,sizeof prefix-1);memcpy(ns+sizeof prefix-1,profile,17);
    memcpy(context,domain,sizeof domain);memcpy(context+sizeof domain,profile,16);
    memcpy(context+sizeof domain+16,entry,16);
    if(!fi_hmac(FI_SHA256,master,32,context,sizeof context,password))goto done;
    memcpy(expected,"FIV1",4);expected[4]=(uint8_t)kind;expected[5]=(uint8_t)size;
    if(!load_only)memcpy(expected+6,value,size);
    WeaveSecurityResult status=api->weave_secret_load(ns,entry,password,sizeof password,loaded,sizeof loaded,&n);
    if(status==WeaveSecurityNotFound&&action==FiVaultStageCopy){
        status=api->weave_secret_store(ns,entry,password,sizeof password,expected,length);
        if(status!=WeaveSecurityOk){result=vault_status(status);goto done;}
        /* Même une écriture apparemment OK doit être relue */
        fi_wipe(loaded,sizeof loaded);n=0;
        status=api->weave_secret_load(ns,entry,password,sizeof password,loaded,sizeof loaded,&n);
        if(status==WeaveSecurityNotFound){result=FiVaultStageFailed;goto done;}
    }else if(status==WeaveSecurityNotFound&&action==FiVaultStageDiscard){
        result=FiVaultStageOk;goto done;
    }
    result=vault_status(status);
    if(result!=FiVaultStageOk)goto done;
    if(n!=length||!fi_equal(expected,loaded,load_only?6:length)){result=FiVaultStageConflict;goto done;}
    for(size_t i=6;i<n;i++)if(loaded[i]<32||loaded[i]>126){result=FiVaultStageConflict;goto done;}
    if(output)memcpy(output,loaded+6,size);
    if(action==FiVaultStageDiscard){
        status=api->weave_secret_delete(ns,entry);
        if(status!=WeaveSecurityOk&&status!=WeaveSecurityNotFound){result=vault_status(status);goto done;}
        fi_wipe(loaded,sizeof loaded);n=0;
        status=api->weave_secret_load(ns,entry,password,sizeof password,loaded,sizeof loaded,&n);
        result=status==WeaveSecurityNotFound?FiVaultStageOk:status==WeaveSecurityOk?FiVaultStageFailed:vault_status(status);
    }
done:
    fi_wipe(password,sizeof password);fi_wipe(expected,sizeof expected);fi_wipe(loaded,sizeof loaded);
    fi_wipe(context,sizeof context);return result;
}

FiVaultStageResult fi_weave_vault_stage(const FiWeave* api,FiVaultStageAction action,const char* profile,const char* entry,const uint8_t master[32],FiVaultValueKind kind,const uint8_t* value,size_t size){
    return vault_operation(api,action,profile,entry,master,kind,value,size,NULL);
}
bool fi_weave_vault_read(const FiWeave* api,const char* profile,const char* entry,const uint8_t master[32],FiVaultValueKind kind,uint8_t* value,size_t size){
    return vault_operation(api,FiVaultStageVerify,profile,entry,master,kind,value,size,value)==FiVaultStageOk;
}

/* Caller doit vérifier le commitment FIE2 indép. avant usage de la valeur */
bool fi_weave_vault_load(const FiWeave* api,const char* profile,const char* entry,const uint8_t master[32],FiVaultValueKind kind,uint8_t* value,size_t size){
    if(!value||!size||size>96)return false;
    fi_wipe(value,size);
    return vault_operation(api,FiVaultStageVerify,profile,entry,master,kind,NULL,size,value)==FiVaultStageOk;
}
