#include "compact.h"
#include "oath_uri.h"
#include <string.h>
#if !defined(__arm__) || defined(FI_NATIVE_LINKED)
#define FI_IMPORT_LINKAGE
#define FI_IMPORT_HEX fi_hex_decode
#define FI_IMPORT_URI fi_oath_uri
#define FI_IMPORT_BASE32 fi_base32
#define FI_IMPORT_WITH_HEX
#include "modules/oath_import.inc"
#undef FI_IMPORT_WITH_HEX
#undef FI_IMPORT_BASE32
#undef FI_IMPORT_URI
#undef FI_IMPORT_HEX
#undef FI_IMPORT_LINKAGE
#endif

#include <stdio.h>
bool fi_oath_uri_export(const FiEntry* e,char* out,size_t cap){
    if(!out||!cap)return false;
    fi_wipe(out,cap);
    if(!e||(e->kind!=FI_TOTP&&e->kind!=FI_HOTP)||!e->key_len||e->key_len>sizeof e->key||
       e->alg<FI_SHA1||e->alg>FI_SHA512||e->digits<6||e->digits>8||!e->period||e->period>86400||
       (e->kind==FI_HOTP&&(e->alg!=FI_SHA1||e->counter==UINT64_MAX)))return false;
    static const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",hexchars[]="0123456789ABCDEF";
    const char* kind=e->kind==FI_TOTP?"otpauth://totp/":"otpauth://hotp/";
    const char* alg=e->alg==FI_SHA1?"SHA1":e->alg==FI_SHA256?"SHA256":"SHA512";
    size_t n=0;bool meaningful=false,terminated=false;
#define ADD(c) do{if(n+1>=cap)goto fail;out[n++]=(char)(c);}while(0)
    for(;*kind;kind++)ADD(*kind);
    for(size_t i=0;i<sizeof e->name;i++){
        unsigned char c=e->name[i];if(!c){terminated=true;break;}
        if(c<32||c>126)goto fail;
        if(c!=' ')meaningful=true;
        if((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='.'||c=='_'||c=='~')ADD(c);
        else {ADD('%');ADD(hexchars[c>>4]);ADD(hexchars[c&15]);}
    }
    if(!meaningful||!terminated)goto fail;
    for(const char* p="?secret=";*p;p++)ADD(*p);
    uint32_t bits=0;unsigned count=0;
    for(size_t i=0;i<e->key_len;i++){
        bits=(bits<<8)|e->key[i];count+=8;
        while(count>=5){count-=5;ADD(alphabet[(bits>>count)&31]);}
    }
    if(count)ADD(alphabet[(bits<<(5-count))&31]);
    int written=snprintf(out+n,cap-n,"&algorithm=%s&digits=%u",alg,(unsigned)e->digits);
    if(written<0||(size_t)written>=cap-n)goto fail;
    n+=(size_t)written;
    if(e->kind==FI_TOTP)written=snprintf(out+n,cap-n,"&period=%lu",(unsigned long)e->period);
    else written=snprintf(out+n,cap-n,"&counter=%llu",(unsigned long long)e->counter);
    if(written<0||(size_t)written>=cap-n)goto fail;
#undef ADD
    return true;
fail:fi_wipe(out,cap);return false;
}

bool fi_totp_window(uint32_t* high_water,uint32_t timestamp,uint32_t period,uint64_t* counter,uint32_t* remaining){
    if(!high_water||!counter||!remaining)return false;
    *counter=0;*remaining=0;
    if(timestamp<1577836800u||timestamp<*high_water||!period||period>86400u)return false;
    *high_water=timestamp;*counter=timestamp/period;*remaining=period-timestamp%period;return true;
}

/* Vérif horloge physique avant calcul moving factor virtuel */
bool fi_totp_corrected_window(uint32_t* high_water,uint32_t timestamp,int32_t correction,const FiEntry* entry,uint64_t* counter,uint32_t* remaining){
    if(!entry||!fi_totp_window(high_water,timestamp,entry->period,counter,remaining))return false;
    int32_t offset;
    if(correction < -FI_TOTP_OFFSET_MAX||correction>FI_TOTP_OFFSET_MAX||!fi_totp_offset(entry,&offset)){*counter=0;*remaining=0;return false;}
    int64_t effective=(int64_t)timestamp+correction+offset;
    if(effective<1577836800LL||effective>UINT32_MAX){*counter=0;*remaining=0;return false;}
    uint32_t t=(uint32_t)effective;
    *counter=t/entry->period;*remaining=entry->period-t%entry->period;return true;
}

bool fi_totp_entry_window(uint32_t* high_water,uint32_t timestamp,const FiEntry* entry,uint64_t* counter,uint32_t* remaining){
    return fi_totp_corrected_window(high_water,timestamp,0,entry,counter,remaining);
}
