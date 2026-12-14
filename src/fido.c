#include "compact.h"
#include "fido.h"
#ifdef FI_RUNTIME_SCOPE
#include "runtime/scope.h"
#endif
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
/* CBOR longueur définie seul ; récursion, entrée, descripteurs, RP bornés */
typedef struct {const uint8_t* p;size_t n;} Reader;
static bool head(Reader* r,unsigned* major,uint32_t* val){
    if(!r->n)return false;
    uint8_t b=*r->p++;r->n--;*major=b>>5;unsigned a=b&31u;
    if(a<24){*val=a;return true;}
    if(a>26)return false;
    unsigned n=1u<<(a-24);if(r->n<n)return false;
    uint32_t v=0;while(n--){v=(v<<8)|*r->p++;r->n--;}
    if((a==24&&v<24)||(a==25&&v<=255)||(a==26&&v<=65535))return false;
    *val=v;return true;
}
static bool number(Reader* r,unsigned type,uint32_t* v){unsigned m;return head(r,&m,v)&&m==type;}
/* Texte CBOR en UTF-8, même si le param conteneur est ignoré */
static bool utf8(const uint8_t* p,size_t n){
    while(n){
        uint8_t c=*p++;n--;if(c<0x80)continue;
        uint32_t v,min;unsigned k;
        if(c>=0xc2&&c<=0xdf){v=c&31u;min=0x80;k=1;}
        else if(c>=0xe0&&c<=0xef){v=c&15u;min=0x800;k=2;}
        else if(c>=0xf0&&c<=0xf4){v=c&7u;min=0x10000;k=3;}
        else return false;
        if(n<k)return false;
        n-=k;while(k--){uint8_t b=*p++;if((b&0xc0)!=0x80)return false;v=(v<<6)|(b&63u);}
        if(v<min||v>0x10ffff||(v>=0xd800&&v<=0xdfff))return false;
    }return true;
}
static bool bytes(Reader* r,unsigned type,const uint8_t** p,uint32_t* n){
    if(!number(r,type,n)||*n>r->n||(type==3&&!utf8(r->p,*n)))return false;
    *p=r->p;r->p+=*n;r->n-=*n;return true;
}
static bool same(const uint8_t* p,uint32_t n,const char* s){return n==strlen(s)&&!memcmp(p,s,n);}
static bool skip(Reader* r,unsigned depth){
    unsigned m;uint32_t n;if(depth>5||!head(r,&m,&n))return false;
    if(m<=1)return true;
    if(m==2||m==3){if(n>r->n||(m==3&&!utf8(r->p,n)))return false;r->p+=n;r->n-=n;return true;}
    if(m==4){if(n>32)return false;while(n--)if(!skip(r,depth+1))return false;return true;}
    if(m==5){
        /* Valeurs inconnues suivent map canonique CTAP ; doublons via clés scalaires adjacentes */
        if(n>32)return false;
        const uint8_t* prev=NULL;size_t prev_size=0;
        while(n--){
            if(!r->n)return false;
            const uint8_t* key=r->p;unsigned type=*key>>5;
            if((type>=4&&type<=6)||!skip(r,depth+1))return false;
            size_t size=(size_t)(r->p-key);
            if(prev){unsigned prior=*prev>>5;
                if(type<prior||(type==prior&&(size<prev_size||(size==prev_size&&memcmp(prev,key,size)>=0))))return false;}
            prev=key;prev_size=size;
            if(!skip(r,depth+1))return false;
        }return true;
    }
    return m==7&&(n==20||n==21||n==22);
}
static bool rp_id(Reader* r,char out[FI_FIDO_MAX_RP+1]){
    const uint8_t* p;uint32_t n;if(!bytes(r,3,&p,&n)||!n||n>FI_FIDO_MAX_RP)return false;
    /* RP IDs DNS ou namespace ssh explicite (OpenSSH) ; jamais host ambigu affiché */
    bool ssh=n>=4&&!memcmp(p,"ssh:",4);
    uint32_t start=ssh?4u:0u;
    for(uint32_t i=start;i<n;i++){
        /* Apps OpenSSH = noms opaques sensibles casse ; RP web restreints à part ; pas d'espaces */
        if(ssh){if(p[i]<0x21||p[i]>0x7e)return false;}
        else if(!((p[i]>='a'&&p[i]<='z')||(p[i]>='0'&&p[i]<='9')||p[i]=='-'||p[i]=='.'))return false;
    }
    if(!ssh&&(p[0]=='.'||p[n-1]=='.'))return false;
    memcpy(out,p,n);out[n]=0;return true;
}
/* Suivre même clés inconnues ; membres map CBOR dupliqués = invalides */
static bool unique_text_key(const uint8_t** keys,uint32_t* sizes,unsigned* used,const uint8_t* p,uint32_t n){
    if(*used>=8)return false;
    for(unsigned i=0;i<*used;i++)if(sizes[i]==n&&!memcmp(keys[i],p,n))return false;
    keys[*used]=p;sizes[(*used)++]=n;return true;
}
static bool rp_entity(Reader* r,char out[FI_FIDO_MAX_RP+1]){
    uint32_t n;if(!number(r,5,&n)||n>8)return false;bool id=false;
    const uint8_t* keys[8];uint32_t sizes[8];unsigned used=0;
    while(n--){const uint8_t* p;uint32_t k;if(!bytes(r,3,&p,&k)||!unique_text_key(keys,sizes,&used,p,k))return false;
        if(same(p,k,"id")){if(id||!rp_id(r,out))return false;id=true;}
        else if(!skip(r,0))return false;}
    return id;
}
static bool account_text(Reader* r,char out[FI_FIDO_TEXT_MAX+1]){
    const uint8_t* p;uint32_t n;if(!bytes(r,3,&p,&n)||n>FI_FIDO_TEXT_MAX||memchr(p,0,n))return false;
    memcpy(out,p,n);out[n]=0;return fi_fido_text_valid(out,FI_FIDO_TEXT_MAX+1);
}
static bool user_entity(Reader* r,FiFidoRequest* q){
    uint32_t n;if(!number(r,5,&n)||n>8)return false;bool id=false,named=false,display=false;
    const uint8_t* keys[8];uint32_t sizes[8];unsigned used=0;
    while(n--){const uint8_t* p;uint32_t k;if(!bytes(r,3,&p,&k)||!unique_text_key(keys,sizes,&used,p,k))return false;
        if(same(p,k,"id")){if(id||!bytes(r,2,&p,&k)||!k||k>FI_FIDO_USER_MAX)return false;id=true;q->user_size=(uint8_t)k;memcpy(q->user,p,k);}
        else if(same(p,k,"name")){
            if(named||!account_text(r,q->account_name))return false;
            named=true;size_t len=strlen(q->account_name);bool printable=len>0&&len<FI_NAME;
            for(size_t i=0;i<len;i++)if((uint8_t)q->account_name[i]<32||(uint8_t)q->account_name[i]>126)printable=false;
            if(printable)memcpy(q->user_name,q->account_name,len+1);
        }else if(same(p,k,"displayName")){if(display||!account_text(r,q->account_display))return false;display=true;}
        else if(!skip(r,0))return false;}
    return id;
}
static bool algorithms(Reader* r,uint8_t* supported,bool ed25519){
    uint32_t n;if(!number(r,4,&n)||!n||n>16)return false;
    while(n--){uint32_t m;if(!number(r,5,&m)||m>8)return false;bool alg=false,type=false,pk=false;uint8_t choice=0xff;
        const uint8_t* keys[8];uint32_t sizes[8];unsigned used=0;
        while(m--){const uint8_t* p;uint32_t k;if(!bytes(r,3,&p,&k)||!unique_text_key(keys,sizes,&used,p,k))return false;
            if(same(p,k,"alg")){unsigned t;uint32_t v;if(alg||!head(r,&t,&v)||t>1)return false;alg=true;if(t==1&&v==6)choice=0;else if(t==1&&v==7&&ed25519)choice=FI_FIDO_EDDSA_ALG;}
            else if(same(p,k,"type")){if(type||!bytes(r,3,&p,&k))return false;type=true;pk=same(p,k,"public-key");}
            else if(!skip(r,0))return false;
        }if(!alg||!type)return false;if(pk&&choice!=0xff&&*supported==0xff)*supported=choice;
    }return true;
}
static bool descriptors(Reader* r,FiFidoRequest* q,bool make){
    uint32_t n;if(!number(r,4,&n)||(!make&&!n)||n>FI_FIDO_MAX_IDS)return false;
    q->allow_list=n!=0;
    while(n--){uint32_t m;if(!number(r,5,&m)||m>8)return false;bool id=false,type=false,pk=false;uint8_t candidate[32];bool ours=false;
        const uint8_t* keys[8];uint32_t sizes[8];unsigned used=0;
        while(m--){const uint8_t* p;uint32_t k;if(!bytes(r,3,&p,&k)||!unique_text_key(keys,sizes,&used,p,k))return false;
            if(same(p,k,"id")){if(id||!bytes(r,2,&p,&k)||!k)return false;id=true;ours=k==32;if(ours)memcpy(candidate,p,32);}
            else if(same(p,k,"type")){if(type||!bytes(r,3,&p,&k))return false;type=true;pk=same(p,k,"public-key");}
            else if(!skip(r,0))return false;
        }if(!id||!type)return false;
        if(ours&&pk){
            /* Descripteurs répétés = 1 credential ; garder allowList d'origine + limite wire */
            bool duplicate=false;for(unsigned i=0;i<q->count;i++)if(fi_equal(q->ids[i],candidate,32)){duplicate=true;break;}
            if(!duplicate)memcpy(q->ids[q->count++],candidate,32);
        }
    }return true;
}
static uint8_t options(Reader* r,bool make,FiFidoRequest* q){
    uint32_t n;if(!number(r,5,&n)||n>8)return 0x12;
    const uint8_t* keys[8];uint32_t sizes[8];unsigned used=0;
    while(n--){const uint8_t* p;uint32_t k,v;unsigned m;if(!bytes(r,3,&p,&k)||!head(r,&m,&v)||m!=7||(v!=20&&v!=21))return 0x12;
        unsigned bit=same(p,k,"rk")?1:same(p,k,"uv")?2:same(p,k,"up")?4:0;
        if(!unique_text_key(keys,sizes,&used,p,k))return 0x12;
        if(!bit)continue; /* Bool optionnel inconnu = absent */
        if(bit==1){if(!make)return 0x2b;q->resident=v==21;}
        if(bit==2)q->uv_option=v==21;
        if(bit==4&&v==20)return 0x2c; /* Pas d'opé silencieuse ; up=true légal en CTAP2.1 */
    }return 0;
}
/* Key agreement COSE PIN/UV ; P-256 EC2 exact, alg -25 */
static bool peer_key(Reader* r,uint8_t out[65]){
    uint32_t n,seen=0;if(!number(r,5,&n)||n!=5)return false;out[0]=4;
    while(n--){unsigned m;uint32_t k,v,bit,len;const uint8_t* p;
        if(!head(r,&m,&k)||m>1)return false;
        if(m==0&&k==1){bit=1;if(!number(r,0,&v)||v!=2)return false;}
        else if(m==0&&k==3){bit=2;if(!number(r,1,&v)||v!=24)return false;}
        else if(m==1&&k==0){bit=4;if(!number(r,0,&v)||v!=1)return false;}
        else if(m==1&&(k==1||k==2)){bit=k==1?8:16;if(!bytes(r,2,&p,&len)||len!=32)return false;memcpy(out+(k==1?1:33),p,32);}
        else return false;
        if(seen&bit)return false;
        seen|=bit;
    }return seen==31;
}
/* Entrée salt chiffrée partagée GetAssertion + hmac-secret-mc */
static uint8_t salt_input(Reader* r,FiFidoRequest* q){
    uint32_t fields,bits=0;if(!number(r,5,&fields)||fields<3||fields>4)return 0x12;q->protocol=1;
    while(fields--){uint32_t key,len,v;const uint8_t* p;if(!number(r,0,&key)||key<1||key>4||(bits&(1u<<key)))return 0x12;bits|=1u<<key;
        if(key==1){if(!peer_key(r,q->peer))return 0x02;}
        else if(key==2){if(!bytes(r,2,&p,&len)||(len!=32&&len!=48&&len!=64&&len!=80))return 0x02;q->salt_size=(uint8_t)len;memcpy(q->salt_enc,p,len);}
        else if(key==3){if(!bytes(r,2,&p,&len)||(len!=16&&len!=32))return 0x02;q->salt_auth_size=(uint8_t)len;memcpy(q->salt_auth,p,len);}
        else{if(!number(r,0,&v)||(v!=1&&v!=2))return 0x02;q->protocol=(uint8_t)v;}
    }
    if((bits&14)!=14)return 0x14;
    unsigned iv=q->protocol==2?16:0;
    if(q->salt_auth_size!=(q->protocol==2?32:16)||(q->salt_size!=32+iv&&q->salt_size!=64+iv))return 0x02;
    return 0;
}
static uint8_t large_input(Reader* r,bool make,FiFidoRequest* q){
    uint32_t n,seen=0;if(!number(r,5,&n)||n<1||n>(make?1u:2u))return 0x12;
    while(n--){const uint8_t* p;uint32_t k,v;unsigned m;if(!bytes(r,3,&p,&k))return 0x12;
        if(make&&same(p,k,"support")){if(!bytes(r,3,&p,&k))return 0x12;if(same(p,k,"preferred"))q->large_op=1;else if(same(p,k,"required"))q->large_op=2;else return 0x12;seen=8;}
        else if(!make&&same(p,k,"read")){if(seen&1||!head(r,&m,&v)||m!=7||v!=21)return 0x12;seen|=1;q->large_op=3;}
        else if(!make&&same(p,k,"write")){if(seen&2||!bytes(r,2,&p,&v))return 0x12;seen|=2;q->large_op=4;q->large_fits=v<=FI_FIDO_LARGE_MAX;if(q->large_fits){q->large_size=(uint16_t)v;memcpy(q->large_data,p,v);}}
        else if(!make&&same(p,k,"originalSize")){if(seen&4||!number(r,0,&v))return 0x12;seen|=4;q->large_original=v;}
        else return 0x12;
    }
    if(make)return seen==8?0:0x12;
    if(seen==1)return 0;
    if(seen!=6)return 0x12;
    q->large_fits=q->large_fits&&q->large_original<=FI_FIDO_LARGE_ORIGINAL_MAX;return 0;
}
static uint8_t extensions(Reader* r,bool make,FiFidoRequest* q){
    uint32_t n;if(!number(r,5,&n)||n>8)return 0x12;unsigned seen=0;
    const uint8_t* keys[8];uint32_t sizes[8];unsigned used=0;
    while(n--){const uint8_t* p;uint32_t k,v;unsigned m;
        if(!bytes(r,3,&p,&k)||!unique_text_key(keys,sizes,&used,p,k))return 0x12;
        if(make&&same(p,k,"credProtect")){
            if(seen&1||!number(r,0,&v)||v<1||v>3)return 0x02;
            seen|=1;q->cred_protect=(uint8_t)v;
        }else if(same(p,k,"hmac-secret")){
            if(seen&2)return 0x12;
            seen|=2;
            if(make){if(!head(r,&m,&v)||m!=7||(v!=20&&v!=21))return 0x12;q->hmac_secret=v==21;}
            else{uint8_t error=salt_input(r,q);if(error)return error;q->hmac_secret=true;}
        }else if(same(p,k,"credBlob")){
            if(seen&8)return 0x12;
            seen|=8;
            if(make){const uint8_t* b;uint32_t len;if(!bytes(r,2,&b,&len))return 0x12;q->cred_blob=true;q->cred_blob_fits=len<=FI_FIDO_BLOB_MAX;if(q->cred_blob_fits){q->cred_blob_size=(uint8_t)len;memcpy(q->cred_blob_data,b,len);}}
            else{if(!head(r,&m,&v)||m!=7||v!=21)return 0x02;q->cred_blob=true;}
        }else if(same(p,k,"largeBlob")){
            if(seen&16)return 0x12;
            seen|=16;
            uint8_t error=large_input(r,make,q);if(error)return error;
        }else if(make&&same(p,k,"hmac-secret-mc")){
            if(seen&4)return 0x12;
            seen|=4;uint8_t error=salt_input(r,q);if(error)return error;q->hmac_secret_mc=true;
        }else if(!skip(r,0))return 0x12; /* Extension non supportée, pas de sortie, CBOR borné seul */
    }
    if(q->hmac_secret_mc&&!q->hmac_secret)return 0x14;
    return 0;
}
static uint8_t agreement_request(Reader* r,FiFidoRequest* q){
    uint32_t n,seen=0,sub=0;if(!number(r,5,&n)||n>8)return 0x12;
    while(n--){uint32_t k,v;if(!number(r,0,&k)||!k||k>31||(seen&(1u<<k)))return 0x12;seen|=1u<<k;
        if(k==1){if(!number(r,0,&v)||(v!=1&&v!=2))return 0x02;q->protocol=(uint8_t)v;}
        else if(k==2){if(!number(r,0,&sub))return 0x12;}
        else if(k==3){if(!peer_key(r,q->peer))return 0x02;}
        else if(k==9){if(!number(r,0,&v)||!v||v>255)return 0x02;if((v&~3u)&&v!=FI_CM_PERMISSION)return 0x40;q->permissions=(uint8_t)v;}
        else if(k==10){if(!rp_id(r,q->rp))return 0x02;}
        else if(!skip(r,0))return 0x12;
    }
    if(r->n)return 0x12;
    if(!(seen&4))return 0x14;
    if(sub==2){if((seen&6)!=6)return 0x14;return seen==6?0:0x02;}
    if(sub==7){if(seen!=4&&seen!=6)return 0x02;q->command=FI_FIDO_UV_RETRIES;return 0;}
    if(sub==6){
        const uint32_t required=6u|(1u<<3)|(1u<<9)|(q->permissions==FI_CM_PERMISSION?0u:(1u<<10));
        if((seen&required)!=required)return 0x14;
        if(seen!=required&&!(q->permissions==FI_CM_PERMISSION&&seen==(required|(1u<<10))))return 0x02;
        q->command=FI_FIDO_UV_TOKEN;return 0;
    }
    /* Pas de PIN host global, reset ni changement PIN via host */
    return 0x3e;
}
/* Gestion credentials expérimentale, local-UV ; auth subCommandParams encodés exacts */
static bool cm_descriptor(Reader* r,FiFidoRequest* q){
    uint32_t n;if(!number(r,5,&n)||n<2||n>3)return false;bool id=false,type=false,hints=false;
    while(n--){const uint8_t* p;uint32_t k;if(!bytes(r,3,&p,&k))return false;
        if(same(p,k,"id")){if(id||!bytes(r,2,&p,&k)||k!=32)return false;memcpy(q->ids[0],p,32);id=true;}
        else if(same(p,k,"type")){if(type||!bytes(r,3,&p,&k)||!same(p,k,"public-key"))return false;type=true;}
        else if(same(p,k,"transports")){
            uint32_t count;if(hints||!number(r,4,&count)||count>8)return false;hints=true;
            while(count--){if(!bytes(r,3,&p,&k)||!k||k>32)return false;
                for(uint32_t i=0;i<k;i++)if(p[i]<0x21||p[i]>0x7e)return false;}
        }else return false;
    }q->count=id&&type?1:0;return q->count==1;
}
static uint8_t cm_parse(Reader* r,FiFidoRequest* q){
    uint32_t n,seen=0,params=0;if(!number(r,5,&n)||n>4)return 0x12;
    while(n--){uint32_t k,v;const uint8_t* p;if(!number(r,0,&k)||k<1||k>4||(seen&(1u<<k)))return 0x12;seen|=1u<<k;
        if(k==1){if(!number(r,0,&v)||v>255)return 0x12;q->cm_sub=(uint8_t)v;}
        else if(k==2){const uint8_t* start=r->p;uint32_t m;if(!number(r,5,&m)||m>2)return 0x12;
            while(m--){if(!number(r,0,&v)||v<1||v>3||(params&(1u<<v)))return 0x12;params|=1u<<v;
                if(v==1){if(!bytes(r,2,&p,&v)||v!=32)return 0x12;memcpy(q->application_hash,p,32);}
                else if(!(v==2?cm_descriptor(r,q):user_entity(r,q)))return 0x12;}
            size_t size=(size_t)(r->p-start);if(size>=sizeof q->large_data)return 0x12;
            memcpy(q->large_data+1,start,size);q->large_size=(uint16_t)size;
        }else if(k==3){if(!number(r,0,&v)||(v!=1&&v!=2))return 0x02;q->pin_protocol=(uint8_t)v;}
        else {if(!bytes(r,2,&p,&v)||(v!=16&&v!=32))return 0x33;q->pin_auth_size=(uint8_t)v;memcpy(q->pin_auth,p,v);}
    }
    if(r->n)return 0x12;
    if(!(seen&2))return 0x14;
    if(q->cm_sub<FI_CM_METADATA||q->cm_sub>FI_CM_UPDATE)return 0x3e;
    if(q->cm_sub==FI_CM_RP_NEXT||q->cm_sub==FI_CM_CRED_NEXT)return seen==2?0:0x12;
    if(!(seen&16))return 0x36; /* PUAT requis */
    if(!(seen&8))return 0x14;
    if(q->pin_auth_size!=(q->pin_protocol==2?32:16))return 0x33;
    if((q->cm_sub==FI_CM_METADATA||q->cm_sub==FI_CM_RP_BEGIN)?(seen&4)!=0:q->cm_sub==FI_CM_CRED_BEGIN?params!=2:q->cm_sub==FI_CM_DELETE?params!=4:params!=12)return 0x14;
    q->large_data[0]=q->cm_sub;q->large_size++;return 0;
}
static uint8_t parse_caps(const uint8_t* msg,size_t size,FiFidoRequest* q,bool ed25519){
    if(!msg||!size||size>FI_FIDO_MAX_MSG)return 0x03;
    q->command=*msg++;size--;bool make=q->command==FI_FIDO_MAKE;
    Reader r={msg,size};
    if(q->command==FI_FIDO_AGREEMENT)return agreement_request(&r,q);
    if(q->command==FI_FIDO_CM)return cm_parse(&r,q);
    if(q->command==FI_FIDO_SELECT)return size?0x03:0;
    /* Sélection locale = 1 assertion, pas de continuation ; GetNextAssertion = NOT_ALLOWED */
    if(q->command==0x08)return size?0x03:0x30;
    /* Pas de reset global distant du vault multi-profils */
    if(q->command==0x07)return size?0x03:FI_CTAP_DENIED;
    /* Pas de policy PIN/UV modifiable à distance ni identité entreprise */
    if(q->command==0x0d)return FI_CTAP_UNSUPPORTED;
    if(q->command==0x04)return 0x03; /* GetInfo malformé */
    if(!make&&q->command!=FI_FIDO_GET)return FI_CTAP_UNSUPPORTED;
    uint32_t n,seen=0,keys[16];unsigned used=0;uint8_t alg=0xff;
    if(!number(&r,5,&n)||n>16)return 0x12;
    while(n--){uint32_t k,len;const uint8_t* p;if(!number(&r,0,&k)||!k)return 0x12;
        for(unsigned i=0;i<used;i++)if(keys[i]==k)return 0x12;
        keys[used++]=k;if(k<32)seen|=1u<<k;
        if(k==(make?1u:2u)){if(!bytes(&r,2,&p,&len)||len!=32)return 0x12;memcpy(q->client_hash,p,32);}
        else if(k==(make?2u:1u)){if(!(make?rp_entity(&r,q->rp):rp_id(&r,q->rp)))return 0x12;}
        else if(make&&k==3){if(!user_entity(&r,q))return 0x12;}
        else if(make&&k==4){if(!algorithms(&r,&alg,ed25519))return 0x12;}
        else if(k==(make?5u:3u)){if(!descriptors(&r,q,make))return 0x12;}
        else if(k==(make?7u:5u)){uint8_t error=options(&r,make,q);if(error)return error;}
        else if(k==(make?6u:4u)){uint8_t error=extensions(&r,make,q);if(error)return error;}
        else if(k==(make?8u:6u)){
            if(!bytes(&r,2,&p,&len)||(len!=16&&len!=32))return 0x33;
            q->pin_auth_size=(uint8_t)len;memcpy(q->pin_auth,p,len);
        }else if(k==(make?9u:7u)){
            if(!number(&r,0,&len)||(len!=1&&len!=2))return 0x02;
            q->pin_protocol=(uint8_t)len;
        }
        else if(make&&k==11){ /* attestationFormatsPreference CTAP2.2 ; seul none dispo */
            uint32_t formats;if(!number(&r,4,&formats)||formats>16)return 0x12;
            while(formats--){if(!bytes(&r,3,&p,&len)||!len||len>64)return 0x12;
                for(uint32_t i=0;i<len;i++)if(p[i]<0x21||p[i]>0x7e)return 0x12;}
        }else if(make&&k==10){ /* Pas d'identité ni provisioning d'attestation entreprise */
            if(!number(&r,0,&len))return 0x12;
            return 0x02;
        }else if(!skip(&r,0))return 0x12; /* Paramètre futur inconnu */
    }
    if(r.n)return 0x12;
    if((seen&(make?0x1eu:0x06u))!=(make?0x1eu:0x06u))return 0x14;
    if(make&&alg==0xff)return 0x26;
    if(q->pin_protocol||q->pin_auth_size){
        if(q->pin_auth_size&&!q->pin_protocol)return 0x14;
        if(!q->pin_auth_size||q->pin_auth_size!=(q->pin_protocol==2?32:16))return 0x33;
        /* CTAP2.2 ; pinUvAuthParam valide prime sur uv ; MAC vérifié, broker exige local UV */
        q->uv_option=false;
    }
    if(make)q->algorithm=alg;
    if(!make&&q->large_op==4)q->large_write_allowed=q->allow_list&&q->count;
    if(!make&&q->allow_list&&!q->count)return FI_CTAP_NO_CREDENTIALS;
    return 0;
}
uint8_t fi_fido_parse_caps(const uint8_t* msg,size_t size,FiFidoRequest* q,bool ed25519){
    if(!q)return 0x03;
    fi_wipe(q,sizeof *q);
    uint8_t result=parse_caps(msg,size,q,ed25519);
    if(result)fi_wipe(q,sizeof *q);
    return result;
}
uint8_t fi_fido_parse(const uint8_t* msg,size_t size,FiFidoRequest* q){return fi_fido_parse_caps(msg,size,q,true);}
/* Sortie taille fixe suffit pour tous msg bornés */
typedef struct {uint8_t* p;size_t n,cap;bool ok;} Writer;
static void put(Writer* w,const void* p,size_t n){if(!w->ok||n>w->cap-w->n){w->ok=false;return;}memcpy(w->p+w->n,p,n);w->n+=n;}
static void byte(Writer* w,uint8_t b){put(w,&b,1);}
static void enc(Writer* w,unsigned major,size_t n){if(n<24)byte(w,(uint8_t)(major*32+n));else if(n<=255){byte(w,(uint8_t)(major*32+24));byte(w,(uint8_t)n);}else if(n<=65535){byte(w,(uint8_t)(major*32+25));byte(w,(uint8_t)(n>>8));byte(w,(uint8_t)n);}else {uint32_t v=(uint32_t)n;if((size_t)v!=n){w->ok=false;return;}byte(w,(uint8_t)(major*32+26));for(unsigned i=0;i<4;i++)byte(w,(uint8_t)(v>>(24-8*i)));}}
static size_t response_cap(const FiFidoRequest* q){return q->response_limit&&q->response_limit<FI_FIDO_REPLY?q->response_limit:FI_FIDO_REPLY;}
static void str(Writer* w,const char* s){size_t n=strlen(s);enc(w,3,n);put(w,s,n);}
static void blob(Writer* w,const uint8_t* p,size_t n){enc(w,2,n);put(w,p,n);}
#include "modules/fido_common.inc"

size_t fi_fido_info_limit(bool hmac_secret,bool ed25519,size_t max_message,uint8_t out[FI_FIDO_REPLY]){
    Writer w={out,0,FI_FIDO_REPLY,true};uint8_t aaguid[16]={0};byte(&w,0);byte(&w,(uint8_t)(hmac_secret?0xac:0xa9));
    byte(&w,1);byte(&w,0x82);str(&w,"FIDO_2_0");str(&w,"U2F_V2");
    byte(&w,2);byte(&w,hmac_secret?0x85:0x83);str(&w,"credBlob");str(&w,"largeBlob");str(&w,"credProtect");if(hmac_secret){str(&w,"hmac-secret");str(&w,"hmac-secret-mc");}
    byte(&w,3);blob(&w,aaguid,16);
    byte(&w,4);byte(&w,hmac_secret?0xa7:0xa5);str(&w,"rk");byte(&w,0xf5);str(&w,"up");byte(&w,0xf5);str(&w,"uv");byte(&w,0xf5);str(&w,"plat");byte(&w,0xf4);if(hmac_secret){str(&w,"credMgmt");byte(&w,0xf5);str(&w,"pinUvAuthToken");byte(&w,0xf5);}
    str(&w,"makeCredUvNotRqd");byte(&w,0xf4);
    byte(&w,5);enc(&w,0,max_message);
    if(hmac_secret){byte(&w,6);byte(&w,0x82);byte(&w,2);byte(&w,1);}
    byte(&w,7);byte(&w,FI_FIDO_MAX_IDS);
    byte(&w,8);byte(&w,0x18);byte(&w,32); /* maxCredentialIdLength */
    byte(&w,10);byte(&w,ed25519?0x82:0x81);
    for(unsigned i=0;i<(ed25519?2u:1u);i++){byte(&w,0xa2);str(&w,"alg");byte(&w,i?0x27:0x26);str(&w,"type");str(&w,"public-key");}
    byte(&w,15);enc(&w,0,FI_FIDO_BLOB_MAX);
    if(hmac_secret){byte(&w,17);byte(&w,1); /* 1 tentative UV host ; politique retry locale */
        byte(&w,18);byte(&w,4); /* Registry FIDO, passcode interne */}
    /* CTAP2.2 none implicite, jamais ds attestationFormats ; champ omis */
    return w.ok?w.n:0;
}
size_t fi_fido_info_caps(bool hmac_secret,bool ed25519,uint8_t out[FI_FIDO_REPLY]){return fi_fido_info_limit(hmac_secret,ed25519,FI_FIDO_MAX_MSG,out);}
size_t fi_fido_info_ex(bool hmac_secret,uint8_t out[FI_FIDO_REPLY]){return fi_fido_info_caps(hmac_secret,true,out);}
size_t fi_fido_info(uint8_t out[FI_FIDO_REPLY]){return fi_fido_info_ex(false,out);}
size_t fi_fido_agreement(const FiWeave* api,uint8_t private_key[32],uint8_t out[FI_FIDO_REPLY]){
    uint8_t pub[65];fi_wipe(private_key,32);out[0]=FI_CTAP_OTHER;
    if(!fi_fido_hmac_available(api)||!api->weave_security_ec_generate(WeaveCurveP256,private_key,32,pub,sizeof pub)||pub[0]!=4){fi_wipe(private_key,32);return 1;}
    Writer w={out,0,FI_FIDO_REPLY,true};byte(&w,0);byte(&w,0xa1);byte(&w,1);byte(&w,0xa5);
    byte(&w,1);byte(&w,2);byte(&w,3);byte(&w,0x38);byte(&w,24);byte(&w,0x20);byte(&w,1);byte(&w,0x21);blob(&w,pub+1,32);byte(&w,0x22);blob(&w,pub+33,32);
    fi_wipe(pub,sizeof pub);if(!w.ok){fi_wipe(private_key,32);out[0]=FI_CTAP_OTHER;return 1;}return w.n;
}
/* Dérivation shared-secret pour les 2 protocoles PIN/UV */
static bool agreement_keys(const FiWeave* api,const FiFidoRequest* q,uint8_t mac_key[32],uint8_t aes_key[32]){
    uint8_t z[32]={0},prk[32]={0},zero[32]={0};bool ok=false;
    if(!fi_fido_hmac_available(api)||(q->protocol!=1&&q->protocol!=2)||!api->weave_security_ecdh(WeaveCurveP256,q->agreement_key,32,q->peer,65,z,32))goto end;
    if(q->protocol==1){ok=api->weave_security_sha256(z,32,mac_key);if(ok)memcpy(aes_key,mac_key,32);}
    else{
        static const uint8_t hi[]="CTAP2 HMAC key\x01",ai[]="CTAP2 AES key\x01";
        ok=fi_hmac(FI_SHA256,zero,32,z,32,prk)&&fi_hmac(FI_SHA256,prk,32,hi,sizeof hi-1,mac_key)&&fi_hmac(FI_SHA256,prk,32,ai,sizeof ai-1,aes_key);
    }
end:
    fi_wipe(z,sizeof z);fi_wipe(prk,sizeof prk);if(!ok){fi_wipe(mac_key,32);fi_wipe(aes_key,32);}return ok;
}
size_t fi_fido_uv_token(const FiWeave* api,const FiFidoRequest* q,uint8_t token[32],uint8_t out[FI_FIDO_REPLY]){
    uint8_t mac_key[32]={0},aes_key[32]={0},iv[16]={0},enc_token[48]={0};size_t prefix=q->protocol==2?16:0,result=1;
    fi_wipe(token,32);out[0]=FI_CTAP_OTHER;
    if(q->command!=FI_FIDO_UV_TOKEN||!q->permissions||(q->permissions!=FI_CM_PERMISSION&&((q->permissions&~3u)||!q->rp[0]))||!agreement_keys(api,q,mac_key,aes_key))goto end;
    if(!api->weave_security_random(token,32)||(prefix&&!api->weave_security_random(iv,16)))goto end;
    if(prefix)memcpy(enc_token,iv,16);
    if(!api->weave_security_aes_cbc(true,aes_key,32,iv,token,32,enc_token+prefix,32))goto end;
    Writer w={out,0,response_cap(q),true};byte(&w,0);byte(&w,0xa1);byte(&w,2);blob(&w,enc_token,32+prefix);if(w.ok)result=w.n;
end:
    fi_wipe(mac_key,32);fi_wipe(aes_key,32);fi_wipe(iv,16);fi_wipe(enc_token,sizeof enc_token);
    if(result==1){fi_wipe(token,32);out[0]=FI_CTAP_OTHER;}return result;
}
/* Secret credential domain-séparé ; local UV seul ; jamais stocké ds transport ni dérivé */
static uint8_t hmac_extension(const FiWeave* api,const uint8_t master[32],const FiEntry* e,const FiFidoRequest* q,uint8_t output[80],size_t* size){
    uint8_t mac_key[32]={0},aes_key[32]={0},tag[32]={0},salt[64]={0},secret[32]={0},plain[64]={0},iv[16]={0};
    static const char label[]="FlipIAM FIDO hmac-secret UV v1";
    uint8_t input[sizeof label-1+64];memcpy(input,label,sizeof label-1);memcpy(input+sizeof label-1,e->key+32,64);
    uint8_t status=0x33;*size=0;size_t prefix=q->protocol==2?16:0;
    if(!fi_fido_hmac_available(api)||(q->protocol!=1&&q->protocol!=2)||q->salt_auth_size!=(prefix?32:16)||(q->salt_size!=32+prefix&&q->salt_size!=64+prefix))goto end;
    if(!agreement_keys(api,q,mac_key,aes_key))goto end;
    if(!fi_hmac(FI_SHA256,mac_key,32,q->salt_enc,q->salt_size,tag)||!fi_equal(tag,q->salt_auth,q->salt_auth_size))goto end;
    size_t n=q->salt_size-prefix;if(prefix)memcpy(iv,q->salt_enc,16);
    if(!api->weave_security_aes_cbc(false,aes_key,32,iv,q->salt_enc+prefix,n,salt,n))goto end;
    if(!fi_hmac(FI_SHA256,master,32,input,sizeof input,secret))goto end;
    for(size_t at=0;at<n;at+=32)if(!fi_hmac(FI_SHA256,secret,32,salt+at,32,plain+at))goto end;
    if(prefix){if(!api->weave_security_random(iv,16))goto end;memcpy(output,iv,16);}else memset(iv,0,16);
    if(!api->weave_security_aes_cbc(true,aes_key,32,iv,plain,n,output+prefix,n))goto end;
    *size=n+prefix;status=0;
end:
    fi_wipe(mac_key,sizeof mac_key);fi_wipe(aes_key,sizeof aes_key);fi_wipe(tag,sizeof tag);fi_wipe(salt,sizeof salt);fi_wipe(secret,sizeof secret);fi_wipe(plain,sizeof plain);fi_wipe(iv,sizeof iv);fi_wipe(input,sizeof input);if(status)fi_wipe(output,80);return status;
}
static size_t der_signature(const uint8_t raw[64],uint8_t der[72]){
    size_t n=2;der[0]=0x30;for(unsigned part=0;part<2;part++){
        const uint8_t* p=raw+32*part;size_t k=32;while(k>1&&!*p){p++;k--;}
        bool pad=(*p&0x80)!=0;der[n++]=2;der[n++]=(uint8_t)(k+pad);if(pad)der[n++]=0;memcpy(der+n,p,k);n+=k;
    }der[1]=(uint8_t)(n-2);return n;
}
static size_t error_reply(uint8_t* out,uint8_t status){out[0]=status;return 1;}
/* Énumération lecture seule ds 1 channel+profil ; snapshot keyed ; consent broker/page */
static bool cm_next(uint8_t sub){return sub==FI_CM_RP_NEXT||sub==FI_CM_CRED_NEXT;}
static bool cm_enum(uint8_t sub){return sub>=FI_CM_RP_BEGIN&&sub<=FI_CM_CRED_NEXT;}
static void cm_cose(Writer* w,uint8_t alg,const uint8_t pub[65]){
    if(alg==FI_FIDO_EDDSA_ALG){byte(w,0xa4);byte(w,1);byte(w,1);byte(w,3);byte(w,0x27);byte(w,0x20);byte(w,6);byte(w,0x21);blob(w,pub,32);}
    else {byte(w,0xa5);byte(w,1);byte(w,2);byte(w,3);byte(w,0x26);byte(w,0x20);byte(w,1);byte(w,0x21);blob(w,pub+1,32);byte(w,0x22);blob(w,pub+33,32);}
}
size_t fi_fido_cm_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY],FiCmCursor* cursor){
    memset(cursor,0,sizeof *cursor);
#ifdef FI_RUNTIME_SCOPE
    if(!fi_scope_profile(profile))return error_reply(out,FI_CTAP_DENIED);
#endif
    bool next=cm_next(q->cm_sub),enumerate=cm_enum(q->cm_sub),rps=q->cm_sub==FI_CM_RP_BEGIN||q->cm_sub==FI_CM_RP_NEXT;
    if(q->command!=FI_FIDO_CM||!q->token_profile[0]||strcmp(profile,q->token_profile))return error_reply(out,0x33);
    if(q->cm_sub<FI_CM_METADATA||q->cm_sub>FI_CM_UPDATE)return error_reply(out,0x3e);
    /* Tokens management liés au RP ; énum/modif seulement leur RP */
    if(q->rp[0]){
        if(q->cm_sub==FI_CM_CRED_BEGIN){
            uint8_t bound[32];bool ok=fi_hash(FI_SHA256,(const uint8_t*)q->rp,strlen(q->rp),bound)&&fi_equal(bound,q->application_hash,32);fi_wipe(bound,sizeof bound);
            if(!ok)return error_reply(out,0x33);
        }else if(q->cm_sub!=FI_CM_DELETE&&q->cm_sub!=FI_CM_UPDATE)return error_reply(out,0x33);
    }
    if(next){if(q->pin_auth_size||q->cm_cursor.kind!=q->cm_sub||strcmp(profile,q->cm_cursor.profile)||!q->cm_cursor.index||q->cm_cursor.index>=q->cm_cursor.total)return error_reply(out,0x30);}
    else if(!q->pin_auth_size)return error_reply(out,0x33);
    if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED))return error_reply(out,FI_CTAP_CANCEL);
    FiEntryRef* refs=calloc(FI_MAX_ENTRIES,sizeof *refs);if(!refs)return error_reply(out,FI_CTAP_OTHER);
    uint8_t (*hashes)[32]=rps?calloc(FI_MAX_ENTRIES,32):NULL;
    FiEntry e={0},target={0};FiFidoUser user={0},chosen={0};char id[FI_ID]={0};
    uint8_t snapshot[32]={0},pub[65]={0};
    const uint8_t* rp=next?q->cm_cursor.rp_hash:q->application_hash;
    size_t count=0,resident=0,matches=0,total=0,result=1,index=next?q->cm_cursor.index:0;uint8_t status=FI_CTAP_OTHER;
    if((rps&&!hashes)||!fi_entries(s,profile,master,refs,FI_MAX_ENTRIES,&count))goto end;
    /* Ordre d'énumération répertoire instable entre power cycles */
    for(size_t i=1;i<count;i++){FiEntryRef item=refs[i];size_t k=i;while(k&&strcmp(refs[k-1].id,item.id)>0){refs[k]=refs[k-1];k--;}refs[k]=item;}
    for(size_t i=0;i<count;i++){
        if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
        if(refs[i].kind!=FI_FIDO&&refs[i].kind!=FI_SSH_SK)continue;
#ifdef FI_RUNTIME_SCOPE
        if(!fi_scope_record(profile,refs[i].id,refs[i].kind))continue;
#endif
        if(!fi_entry_read(s,profile,refs[i].id,master,&e))goto end;
        if((!fi_keystore_ref(&e)||fi_keystore_ready(&e))&&e.reserved[0]==FI_FIDO_RESIDENT&&e.alg!=FI_FIDO_U2F_ALG){
            if(!fi_fido_user_meta_read(s,profile,refs[i].id,master,&e,&user))goto end;
            resident++;
            if(enumerate){
                uint8_t data[32+FI_ID+sizeof e+sizeof user];size_t off=0;
                memcpy(data+off,snapshot,32);off+=32;memcpy(data+off,refs[i].id,FI_ID);off+=FI_ID;memcpy(data+off,&e,sizeof e);off+=sizeof e;memcpy(data+off,&user,sizeof user);
                bool ok=fi_hmac(FI_SHA256,master,32,data,sizeof data,snapshot);fi_wipe(data,sizeof data);if(!ok)goto end;
                bool include=false;
                if(rps){
                    /* Hashes RP legacy non réversibles ; metadata hash seul au lieu de cacher les autres RP */
                    size_t k=0;while(k<total&&!fi_equal(hashes[k],e.key+32,32))k++;
                    if(k==total){memcpy(hashes[total],e.key+32,32);include=true;}
                    else if(k==index&&!chosen.rp[0]&&user.rp[0]){target=e;chosen=user;memcpy(id,refs[i].id,FI_ID);}
                }else include=fi_equal(rp,e.key+32,32);
                if(include){if(total==index){target=e;chosen=user;memcpy(id,refs[i].id,FI_ID);}total++;}
            }else if(q->count==1&&fi_equal(q->ids[0],e.key+64,32)){matches++;target=e;chosen=user;memcpy(id,refs[i].id,FI_ID);}
        }
        fi_wipe(&user,sizeof user);fi_wipe(&e,sizeof e);
    }
    if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
    if(q->cm_sub==FI_CM_METADATA){
        size_t remaining=FI_MAX_ENTRIES-count;
#ifdef FI_RUNTIME_SCOPE
        if(fi_runtime_scope.enabled)remaining=(!fi_runtime_scope.entry[0]&&remaining)?1:0;
#endif
        Writer w={out,0,response_cap(q),true};byte(&w,0);byte(&w,0xa2);byte(&w,1);enc(&w,0,resident);byte(&w,2);enc(&w,0,remaining);
        if(w.ok){status=0;result=w.n;}else status=0x15;goto end;
    }
    if(enumerate){
        if(next&&(total!=q->cm_cursor.total||!fi_equal(snapshot,q->cm_cursor.snapshot,32))){status=0x30;goto end;}
        if(index>=total){status=FI_CTAP_NO_CREDENTIALS;goto end;}
        Writer w={out,0,response_cap(q),true};byte(&w,0);
        if(rps){byte(&w,next?0xa2:0xa3);byte(&w,3);byte(&w,chosen.rp[0]?0xa1:0xa0);if(chosen.rp[0]){str(&w,"id");str(&w,chosen.rp);}byte(&w,4);blob(&w,target.key+32,32);if(!next){byte(&w,5);enc(&w,0,total);}}
        else {
            if(!api||!api->security)goto end;
            if(fi_keystore_ref(&target)){if(!fi_keystore_fido_public(s,api,profile,id,master,pub))goto end;}
            else if(target.alg==FI_FIDO_EDDSA_ALG){if(!api->weave_security_ed25519_public||!api->weave_security_ed25519_public(target.key,32,pub,32))goto end;}
            else if(target.alg||!api->weave_security_ec_public||!api->weave_security_ec_public(WeaveCurveP256,target.key,32,pub,65)||pub[0]!=4)goto end;
            byte(&w,next?0xa4:0xa5);byte(&w,6);byte(&w,(uint8_t)(0xa1+!!chosen.name[0]+!!chosen.display[0]));str(&w,"id");blob(&w,chosen.user,target.reserved[1]);
            if(chosen.name[0]){str(&w,"name");str(&w,chosen.name);}if(chosen.display[0]){str(&w,"displayName");str(&w,chosen.display);}
            byte(&w,7);byte(&w,0xa2);str(&w,"id");blob(&w,target.key+64,32);str(&w,"type");str(&w,"public-key");byte(&w,8);cm_cose(&w,target.alg,pub);
            if(!next){byte(&w,9);enc(&w,0,total);}byte(&w,10);byte(&w,3); /* Toutes assertions exigent local UV */
        }
        if(!w.ok){status=0x15;goto end;}
        if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
        if(index+1<total){cursor->kind=rps?FI_CM_RP_NEXT:FI_CM_CRED_NEXT;cursor->index=(uint8_t)(index+1);cursor->total=(uint8_t)total;memcpy(cursor->profile,profile,FI_ID);memcpy(cursor->rp_hash,rp,32);memcpy(cursor->snapshot,snapshot,32);}
        status=0;result=w.n;goto end;
    }
    if(matches!=1){status=matches?FI_CTAP_OTHER:q->rp[0]?0x33:FI_CTAP_NO_CREDENTIALS;goto end;}
    if(q->rp[0]){
        uint8_t bound[32];bool ok=fi_hash(FI_SHA256,(const uint8_t*)q->rp,strlen(q->rp),bound)&&fi_equal(bound,target.key+32,32);fi_wipe(bound,sizeof bound);
        if(!ok){status=0x33;goto end;}
    }
    if(q->cm_sub==FI_CM_UPDATE){
        if(target.reserved[1]!=q->user_size||!fi_equal(chosen.user,q->user,q->user_size)){status=0x02;goto end;}
        memcpy(chosen.name,q->account_name,sizeof chosen.name);memcpy(chosen.display,q->account_display,sizeof chosen.display);
    }
    if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
    if(q->cm_sub==FI_CM_DELETE?(fi_keystore_ref(&target)?fi_keystore_delete(s,api,profile,id,master):fi_entry_delete(s,profile,id)):fi_fido_user_meta_update(s,profile,id,master,&target,&chosen))status=0;
end:
    fi_wipe(&e,sizeof e);fi_wipe(&target,sizeof target);fi_wipe(&user,sizeof user);fi_wipe(&chosen,sizeof chosen);fi_wipe(snapshot,sizeof snapshot);fi_wipe(pub,sizeof pub);fi_wipe(refs,FI_MAX_ENTRIES*sizeof *refs);free(refs);
    if(hashes){fi_wipe(hashes,FI_MAX_ENTRIES*32);free(hashes);}
    if(status){fi_wipe(out,FI_FIDO_REPLY);fi_wipe(cursor,sizeof *cursor);return error_reply(out,status);}if(result==1)return error_reply(out,0);return result;
}
size_t fi_fido_execute_created(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY],char created[FI_ID]){
    if(created)created[0]=0;
#ifdef FI_RUNTIME_SCOPE
    if(!fi_scope_profile(profile))return error_reply(out,FI_CTAP_DENIED);
    if(fi_runtime_scope.enabled&&q->command==FI_FIDO_MAKE&&!created)return error_reply(out,FI_CTAP_DENIED);
#endif
    if(q->command==FI_FIDO_CM){FiCmCursor cursor;size_t n=fi_fido_cm_execute(s,api,profile,master,q,cancelled,out,&cursor);fi_wipe(&cursor,sizeof cursor);return n;}
    if(!api||!api->security||!api->weave_security_random||!api->weave_security_sha256||!api->weave_security_ec_generate||!api->weave_security_ecdsa_sign)return error_reply(out,FI_CTAP_OTHER);
    uint8_t rp[32],auth[384]={0},pub[65]={0},raw[64]={0},hash[32]={0},der[72]={0};FiEntry e={0};char id[FI_ID]={0};
    size_t result=1;uint8_t status=FI_CTAP_OTHER;bool found=false,native_pending=false;size_t count=0;
    uint8_t user[FI_FIDO_USER_MAX]={0};size_t user_size=0;
    bool discover=q->command==FI_FIDO_GET&&!q->allow_list&&!q->count;
    if(q->pin_auth_size&&(!q->token_profile[0]||strcmp(profile,q->token_profile))){status=0x33;goto end;}
    if(q->count>FI_FIDO_MAX_IDS||(q->command==FI_FIDO_GET&&q->allow_list&&!q->count)){status=FI_CTAP_NO_CREDENTIALS;goto end;}
    if(!api->weave_security_sha256((const uint8_t*)q->rp,strlen(q->rp),rp))goto end;
    if(!(discover?fi_fido_find_resident(s,profile,master,rp,&e,id,&found,&count):fi_fido_find_id(s,profile,master,rp,(const uint8_t*)q->ids,q->count,&e,id,&found,&count)))goto end;
    memcpy(auth,rp,32);auth[32]=0x05; /* Présence user locale + PIN frais */
    Writer w={out,0,response_cap(q),true};
    if(q->command==FI_FIDO_MAKE){
        if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
        if(found){status=0x19;goto end;}
#ifdef FI_RUNTIME_SCOPE
        if(!fi_scope_create(profile,!strncmp(q->rp,"ssh:",4)?FI_SSH_SK:FI_FIDO)){status=0x28;goto end;}
#endif
        if(count>=FI_MAX_ENTRIES){status=0x28;goto end;}
        if(q->resident){
            if(!q->user_size||q->user_size>FI_FIDO_USER_MAX){status=0x14;goto end;}
            size_t matches=0;bool duplicate=false;
            if(!fi_fido_candidates(s,profile,master,rp,NULL,0,NULL,&matches,q->user,q->user_size,&duplicate))goto end;
            if(duplicate||matches>=FI_FIDO_CANDIDATE_MAX){status=0x28;goto end;} /* Pas de remplacement silencieux */
        }
        e.kind=!strncmp(q->rp,"ssh:",4)?FI_SSH_SK:FI_FIDO;e.key_len=96;e.alg=q->algorithm;memcpy(e.key+32,rp,32);
        if(fi_fido_hmac_available(api))e.reserved[2]=FI_FIDO_HMAC_ENABLED;
        if(q->hmac_secret_mc&&!q->hmac_secret){status=0x14;goto end;}
        if(q->hmac_secret&&!fi_fido_hmac_available(api)){status=0x16;goto end;}
        if(!api->weave_security_random(e.key+64,32))goto end;
        if(!api->keystore&&e.alg==FI_FIDO_EDDSA_ALG){if(!api->weave_security_ed25519_generate||!api->weave_security_ed25519_sign||!api->weave_security_ed25519_generate(e.key,32,pub,32))goto end;}
        else if(!api->keystore&&(e.alg||!api->weave_security_ec_generate(WeaveCurveP256,e.key,32,pub,sizeof pub)||pub[0]!=4))goto end;
        const char* label=q->resident&&q->user_name[0]?q->user_name:q->rp;
        size_t len=strlen(label);if(len>=FI_NAME)len=FI_NAME-1;memcpy(e.name,label,len);e.name[len]=0;
        if(api->keystore){e.reserved[0]=q->resident?FI_FIDO_RESIDENT:0;e.reserved[1]=q->resident?q->user_size:0;e.reserved[3]=q->cred_blob&&q->cred_blob_fits?(uint8_t)(q->cred_blob_size+1):0;
            if(!fi_keystore_fido_begin(s,api,profile,master,&e,id,pub))goto end;
            native_pending=true;}
        auth[32]|=0x40; /* Données credential attesté suivent */
        auth[53]=0;auth[54]=32;memcpy(auth+55,e.key+64,32);
        Writer cose={auth,87,sizeof auth,true};
        if(e.alg==FI_FIDO_EDDSA_ALG){byte(&cose,0xa4);byte(&cose,1);byte(&cose,1);byte(&cose,3);byte(&cose,0x27);byte(&cose,0x20);byte(&cose,6);byte(&cose,0x21);blob(&cose,pub,32);}
        else {byte(&cose,0xa5);byte(&cose,1);byte(&cose,2);byte(&cose,3);byte(&cose,0x26);byte(&cose,0x20);byte(&cose,1);byte(&cose,0x21);blob(&cose,pub+1,32);byte(&cose,0x22);blob(&cose,pub+33,32);}
        if(q->cred_protect||q->hmac_secret||q->cred_blob){
            auth[32]|=0x80;byte(&cose,(uint8_t)(0xa0+(q->cred_protect?1:0)+(q->hmac_secret?1:0)+(q->hmac_secret_mc?1:0)+(q->cred_blob?1:0)));
            if(q->cred_blob){str(&cose,"credBlob");byte(&cose,q->cred_blob_fits?0xf5:0xf4);}
            if(q->cred_protect){str(&cose,"credProtect");byte(&cose,3);}
            if(q->hmac_secret){str(&cose,"hmac-secret");byte(&cose,0xf5);}
            if(q->hmac_secret_mc){
                uint8_t encrypted[80];size_t encrypted_size=0;
                status=hmac_extension(api,master,&e,q,encrypted,&encrypted_size);
                if(status){fi_wipe(encrypted,sizeof encrypted);goto end;}
                status=FI_CTAP_OTHER;str(&cose,"hmac-secret-mc");blob(&cose,encrypted,encrypted_size);fi_wipe(encrypted,sizeof encrypted);
            }
        }
        if(!cose.ok)goto end;
        bool large_supported=q->large_op!=0; /* Toutes clés CTAP2 stockées localement */
        byte(&w,0);byte(&w,large_supported?0xa4:0xa3);byte(&w,1);str(&w,"none");byte(&w,2);blob(&w,auth,cose.n);byte(&w,3);byte(&w,0xa0);
        if(large_supported){byte(&w,6);byte(&w,0xa1);str(&w,"largeBlob");byte(&w,0xa1);str(&w,"supported");byte(&w,0xf5);}
        if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
        if(!w.ok){status=0x15;goto end;} /* Ne pas committer un credential inaccessible */
        FiFidoUser meta={0};if(q->resident)memcpy(meta.user,q->user,q->user_size);memcpy(meta.rp,q->rp,sizeof meta.rp);memcpy(meta.name,q->account_name,sizeof meta.name);memcpy(meta.display,q->account_display,sizeof meta.display);
        native_pending=false; /* Résultat commit incertain ; garder la référence */
        bool registered=w.ok&&(fi_keystore_ref(&e)?fi_fido_register_native_meta(s,profile,id,master,&e,q->resident?q->user:NULL,q->resident?q->user_size:0,q->cred_blob&&q->cred_blob_fits?q->cred_blob_data:NULL,q->cred_blob&&q->cred_blob_fits?q->cred_blob_size:0,q->resident?&meta:NULL):
#ifdef FI_RUNTIME_SCOPE
            fi_runtime_register_meta(s,profile,master,&e,q->resident?q->user:NULL,q->resident?q->user_size:0,q->cred_blob&&q->cred_blob_fits?q->cred_blob_data:NULL,q->cred_blob&&q->cred_blob_fits?q->cred_blob_size:0,q->resident?&meta:NULL,id)
#else
            fi_fido_register_meta(s,profile,master,&e,q->resident?q->user:NULL,q->resident?q->user_size:0,q->cred_blob&&q->cred_blob_fits?q->cred_blob_data:NULL,q->cred_blob&&q->cred_blob_fits?q->cred_blob_size:0,q->resident?&meta:NULL)
#endif
        );
        fi_wipe(&meta,sizeof meta);if(!registered)goto end;
        if(created){
            if(id[0])memcpy(created,id,FI_ID);
            else {FiEntry saved={0};bool match=false;size_t total=0;
                if(fi_fido_find_id(s,profile,master,rp,e.key+64,1,&saved,id,&match,&total)&&match)memcpy(created,id,FI_ID);
                fi_wipe(&saved,sizeof saved);
            }
        }
    }else if(q->command==FI_FIDO_GET){
        if(!found){status=FI_CTAP_NO_CREDENTIALS;goto end;}
        if(e.reserved[0]==FI_FIDO_RESIDENT&&!fi_fido_user_read(s,profile,id,master,&e,user,&user_size))goto end;
        if(discover&&!user_size)goto end;
        if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
        size_t auth_len=37;
        bool hmac_output=q->hmac_secret&&e.reserved[2]==FI_FIDO_HMAC_ENABLED;
        if(q->cred_blob||hmac_output){
            auth[32]|=0x80;Writer ext={auth,37,sizeof auth-32,true};byte(&ext,(uint8_t)(0xa0+(q->cred_blob?1:0)+(hmac_output?1:0)));
            if(q->cred_blob){uint8_t stored[FI_FIDO_BLOB_MAX];size_t stored_size=0;
                bool ok=fi_fido_blob_read(s,profile,id,master,&e,stored,&stored_size);
                if(ok){str(&ext,"credBlob");blob(&ext,stored,stored_size);}fi_wipe(stored,sizeof stored);if(!ok)goto end;
            }
            if(hmac_output){uint8_t secret_out[80];size_t secret_size=0;
                status=hmac_extension(api,master,&e,q,secret_out,&secret_size);
                if(status){fi_wipe(secret_out,sizeof secret_out);goto end;}
                status=FI_CTAP_OTHER;str(&ext,"hmac-secret");blob(&ext,secret_out,secret_size);fi_wipe(secret_out,sizeof secret_out);
            }
            if(!ext.ok)goto end;
            auth_len=ext.n;
        }
        memcpy(auth+auth_len,q->client_hash,32);
        size_t der_len;
        if(e.alg==FI_FIDO_EDDSA_ALG){if(!(fi_keystore_ref(&e)?fi_keystore_fido_sign(s,api,profile,id,master,auth,auth_len+32,der):api->weave_security_ed25519_sign&&api->weave_security_ed25519_sign(e.key,32,auth,auth_len+32,der,64)))goto end;der_len=64;}
        else {if(e.alg||!api->weave_security_sha256(auth,auth_len+32,hash)||!(fi_keystore_ref(&e)?fi_keystore_fido_sign(s,api,profile,id,master,hash,32,raw):api->weave_security_ecdsa_sign(WeaveCurveP256,e.key,32,hash,32,raw,64)))goto end;der_len=der_signature(raw,der);}
        if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
        uint8_t large[FI_FIDO_LARGE_MAX]={0};size_t large_size=0;uint32_t original=0;bool large_written=false,large_response=q->large_op==4;
        bool resident=e.reserved[0]==FI_FIDO_RESIDENT;
        if(q->large_op==3){
            FiLargeResult lr=fi_fido_large_read(s,profile,id,master,&e,large,&large_size,&original);
            if(lr==FI_LARGE_ERROR){fi_wipe(large,sizeof large);goto end;}large_response=lr==FI_LARGE_OK;
        }
        bool selected=q->user_selected&&user_size;
        byte(&w,0);byte(&w,(uint8_t)(0xa3+(user_size?1:0)+(selected?1:0)+(large_response?1:0)));byte(&w,1);byte(&w,0xa2);str(&w,"id");blob(&w,e.key+64,32);str(&w,"type");str(&w,"public-key");byte(&w,2);blob(&w,auth,auth_len);byte(&w,3);blob(&w,der,der_len);
        if(user_size){byte(&w,4);byte(&w,0xa1);str(&w,"id");blob(&w,user,user_size);}
        if(selected){byte(&w,6);byte(&w,0xf5);}
        if(large_response){byte(&w,8);byte(&w,0xa1);str(&w,"largeBlob");
            if(q->large_op==3){byte(&w,0xa2);str(&w,"blob");blob(&w,large,large_size);str(&w,"originalSize");enc(&w,0,original);}
            else{byte(&w,0xa1);str(&w,"written");byte(&w,0xf4);}
        }
        fi_wipe(large,sizeof large);if(!w.ok){status=0x15;goto end;}
        if(cancelled&&__atomic_load_n(cancelled,__ATOMIC_RELAXED)){status=FI_CTAP_CANCEL;goto end;}
        /* Sélection locale ne transforme pas discovery en écriture */
        if(q->large_op==4&&q->large_write_allowed&&q->large_fits&&q->allow_list&&q->count){
            large_written=fi_fido_large_write(s,profile,id,master,&e,q->large_data,q->large_size,q->large_original);
            if(large_written)out[w.n-1]=0xf5;
        }
        if(resident){FiFidoUser meta;if(fi_fido_user_meta_read(s,profile,id,master,&e,&meta)&&!meta.rp[0]){memcpy(meta.rp,q->rp,sizeof meta.rp);(void)fi_fido_user_meta_update(s,profile,id,master,&e,&meta);}fi_wipe(&meta,sizeof meta);}
    }else goto end;
    status=0;result=w.n;
end:
    if(native_pending)(void)fi_keystore_delete(s,api,profile,id,master);
    fi_wipe(user,sizeof user);fi_wipe(&e,sizeof e);fi_wipe(raw,sizeof raw);fi_wipe(hash,sizeof hash);fi_wipe(auth,sizeof auth);fi_wipe(der,sizeof der);fi_wipe(pub,sizeof pub);
    if(status){fi_wipe(out,FI_FIDO_REPLY);return error_reply(out,status);}return result;
}

size_t fi_fido_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY]){
    return fi_fido_execute_created(s,api,profile,master,q,cancelled,out,NULL);
}

/* U2F HID, APDU extended, credentials ES256 dédiés, auth locale ; attestation logicielle */
static uint16_t u2f_parse(const uint8_t* a,size_t n,FiFidoRequest* q){
    if(!a||n<4||n>FI_FIDO_MAX_MSG)return 0x6700;
    if(a[0])return 0x6e00;
    if(a[3])return 0x6a86;
    if(a[1]==3){
        if(a[2])return 0x6a86;
        if(n==4||(n==5&&(!a[4]||a[4]>=6))||(n==7&&!a[4]&&(((unsigned)a[5]<<8)|a[6])>=6)||(n==7&&!a[4]&&!a[5]&&!a[6])||(n==9&&!a[4]&&!a[5]&&!a[6]&&!a[7]&&!a[8]))return 0x9000;
        return 0x6700;
    }
    if(a[1]!=1&&a[1]!=2)return 0x6d00;
    if(n<7||a[4])return 0x6700; /* APDU extended HID seulement */
    size_t len=((size_t)a[5]<<8)|a[6];
    if(n!=7+len&&n!=9+len)return 0x6700;
    if(n==9+len){size_t le=((size_t)a[n-2]<<8)|a[n-1];if(le&&le<(a[1]==1?FI_U2F_REPLY_LIMIT-2u:77u))return 0x6700;}
    if(a[1]==1){if(a[2])return 0x6a86;if(len!=64)return 0x6700;q->command=FI_U2F_REGISTER;}
    else {if(a[2]!=3&&a[2]!=7)return 0x6a86; /* Pas de signature silencieuse */
        if(len<65||len!=65u+a[71])return 0x6700;
        if(a[71]!=32)return 0x6a80;
        q->command=a[2]==7?FI_U2F_CHECK:FI_U2F_AUTH;q->count=1;memcpy(q->ids[0],a+72,32);
    }
    memcpy(q->client_hash,a+7,32);memcpy(q->application_hash,a+39,32);return 0;
}
uint16_t fi_u2f_parse(const uint8_t* a,size_t n,FiFidoRequest* q){
    if(!q)return 0x6700;
    fi_wipe(q,sizeof *q);
    uint16_t result=u2f_parse(a,n,q);
    if(result)fi_wipe(q,sizeof *q);
    return result;
}
static size_t u2f_status(uint8_t* out,uint16_t status){out[0]=(uint8_t)(status>>8);out[1]=(uint8_t)status;return 2;}
static bool u2f_cancelled(const uint32_t* c){return c&&__atomic_load_n(c,__ATOMIC_RELAXED);}
/* Helper DER pour cert d'attestation auto-signé par enregistrement */
static void asn1(Writer* w,uint8_t tag,const void* p,size_t n){
    byte(w,tag);if(n<128)byte(w,(uint8_t)n);else if(n<=255){byte(w,0x81);byte(w,(uint8_t)n);}else if(n<=65535){byte(w,0x82);byte(w,(uint8_t)(n>>8));byte(w,(uint8_t)n);}else{w->ok=false;return;}if(n)put(w,p,n);
}
static size_t attestation_cert(const FiWeave* api,const uint8_t private_key[32],const uint8_t public_key[65],uint8_t out[384]){
    static const uint8_t alg[]={0x30,0x0a,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
    static const uint8_t ec[]={0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
    static const uint8_t name[]={0x30,0x1c,0x31,0x1a,0x30,0x18,0x06,0x03,0x55,0x04,0x03,0x0c,0x11,'F','l','i','p','I','A','M',' ','U','n','t','r','u','s','t','e','d'};
    static const uint8_t validity[]={0x30,0x1e,0x17,13,'2','0','0','1','0','1','0','0','0','0','0','0','Z',0x17,13,'4','9','1','2','3','1','2','3','5','9','5','9','Z'};
    uint8_t serial[16],pub[66]={0},spki[96],body[256],tbs[272],hash[32],raw[64],sig[73]={0},cert[376];size_t result=0;
    if(!api->weave_security_random(serial,sizeof serial))goto end;
    serial[0]=(serial[0]&0x3f)|0x40;memcpy(pub+1,public_key,65);
    Writer k={spki,0,sizeof spki,true};put(&k,ec,sizeof ec);asn1(&k,3,pub,sizeof pub);
    Writer b={body,0,sizeof body,true};asn1(&b,2,serial,sizeof serial);put(&b,alg,sizeof alg);put(&b,name,sizeof name);put(&b,validity,sizeof validity);put(&b,name,sizeof name);asn1(&b,0x30,spki,k.n);
    Writer t={tbs,0,sizeof tbs,true};asn1(&t,0x30,body,b.n);
    if(!k.ok||!b.ok||!t.ok||!api->weave_security_sha256(tbs,t.n,hash)||!api->weave_security_ecdsa_sign(WeaveCurveP256,private_key,32,hash,32,raw,64))goto end;
    size_t n=der_signature(raw,sig+1);Writer c={cert,0,sizeof cert,true};put(&c,tbs,t.n);put(&c,alg,sizeof alg);asn1(&c,3,sig,n+1);
    Writer w={out,0,384,true};asn1(&w,0x30,cert,c.n);if(c.ok&&w.ok)result=w.n;
end:
    fi_wipe(raw,sizeof raw);fi_wipe(hash,sizeof hash);fi_wipe(sig,sizeof sig);return result;
}
size_t fi_u2f_execute_created(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY],char created[FI_ID]){
    if(created)created[0]=0;
#ifdef FI_RUNTIME_SCOPE
    if(!fi_scope_profile(profile)||(fi_runtime_scope.enabled&&q->command==FI_U2F_REGISTER&&!created))return u2f_status(out,0x6985);
#endif
    FiEntry e={0};char id[FI_ID]={0};bool found=false,native_pending=false;size_t count=0,result=0;uint16_t status=0x6f00;
    uint8_t public_key[65],att_private[32],att_public[65],cert[384],data[162],hash[32],raw[64],der[72];
    if(!api||!api->security||!api->weave_security_sha256||!api->weave_security_ec_generate||!api->weave_security_random||!api->weave_security_ecdsa_sign)goto end;
    if(u2f_cancelled(cancelled)){status=0x6985;goto end;}
    if(q->command!=FI_U2F_REGISTER&&q->command!=FI_U2F_AUTH&&q->command!=FI_U2F_CHECK)goto end;
    if(!fi_u2f_find(s,profile,master,q->application_hash,q->command==FI_U2F_REGISTER?NULL:q->ids[0],&e,id,&found,&count))goto end;
    if(q->command==FI_U2F_CHECK){status=found?0x6985:0x6a80;goto end;}
    if(q->command==FI_U2F_REGISTER){
#ifdef FI_RUNTIME_SCOPE
        if(!fi_scope_create(profile,FI_FIDO)){status=0x6a84;goto end;}
#endif
        if(count>=FI_MAX_ENTRIES){status=0x6a84;goto end;}
        e.kind=FI_FIDO;e.alg=FI_FIDO_U2F_ALG;e.key_len=96;memcpy(e.key+32,q->application_hash,32);
        if(!api->weave_security_random(e.key+64,32)||(!api->keystore&&(!api->weave_security_ec_generate(WeaveCurveP256,e.key,32,public_key,65)||public_key[0]!=4))||!api->weave_security_ec_generate(WeaveCurveP256,att_private,32,att_public,65)||att_public[0]!=4)goto end;
        snprintf(e.name,sizeof e.name,"U2F %02x%02x%02x%02x",q->application_hash[0],q->application_hash[1],q->application_hash[2],q->application_hash[3]);
        if(api->keystore){if(!fi_keystore_fido_begin(s,api,profile,master,&e,id,public_key))goto end;native_pending=true;}
        size_t cn=attestation_cert(api,att_private,att_public,cert);if(!cn)goto end;
        data[0]=0;memcpy(data+1,q->application_hash,32);memcpy(data+33,q->client_hash,32);memcpy(data+65,e.key+64,32);memcpy(data+97,public_key,65);
        if(!api->weave_security_sha256(data,sizeof data,hash)||!api->weave_security_ecdsa_sign(WeaveCurveP256,att_private,32,hash,32,raw,64))goto end;
        size_t sn=der_signature(raw,der);Writer w={out,0,FI_FIDO_REPLY,true};byte(&w,5);put(&w,public_key,65);byte(&w,32);put(&w,e.key+64,32);put(&w,cert,cn);put(&w,der,sn);byte(&w,0x90);byte(&w,0);
        if(u2f_cancelled(cancelled)){status=0x6985;goto end;}
        if(!w.ok)goto end;
        native_pending=false;
        if(!(fi_keystore_ref(&e)?fi_keystore_fido_commit(s,profile,id,master,&e):fi_entry_write(s,profile,id,master,&e)))goto end;
        if(created)memcpy(created,id,FI_ID);
        result=w.n;
    }else{
        if(!found){status=0x6a80;goto end;}if(e.counter>=UINT32_MAX)goto end;
        /* Réserver avant signature ; signature annulée peut sauter un compteur */
        e.counter++;if(!(fi_keystore_ref(&e)?fi_keystore_fido_commit(s,profile,id,master,&e):fi_entry_write(s,profile,id,master,&e)))goto end;
        out[0]=1;for(unsigned i=0;i<4;i++)out[1+i]=(uint8_t)(e.counter>>(24-8*i));
        memcpy(data,q->application_hash,32);memcpy(data+32,out,5);memcpy(data+37,q->client_hash,32);
        if(!api->weave_security_sha256(data,69,hash)||!(fi_keystore_ref(&e)?fi_keystore_fido_sign(s,api,profile,id,master,hash,32,raw):api->weave_security_ecdsa_sign(WeaveCurveP256,e.key,32,hash,32,raw,64)))goto end;
        if(u2f_cancelled(cancelled)){status=0x6985;goto end;}
        size_t sn=der_signature(raw,der);memcpy(out+5,der,sn);out[5+sn]=0x90;out[6+sn]=0;result=7+sn;
    }
end:
    if(native_pending)(void)fi_keystore_delete(s,api,profile,id,master);
    fi_wipe(&e,sizeof e);fi_wipe(att_private,sizeof att_private);fi_wipe(data,sizeof data);fi_wipe(raw,sizeof raw);fi_wipe(hash,sizeof hash);fi_wipe(der,sizeof der);
    if(!result){fi_wipe(out,FI_FIDO_REPLY);return u2f_status(out,status);}return result;
}

size_t fi_u2f_execute(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const FiFidoRequest* q,const uint32_t* cancelled,uint8_t out[FI_FIDO_REPLY]){
    return fi_u2f_execute_created(s,api,profile,master,q,cancelled,out,NULL);
}
