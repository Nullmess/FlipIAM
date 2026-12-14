#include "compact.h"
#include "openpgp.h"
#include "pki.h"
#include <string.h>
/* Carte OpenPGP 3.4.1 (SELECT, GET DATA, PSO, INTERNAL AUTH) ; consent local frais */
static const uint8_t prefix[]={0xd2,0x76,0x00,0x01,0x24,0x01};
static const uint8_t attr[]={0x13,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
static const uint8_t ed_attr[]={0x16,0x2b,0x06,0x01,0x04,0x01,0xda,0x47,0x0f,0x01};
static unsigned wire_role(uint8_t role){return role==FI_PGP_SIGN?0:role==FI_PGP_DEC?1:2;}
static size_t own_attributes(const FiOpenPgp* p,uint8_t out[10]){
    if(p->rsa_algorithm){unsigned bits=p->rsa_algorithm==FI_RSA_2048?2048:3072;uint8_t a[]={1,(uint8_t)(bits>>8),(uint8_t)bits,0,32,0};memcpy(out,a,sizeof a);return sizeof a;}
    if(p->ed25519){memcpy(out,ed_attr,sizeof ed_attr);return sizeof ed_attr;}
    memcpy(out,attr,sizeof attr);if(p->role==FI_PGP_DEC)out[0]=0x12;return sizeof attr;
}
/* Empreintes OpenPGP v4 (RFC 9580) ; date legacy inconnue reste inconnue */
static void public_metadata(FiOpenPgp* p,uint32_t stamp){
    if(stamp<1577836800u)return;
    uint8_t packet[FI_RSA_MAX+32]={0x99,0,0,4};size_t n=4;
    for(unsigned i=0;i<4;i++)packet[n++]=(uint8_t)(stamp>>(24-8*i));
    if(p->rsa_algorithm){
        size_t width=p->rsa_algorithm==FI_RSA_2048?256u:384u;
        packet[n++]=1;packet[n++]=(uint8_t)(width*8>>8);packet[n++]=(uint8_t)(width*8);
        memcpy(packet+n,p->public_key,width);n+=width;
        const uint8_t exponent[]={0,17,1,0,1};memcpy(packet+n,exponent,sizeof exponent);n+=sizeof exponent;
    }else if(p->ed25519){
        const uint8_t header[]={22,9,0x2b,6,1,4,1,0xda,0x47,0x0f,1,1,7,0x40};
        memcpy(packet+n,header,sizeof header);n+=sizeof header;memcpy(packet+n,p->public_key,32);n+=32;
    }else{
        const uint8_t oid[]={8,0x2a,0x86,0x48,0xce,0x3d,3,1,7,2,3};
        packet[n++]=p->role==FI_PGP_DEC?18:19;memcpy(packet+n,oid,sizeof oid);n+=sizeof oid;
        memcpy(packet+n,p->public_key,65);n+=65;
        if(p->role==FI_PGP_DEC){const uint8_t kdf[]={3,1,8,7};memcpy(packet+n,kdf,sizeof kdf);n+=sizeof kdf;}
    }
    packet[1]=(uint8_t)((n-3)>>8);packet[2]=(uint8_t)(n-3);
    if(fi_hash(FI_SHA1,packet,n,p->fingerprint))memcpy(p->created,packet+4,4);
    fi_wipe(packet,sizeof packet);
}
void fi_openpgp_set_roles(FiOpenPgp* target,FiOpenPgp* const slots[3]){
    memset(target->attrs,0,sizeof target->attrs);memset(target->attrs_size,0,sizeof target->attrs_size);
    target->role_mask=0;
    memset(target->fingerprints,0,sizeof target->fingerprints);memset(target->creation_dates,0,sizeof target->creation_dates);
    for(unsigned i=0;i<3;i++)if(slots[i]&&slots[i]->role==i){unsigned w=wire_role(i);target->attrs_size[w]=(uint8_t)own_attributes(slots[i],target->attrs[w]);target->role_mask|=(uint8_t)(1u<<i);memcpy(target->fingerprints[w],slots[i]->fingerprint,20);memcpy(target->creation_dates[w],slots[i]->created,4);}
}
static void own_role(FiOpenPgp* p){FiOpenPgp* slots[3]={0};slots[p->role]=p;fi_openpgp_set_roles(p,slots);}
bool fi_openpgp_init(FiOpenPgp* p,const FiWeave* api,const FiEntry* e){
    fi_wipe(p,sizeof *p);
    if(!api||!api->weave_security_sha256||e->kind!=FI_OPENPGP||e->alg>FI_PGP_DEC)return false;
    p->role=e->alg;p->role_mask=(uint8_t)(1u<<e->alg);p->ed25519=e->reserved[0]==FI_PGP_ED25519;
    if(fi_keystore_ref(e)){
        if(!fi_keystore_ready(e)||!api->keystore||(e->reserved[0]&&!p->ed25519))return false;
        memcpy(p->public_key,e->key,p->ed25519?32:65);
    }else if(p->ed25519){
        if(e->key_len!=64||e->alg==FI_PGP_DEC||!api->weave_security_ed25519_public||!api->weave_security_ed25519_sign||!api->weave_security_ed25519_public(e->key,32,p->public_key,32)||!fi_equal(p->public_key,e->key+32,32)){fi_wipe(p,sizeof *p);return false;}
    }else{
        if(e->reserved[0]||e->key_len!=96||(e->alg==FI_PGP_DEC&&!api->weave_security_ecdh))return false;
        p->public_key[0]=4;memcpy(p->public_key+1,e->key+32,64);
    }
    uint8_t hash[32];bool ok=api->weave_security_sha256(p->public_key,p->ed25519?32:65,hash);
    if(ok){memcpy(p->aid,prefix,sizeof prefix);p->aid[6]=3;p->aid[7]=4;
        /* ID fabricant expérimental ; serial dérivé de la clé publique */
        p->aid[8]=0xff;p->aid[9]=0xfe;memcpy(p->aid+10,hash,4);
    }else fi_wipe(p,sizeof *p);
    if(ok){public_metadata(p,e->period);own_role(p);}
    fi_wipe(hash,sizeof hash);return ok;
}
static size_t rsa_width(const FiOpenPgp* p){return p->rsa_algorithm==FI_RSA_2048?256u:p->rsa_algorithm==FI_RSA_3072?384u:0u;}
bool fi_openpgp_rsa_init(FiOpenPgp* p,Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e){
    fi_wipe(p,sizeof *p);size_t width=fi_rsa_width(e);uint8_t priv[FI_RSA_MAX]={0},hash[32]={0};
    bool ok=e->kind==FI_OPENPGP&&e->alg<=FI_PGP_DEC&&width&&fi_pki_rsa_available(api)&&(e->alg!=FI_PGP_DEC||fi_piv_rsa_decrypt_available(api))&&(fi_keystore_ref(e)?fi_keystore_rsa_public(s,api,profile,id,master,p->public_key):(fi_rsa_entry_read(s,profile,id,master,e,priv)&&api->weave_security_rsa_public(priv,width,p->public_key,width)))&&fi_hash(FI_SHA256,p->public_key,width,hash)&&fi_equal(hash,e->key,32);
    if(ok){p->role=e->alg;p->role_mask=(uint8_t)(1u<<e->alg);p->rsa_algorithm=e->reserved[0];memcpy(p->aid,prefix,sizeof prefix);p->aid[6]=3;p->aid[7]=4;p->aid[8]=0xff;p->aid[9]=0xfe;memcpy(p->aid+10,hash,4);}else fi_wipe(p,sizeof *p);
    if(ok){public_metadata(p,e->period);own_role(p);}
    fi_wipe(priv,sizeof priv);fi_wipe(hash,sizeof hash);return ok;
}
#include "modules/openpgp_common.inc"



static FiCardAction sw(uint8_t* out,size_t* n,uint16_t code){out[0]=(uint8_t)(code>>8);out[1]=(uint8_t)code;*n=2;return FiCardReply;}
static FiCardAction data(uint8_t* out,size_t* n,const uint8_t* value,size_t len,uint8_t le){
    if(le&&len>le)return sw(out,n,0x6c00u|(uint16_t)len);
    if(len)memcpy(out,value,len);
    out[len]=0x90;out[len+1]=0;*n=len+2;return FiCardReply;
}
static FiCardAction rsa_chunk(FiOpenPgp* p,uint8_t le,uint8_t* out,size_t* n){
    size_t left=p->response_size-p->response_offset,limit=le?le:256u,take=left<limit?left:limit;
    memcpy(out,p->response+p->response_offset,take);p->response_offset+=take;left-=take;
    out[take]=left?0x61:0x90;out[take+1]=left>255?0:(uint8_t)left;*n=take+2;
    if(!left)fi_openpgp_clear_response(p);
    return FiCardReply;
}
size_t fi_openpgp_rsa_reply(FiOpenPgp* p,const uint8_t* sig,size_t size,uint8_t le,uint8_t out[FI_CARD_APDU_MAX]){
    fi_openpgp_clear_response(p);size_t n=0;
    if(!p->selected||!sig||!size||(p->role==FI_PGP_DEC?(!rsa_width(p)||size>rsa_width(p)-11):size!=rsa_width(p))){sw(out,&n,0x6985);return n;}
    memcpy(p->response,sig,size);p->response_size=size;rsa_chunk(p,le,out,&n);return n;
}
static bool rsa_digest_info(FiOpenPgp* p,const uint8_t* in,size_t n){
    for(unsigned k=0;k<3;k++){
        size_t hn=32+16*k;uint8_t prefix[]={0x30,(uint8_t)(17+hn),0x30,0x0d,0x06,9,0x60,0x86,0x48,1,0x65,3,4,2,(uint8_t)(k+1),5,0,4,(uint8_t)hn};
        if(n==sizeof prefix+hn&&!memcmp(in,prefix,sizeof prefix)){memmove(p->input,in+sizeof prefix,hn);fi_wipe(p->input+hn,sizeof p->input-hn);p->input_size=hn;p->rsa_digest=WeaveDigestSha256+k;return true;}
    }return false;
}
FiCardAction fi_openpgp_apdu(void* ctx,const uint8_t* a,size_t n,uint8_t* out,size_t* size){
    FiOpenPgp* p=ctx;*size=0;
    if(n>=4&&a[0]==0&&a[1]==0xc0&&p->selected){
        fi_openpgp_clear_input(p);
        if(n!=5){fi_openpgp_clear_response(p);return sw(out,size,0x6700);}
        if(a[2]||a[3]||!p->response_size){fi_openpgp_clear_response(p);return sw(out,size,0x6a86);}
        return rsa_chunk(p,a[4],out,size);
    }
    fi_openpgp_clear_response(p);
    /* Chaining APDU short ; indicateur padding 00 + chiffré largeur exacte */
    if(n>=4&&p->selected&&p->role==FI_PGP_DEC&&rsa_width(p)&&a[1]==0x2a&&a[2]==0x80&&a[3]==0x86&&(a[0]==0||a[0]==0x10)){
        bool more=a[0]==0x10;size_t total=rsa_width(p)+1;
        if(!p->chaining)fi_openpgp_clear_input(p);
        if(n<5||!a[4]||(more?n!=5u+a[4]:(n!=5u+a[4]&&n!=6u+a[4]))||p->input_size>total||a[4]>total-p->input_size){fi_openpgp_clear_input(p);return sw(out,size,0x6700);}
        memcpy(p->input+p->input_size,a+5,a[4]);p->input_size+=a[4];
        if(p->input[0]!=0||(more?p->input_size>=total:p->input_size!=total)){fi_openpgp_clear_input(p);return sw(out,size,0x6a80);}
        p->chaining=more;if(more)return sw(out,size,0x9000);
        p->rsa_le=n==6u+a[4]?a[n-1]:0;
        memmove(p->input,p->input+1,total-1);p->input[total-1]=0;p->input_size=total-1;return FiCardPending;
    }
    /* Seul le slot choisi étend la chaîne ; autres slots vidés au changement de rôle */
    bool sign_cmd=n>=4&&p->selected&&((p->role==FI_PGP_SIGN&&a[1]==0x2a&&a[2]==0x9e&&a[3]==0x9a)||(p->role==FI_PGP_AUTH&&a[1]==0x88&&!a[2]&&!a[3]));
    bool ec_dec=n>=4&&p->selected&&p->role==FI_PGP_DEC&&!rsa_width(p)&&!p->ed25519&&a[1]==0x2a&&a[2]==0x80&&a[3]==0x86;
    if((sign_cmd||ec_dec)&&(a[0]==0||a[0]==0x10)){
        bool more=a[0]==0x10;
        size_t limit=ec_dec?72u:p->ed25519?FI_PGP_MESSAGE_MAX:rsa_width(p)?83u:64u;
        if(!p->chaining)fi_openpgp_clear_input(p);
        if(n<5||!a[4]||(more?n!=5u+a[4]:(n!=5u+a[4]&&n!=6u+a[4]))||p->input_size>limit||a[4]>limit-p->input_size){fi_openpgp_clear_input(p);return sw(out,size,0x6700);}
        memcpy(p->input+p->input_size,a+5,a[4]);p->input_size+=a[4];
        if(more){if(p->input_size>=limit){fi_openpgp_clear_input(p);return sw(out,size,0x6700);}p->chaining=true;return sw(out,size,0x9000);}
        p->chaining=false;
        uint8_t le=n==6u+a[4]?a[n-1]:0;
        if(ec_dec){
            static const uint8_t header[]={0xa6,0x46,0x7f,0x49,0x43,0x86,0x41};
            if(p->input_size!=72){fi_openpgp_clear_input(p);return sw(out,size,0x6700);}
            if(memcmp(p->input,header,sizeof header)||p->input[7]!=4){fi_openpgp_clear_input(p);return sw(out,size,0x6a80);}
            if(le&&le<32){fi_openpgp_clear_input(p);return sw(out,size,0x6c20);}
            memmove(p->input,p->input+7,65);fi_wipe(p->input+65,sizeof p->input-65);p->input_size=65;
        }else if(rsa_width(p)){
            if(!rsa_digest_info(p,p->input,p->input_size)){fi_openpgp_clear_input(p);return sw(out,size,0x6a80);}
            p->rsa_le=le;
        }else{
            if(!p->ed25519&&p->input_size!=32&&p->input_size!=48&&p->input_size!=64){fi_openpgp_clear_input(p);return sw(out,size,0x6700);}
            if(le&&le<64){fi_openpgp_clear_input(p);return sw(out,size,0x6c40);}
            if(!p->ed25519){fi_wipe(p->input+32,sizeof p->input-32);p->input_size=32;}
        }
        return FiCardPending;
    }
    fi_openpgp_clear_input(p);
    if(n<4)return sw(out,size,0x6700);
    if(a[0]!=0)return sw(out,size,0x6e00);
    if(a[1]==0xa4){
        p->selected=false;
        if(n<5||a[2]!=4||(a[3]!=0&&a[3]!=0x0c))return sw(out,size,0x6a86);
        size_t lc=a[4];if(n!=5+lc&&n!=6+lc)return sw(out,size,0x6700);
        if((lc!=sizeof prefix&&lc!=sizeof p->aid)||memcmp(a+5,p->aid,lc))return sw(out,size,0x6a82);
        if(a[3]==0x0c){p->selected=true;return sw(out,size,0x9000);}
        uint8_t fci[20]={0x6f,18,0x84,16};memcpy(fci+4,p->aid,16);
        uint8_t le=n==6+lc?a[n-1]:0;
        if(le&&le<sizeof fci)return sw(out,size,0x6c00u|sizeof fci);
        p->selected=true;return data(out,size,fci,sizeof fci,le);
    }
    if(!p->selected)return sw(out,size,0x6985);
    if(a[1]==0xca){
        if(n!=5)return sw(out,size,0x6700);
        if(a[2]==0&&a[3]==0x4f)return data(out,size,p->aid,sizeof p->aid,a[4]);
        /* Objets publics non provisionnés ; jamais nom profil ni empreinte/compteur inventé */
        if((a[2]==0&&(a[3]==0x5b||a[3]==0x5e))||(a[2]==0x5f&&(a[3]==0x2d||a[3]==0x50)))return data(out,size,NULL,0,a[4]);
        static const uint8_t unspecified_sex[]={0x39};
        if(a[2]==0x5f&&a[3]==0x35)return data(out,size,unspecified_sex,sizeof unspecified_sex,a[4]);
        if(a[2]==0&&a[3]==0x65){
            /* GET DATA renvoie les DO enfants, pas le tag englobant demandé */
            static const uint8_t holder[]={0x5b,0,0x5f,0x2d,0,0x5f,0x35,1,0x39};
            return data(out,size,holder,sizeof holder,a[4]);
        }
        /* Capacités publiques lecture seule ; pas de compteurs retry inventés ni cmd non supportée */
        static const uint8_t historical[]={0x00,0x31,0xc1,0x73,0xc0,0x00,0x80,0x00,0x90,0x00};
        static const uint8_t capabilities[]={0,0,0,0,0,0,0,0,0,0};
        uint8_t info[]={1,(p->role_mask>>FI_PGP_SIGN)&1u,2,(p->role_mask>>FI_PGP_DEC)&1u,3,(p->role_mask>>FI_PGP_AUTH)&1u};
        if(a[2]==0x5f&&a[3]==0x52)return data(out,size,historical,sizeof historical,a[4]);
        if(a[2]==0&&a[3]==0xc0)return data(out,size,capabilities,sizeof capabilities,a[4]);
        if(a[2]==0&&a[3]==0xc5)return data(out,size,(const uint8_t*)p->fingerprints,sizeof p->fingerprints,a[4]);
        if(a[2]==0&&a[3]==0xcd)return data(out,size,(const uint8_t*)p->creation_dates,sizeof p->creation_dates,a[4]);
        /* Objets publics ; même ordre SIG/DEC/AUT que C5/CD ; metadata inconnue = zéro */
        if(a[2]==0&&a[3]>=0xc7&&a[3]<=0xc9)return data(out,size,p->fingerprints[a[3]-0xc7],20,a[4]);
        if(a[2]==0&&a[3]>=0xce&&a[3]<=0xd0)return data(out,size,p->creation_dates[a[3]-0xce],4,a[4]);
        if(a[2]==0&&a[3]==0xde)return data(out,size,info,sizeof info,a[4]);
        if(a[2]==0&&a[3]>=0xc1&&a[3]<=0xc3){unsigned w=a[3]-0xc1;if(!p->attrs_size[w])return sw(out,size,0x6a88);return data(out,size,p->attrs[w],p->attrs_size[w],a[4]);}
        if(a[2]==0&&a[3]==0x6e){
            uint8_t body[192]={0};size_t n=0;
            body[n++]=0x4f;body[n++]=sizeof p->aid;memcpy(body+n,p->aid,sizeof p->aid);n+=sizeof p->aid;
            body[n++]=0x5f;body[n++]=0x52;body[n++]=sizeof historical;memcpy(body+n,historical,sizeof historical);n+=sizeof historical;
            body[n++]=0x73;size_t length_at=n;body[n++]=0x81;body[n++]=0;size_t begin=n;
            body[n++]=0xc0;body[n++]=sizeof capabilities;memcpy(body+n,capabilities,sizeof capabilities);n+=sizeof capabilities;
            for(unsigned i=0;i<3;i++)if(p->attrs_size[i]){body[n++]=(uint8_t)(0xc1+i);body[n++]=p->attrs_size[i];memcpy(body+n,p->attrs[i],p->attrs_size[i]);n+=p->attrs_size[i];}
            body[n++]=0xc5;body[n++]=sizeof p->fingerprints;memcpy(body+n,p->fingerprints,sizeof p->fingerprints);n+=sizeof p->fingerprints;
            body[n++]=0xcd;body[n++]=sizeof p->creation_dates;memcpy(body+n,p->creation_dates,sizeof p->creation_dates);n+=sizeof p->creation_dates;
            body[n++]=0xde;body[n++]=sizeof info;memcpy(body+n,info,sizeof info);n+=sizeof info;
            size_t length=n-begin;
            if(length<128){body[length_at]=(uint8_t)length;memmove(body+length_at+1,body+begin,length);n--;}
            else body[length_at+1]=(uint8_t)length;
            return data(out,size,body,n,a[4]);
        }
        return sw(out,size,0x6a88);
    }
    if(a[1]==0x47){
        if(a[2]!=0x81||a[3]!=0)return sw(out,size,0x6a86); /* Lecture seule */
        if((n!=7&&n!=8)||a[4]!=2)return sw(out,size,0x6700);
        if(a[5]!=(p->role==FI_PGP_SIGN?0xb6:p->role==FI_PGP_DEC?0xb8:0xa4)||a[6]!=0)return sw(out,size,0x6a88);
        if(rsa_width(p)){
            size_t width=rsa_width(p),body=width+9;uint8_t* key=p->response;
            key[0]=0x7f;key[1]=0x49;key[2]=0x82;key[3]=(uint8_t)(body>>8);key[4]=(uint8_t)body;
            key[5]=0x81;key[6]=0x82;key[7]=(uint8_t)(width>>8);key[8]=(uint8_t)width;memcpy(key+9,p->public_key,width);
            memcpy(key+9+width,"\x82\x03\x01\x00\x01",5);p->response_size=width+14;return rsa_chunk(p,n==8?a[7]:0,out,size);
        }
        if(p->ed25519){uint8_t key[37]={0x7f,0x49,34,0x86,32};memcpy(key+5,p->public_key,32);return data(out,size,key,sizeof key,n==8?a[7]:0);}
        uint8_t key[70]={0x7f,0x49,67,0x86,65};memcpy(key+5,p->public_key,65);
        return data(out,size,key,sizeof key,n==8?a[7]:0);
    }
    /* Cmd privée avec mauvais rôle/param jamais dispatchée */
    if(a[1]==0x2a||a[1]==0x88)return sw(out,size,0x6a86);
    /* Pas de vérif PIN host, génération/import de clé, ni autres opés */
    if(a[1]==0x20||a[1]==0x24||a[1]==0x2c){
        if(a[3]!=0x81&&a[3]!=0x82&&a[3]!=0x83)return sw(out,size,0x6a88);
        return sw(out,size,0x6985); /* Pas de PIN host ni de compteur retry synthétique */
    }
    return sw(out,size,0x6d00);
}
static bool cancelled_now(const uint32_t* c){return c&&__atomic_load_n(c,__ATOMIC_RELAXED);}
size_t fi_openpgp_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]){
    FiEntry e={0};uint8_t raw[64]={0};size_t n=2;out[0]=0x69;out[1]=0x85;
    if(cancelled_now(cancelled)||!api||!api->weave_security_ecdsa_sign)goto done;
    if(!fi_entry_read(s,profile,id,master,&e)||e.kind!=FI_OPENPGP||(e.key_len!=96&&!fi_keystore_ref(&e))||e.alg!=FI_PGP_SIGN)goto done;
    if(!(fi_keystore_ref(&e)?fi_keystore_sign(s,api,profile,id,master,digest,raw):api->weave_security_ecdsa_sign(WeaveCurveP256,e.key,32,digest,32,raw,sizeof raw))||cancelled_now(cancelled))goto done;
    memcpy(out,raw,sizeof raw);out[64]=0x90;out[65]=0;n=66;
done:fi_wipe(&e,sizeof e);fi_wipe(raw,sizeof raw);return n;
}

size_t fi_openpgp_operate(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,const uint8_t input[65],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]){
    if(role==FI_PGP_SIGN)return fi_openpgp_sign(s,api,profile,id,master,input,cancelled,out);
    FiEntry e={0};uint8_t raw[64]={0};size_t n=2;out[0]=0x69;out[1]=0x85;
    if(cancelled_now(cancelled)||!api||!fi_entry_read(s,profile,id,master,&e)||e.kind!=FI_OPENPGP||(e.key_len!=96&&!fi_keystore_ref(&e))||e.alg!=role)goto done;
    size_t len=0;
    if(role==FI_PGP_AUTH&&(fi_keystore_ref(&e)?fi_keystore_sign(s,api,profile,id,master,input,raw):api->weave_security_ecdsa_sign&&api->weave_security_ecdsa_sign(WeaveCurveP256,e.key,32,input,32,raw,64)))len=64;
    if(role==FI_PGP_DEC&&input[0]==4&&(fi_keystore_ref(&e)?fi_keystore_derive(s,api,profile,id,master,input,raw):api->weave_security_ecdh&&api->weave_security_ecdh(WeaveCurveP256,e.key,32,input,65,raw,32)))len=32;
    if(!len||cancelled_now(cancelled))goto done;
    memcpy(out,raw,len);out[len]=0x90;out[len+1]=0;n=len+2;
done:fi_wipe(&e,sizeof e);fi_wipe(raw,sizeof raw);return n;
}

/* Worker reçoit msg + algo exacts du slot ; Ed25519 signe le msg brut */
size_t fi_openpgp_operate_message(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,bool ed25519,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]){
    if(!ed25519&&input&&input_size==(role==FI_PGP_DEC?65u:32u))return fi_openpgp_operate(s,api,profile,id,master,role,input,cancelled,out);
    FiEntry e={0};uint8_t raw[64]={0};size_t n=2;out[0]=0x69;out[1]=0x85;
    if(!ed25519||!input||!input_size||input_size>FI_PGP_MESSAGE_MAX||role>FI_PGP_AUTH||cancelled_now(cancelled)||!api||!api->weave_security_ed25519_sign)goto done;
    if(!fi_entry_read(s,profile,id,master,&e)||e.kind!=FI_OPENPGP||(fi_keystore_ref(&e)?!fi_keystore_ready(&e):e.key_len!=64)||e.alg!=role||e.reserved[0]!=FI_PGP_ED25519)goto done;
    if(!(fi_keystore_ref(&e)?fi_keystore_ed_sign(s,api,profile,id,master,input,input_size,raw):api->weave_security_ed25519_sign(e.key,32,input,input_size,raw,sizeof raw))||cancelled_now(cancelled))goto done;
    memcpy(out,raw,sizeof raw);out[64]=0x90;out[65]=0;n=66;
done:fi_wipe(&e,sizeof e);fi_wipe(raw,sizeof raw);return n;
}
