#include "compact.h"
#include "piv.h"
#include <string.h>
static const uint8_t aid[]={0xa0,0,0,3,8,0,0,0x10,0,1,0};
#include "modules/piv_common.inc"



static uint8_t key_ref(uint8_t role){static const uint8_t refs[]={0x9e,0x9a,0x9c,0x9d};return role<=FI_PIV_9D?refs[role]:0;}
static uint8_t cert_ref(uint8_t role){static const uint8_t refs[]={1,5,10,11};return role<=FI_PIV_9D?refs[role]:0;}

static size_t tlv_length(uint8_t* p,size_t n){if(n<128){p[0]=(uint8_t)n;return 1;}if(n<=255){p[0]=0x81;p[1]=(uint8_t)n;return 2;}p[0]=0x82;p[1]=(uint8_t)(n>>8);p[2]=(uint8_t)n;return 3;}
static bool card_init(FiPiv* p,Storage* s,const char* profile,const char* id,const uint8_t master[32],bool pki){
    fi_wipe(p,sizeof *p);FiEntry e={0};
    bool valid=fi_entry_read(s,profile,id,master,&e)&&(pki?(e.kind==FI_PKI&&!e.alg):(e.kind==FI_PIV&&e.alg<=FI_PIV_9D));
    if(valid&&fi_keystore_ref(&e)&&!fi_keystore_ready(&e))valid=false;
    if(valid){p->role=pki?FI_PIV_9C:e.alg;p->rsa_algorithm=e.reserved[0];}
    fi_wipe(&e,sizeof e);if(!valid)return false;
    size_t n=0;FiCertResult r=fi_cert_read(s,profile,id,master,p->cert+8,&n);
    if(r==FI_CERT_ABSENT)return !pki;
    if(r!=FI_CERT_OK||!n||n>FI_CERT_MAX)return false;
    uint8_t len[3];size_t inner=tlv_length(len,n),outer=tlv_length(len,n+inner+6);
    /* 53 (70 DER, 71 01 00, FE 00), longueurs canoniques */
    size_t start=2+inner+outer;memmove(p->cert+start,p->cert+8,n);
    p->cert[0]=0x53;tlv_length(p->cert+1,n+inner+6);p->cert[1+outer]=0x70;tlv_length(p->cert+2+outer,n);
    uint8_t tail[]={0x71,1,0,0xfe,0};memcpy(p->cert+start+n,tail,sizeof tail);p->cert_size=start+n+sizeof tail;return true;
}

bool fi_piv_init(FiPiv* p,Storage* s,const char* profile,const char* id,const uint8_t master[32]){return card_init(p,s,profile,id,master,false);}
bool fi_pki_card_init(FiPiv* p,Storage* s,const char* profile,const char* id,const uint8_t master[32]){return card_init(p,s,profile,id,master,true);}

static FiCardAction sw(uint8_t* out,size_t* n,uint16_t status){out[0]=(uint8_t)(status>>8);out[1]=(uint8_t)status;*n=2;return FiCardReply;}
static FiCardAction cert_chunk(FiPiv* p,uint8_t le,uint8_t* out,size_t* n){
    size_t left=p->cert_size-p->offset,limit=le?le:256u,take=left<limit?left:limit;
    memcpy(out,p->cert+p->offset,take);p->offset+=take;left-=take;
    out[take]=left?0x61:0x90;out[take+1]=left&&left<256?(uint8_t)left:0;*n=take+2;
    if(!left)p->offset=0;
    return FiCardReply;
}
static size_t rsa_width(const FiPiv* p){return p->rsa_algorithm==FI_RSA_2048?256u:p->rsa_algorithm==FI_RSA_3072?384u:0u;}
static bool read_tlv(const uint8_t** ptr,size_t* left,uint8_t tag,const uint8_t** value,size_t* len){
    if(*left<2||**ptr!=tag)return false;
    const uint8_t* a=*ptr;size_t n=a[1],h=2;
    if(n>=128){size_t k=n&127;if(!k||k>2||*left<2+k||!a[2])return false;n=0;for(size_t i=0;i<k;i++)n=(n<<8)|a[2+i];h+=k;if(n<128||(k==2&&n<256))return false;}
    if(n>*left-h)return false;
    *value=a+h;*len=n;*ptr=a+h+n;*left-=h+n;return true;
}
/* DigestInfo EMSA-PKCS1-v1_5 canonique seul ; jamais RSA privé brut */
static bool rsa_parse(FiPiv* p){
    const uint8_t* ptr=p->chain,*body,*block,*empty;size_t left=p->chain_size,n,z,width=rsa_width(p);
    if(!read_tlv(&ptr,&left,0x7c,&body,&n)||left)return false;
    if(n&&body[0]==0x82){if(!read_tlv(&body,&n,0x82,&empty,&z)||z||!read_tlv(&body,&n,0x81,&block,&z))return false;}
    else {if(!read_tlv(&body,&n,0x81,&block,&z)||z!=width||!read_tlv(&body,&n,0x82,&empty,&left)||left)return false;}
    if(n||z!=width)return false;
    /* PIV renvoie bloc RSA encodé ; pas de test padding ; clé signature exclue */
    if(p->role==FI_PIV_9D){memcpy(p->input,block,width);p->input_size=width;return true;}
    if(block[0]||block[1]!=1)return false;
    size_t i=2;while(i<width&&block[i]==0xff)i++;
    if(i<10||i==width||block[i++])return false;
    static const uint8_t prefix[]={0x30,0,0x30,0x0d,0x06,9,0x60,0x86,0x48,1,0x65,3,4,2,0,5,0,4,0};
    if(width-i<sizeof prefix)return false;
    uint8_t digest=block[i+14];size_t length=digest==1?32u:digest==2?48u:digest==3?64u:0u;
    if(!length||width-i!=sizeof prefix+length||block[i+1]!=sizeof prefix-2+length||block[i+18]!=length)return false;
    for(size_t j=0;j<sizeof prefix;j++)if(j!=1&&j!=14&&j!=18&&block[i+j]!=prefix[j])return false;
    memcpy(p->input,block+i+sizeof prefix,length);p->input_size=length;p->rsa_digest=digest==1?WeaveDigestSha256:digest==2?WeaveDigestSha384:WeaveDigestSha512;return true;
}
static FiCardAction rsa_chunk(FiPiv* p,uint8_t le,uint8_t* out,size_t* n){
    size_t left=p->response_size-p->response_offset,limit=le?le:256u,take=left<limit?left:limit;
    memcpy(out,p->response+p->response_offset,take);p->response_offset+=take;left-=take;
    out[take]=left?0x61:0x90;out[take+1]=left&&left<256?(uint8_t)left:0;*n=take+2;
    if(!left)fi_piv_clear_response(p);
    return FiCardReply;
}
size_t fi_piv_rsa_reply(FiPiv* p,const uint8_t* sig,size_t size,uint8_t le,uint8_t out[FI_CARD_APDU_MAX]){
    fi_piv_clear_response(p);size_t n=0;if(!p->selected||!sig||!size||size!=rsa_width(p)){sw(out,&n,0x6985);return n;}
    uint8_t tmp[3];size_t inner=tlv_length(tmp,size),outer=tlv_length(tmp,size+1+inner);
    p->response[0]=0x7c;tlv_length(p->response+1,size+1+inner);p->response[1+outer]=0x82;tlv_length(p->response+2+outer,size);size_t start=2+outer+inner;
    memcpy(p->response+start,sig,size);p->response_size=start+size;rsa_chunk(p,le,out,&n);return n;
}
/* GENERAL AUTH chaining ISO 7816 borné (ECC/RSA) ; broker seulement après TLV complet */
static FiCardAction ecc_parse(FiPiv* p,uint8_t le,uint8_t* out,size_t* size){
    const uint8_t *ptr=p->chain,*body,*value,*empty;
    size_t left=p->chain_size,body_size,value_size,empty_size;
    uint8_t tag=p->role==FI_PIV_9D?0x85:0x81;
    if(!read_tlv(&ptr,&left,0x7c,&body,&body_size)||left||!body_size)goto invalid;
    if(body[0]==0x82){
        if(!read_tlv(&body,&body_size,0x82,&empty,&empty_size)||!read_tlv(&body,&body_size,tag,&value,&value_size))goto invalid;
    }else{
        if(!read_tlv(&body,&body_size,tag,&value,&value_size)||!read_tlv(&body,&body_size,0x82,&empty,&empty_size))goto invalid;
    }
    if(body_size||empty_size)goto invalid;
    if(p->role==FI_PIV_9D){
        if(value_size!=65||value[0]!=4)goto invalid;
        if(le&&le<36){fi_piv_clear_input(p);return sw(out,size,0x6c24);}
        memcpy(p->input,value,65);p->input_size=65;
    }else{
        if(value_size!=32&&value_size!=48&&value_size!=64)goto invalid;
        if(le&&le<76){fi_piv_clear_input(p);return sw(out,size,0x6c4c);}
        /* ECDSA bits2int = 256 bits de gauche, pas un 2e hash */
        memcpy(p->digest,value,32);p->input_size=32;
    }
    fi_wipe(p->chain,sizeof p->chain);p->chain_size=0;return FiCardPending;
invalid:
    fi_piv_clear_input(p);return sw(out,size,0x6a80);
}
FiCardAction fi_piv_apdu(void* ctx,const uint8_t* a,size_t n,uint8_t* out,size_t* size){
    FiPiv* p=ctx;*size=0;
    size_t width=rsa_width(p);
    uint8_t algorithm=width?(p->rsa_algorithm==FI_RSA_2048?0x07:0x05):0x11;
    bool auth_cmd=n>=4&&p->selected&&a[1]==0x87&&a[2]==algorithm&&a[3]==key_ref(p->role)&&(a[0]==0||a[0]==0x10);
    if(auth_cmd){
        fi_piv_clear_response(p);bool more=a[0]==0x10;if(!p->chaining)fi_piv_clear_input(p);
        size_t limit=width?width+10u:p->role==FI_PIV_9D?71u:70u;
        if(n<5||!a[4]||(more?n!=5u+a[4]:(n!=5u+a[4]&&n!=6u+a[4]))||p->chain_size>limit||a[4]>limit-p->chain_size){fi_piv_clear_input(p);return sw(out,size,0x6700);}
        memcpy(p->chain+p->chain_size,a+5,a[4]);p->chain_size+=a[4];p->chaining=more;
        if(more){
            /* Corps max complet ne peut plus avoir de fragment non vide */
            if(p->chain_size==limit){fi_piv_clear_input(p);return sw(out,size,0x6700);}
            return sw(out,size,0x9000);
        }
        uint8_t le=n==6u+a[4]?a[n-1]:0;
        if(!width)return ecc_parse(p,le,out,size);
        bool valid=rsa_parse(p);fi_wipe(p->chain,sizeof p->chain);p->chain_size=0;
        if(!valid){fi_piv_clear_input(p);return sw(out,size,0x6a80);}
        p->rsa_le=le;return FiCardPending;
    }
    fi_piv_clear_input(p);
    if(n<4||a[1]!=0xc0||a[0]!=0)fi_piv_clear_response(p);
    if(n<4){p->offset=0;return sw(out,size,0x6700);}
    if(a[1]!=0xc0)p->offset=0;
    if(a[0]!=0)return sw(out,size,0x6e00); /* Pas de chaining ni canaux logiques */
    if(a[1]==0xa4){
        p->selected=false;
        if(n<5||a[2]!=4||(a[3]!=0&&a[3]!=0x0c))return sw(out,size,0x6a86);
        size_t lc=a[4];if(n!=5+lc&&n!=6+lc)return sw(out,size,0x6700);
        if((lc!=sizeof aid&&lc!=9)||memcmp(a+5,aid,lc))return sw(out,size,0x6a82);
        if(a[3]==0x0c){p->selected=true;return sw(out,size,0x9000);}
        /* NIST SP 800-73-5 APT, AID complet ; pas de secure messaging ni PIN host */
        const uint8_t fci[]={0x61,0x16,0x4f,0x0b,0xa0,0,0,3,8,0,0,0x10,0,1,0,
                             0x79,0x07,0x4f,0x05,0xa0,0,0,3,8,0x90,0};
        /* Le exclut les 2 status bytes ; pas d'activation sur Le short */
        if(n==6+lc&&a[n-1]&&a[n-1]<sizeof fci-2)return sw(out,size,0x6c00u|(sizeof fci-2));
        memcpy(out,fci,sizeof fci);*size=sizeof fci;p->selected=true;return FiCardReply;
    }
    if(!p->selected)return sw(out,size,0x6985);
    if(a[1]==0x87)return sw(out,size,0x6a86);
    /* Seul le cert public provisionné explicitement ; pas de PIN host ni droits admin */
    if(a[1]==0xcb){
        if(a[2]!=0x3f||a[3]!=0xff)return sw(out,size,0x6a86);
        if((n!=10&&n!=11)||a[4]!=5)return sw(out,size,0x6700);
        const uint8_t object[]={0x5c,3,0x5f,0xc1,cert_ref(p->role)};
        if(memcmp(a+5,object,sizeof object)||!p->cert_size)return sw(out,size,0x6a82);
        return cert_chunk(p,n==11?a[10]:0,out,size);
    }
    if(a[1]==0xc0){
        if(n!=5){fi_piv_clear_response(p);return sw(out,size,0x6700);}
        if(a[2]||a[3]){fi_piv_clear_response(p);return sw(out,size,0x6a86);}
        if(p->response_size)return rsa_chunk(p,a[4],out,size);
        if(!p->offset)return sw(out,size,0x6a86);
        return cert_chunk(p,a[4],out,size);
    }

    /* Pas de vérif/gestion distante ; PIN local + consent physique frais pour chaque opé privée */
    if(a[1]==0x20||a[1]==0x24||a[1]==0x2c){
        if(a[2]||a[3]!=0x80)return sw(out,size,0x6a88);
        return sw(out,size,0x6985);
    }
    return sw(out,size,0x6d00);
}
static size_t der_int(uint8_t* out,const uint8_t* in){size_t n=32;while(n>1&&!*in){in++;n--;}size_t pad=(*in&0x80)?1u:0u;out[0]=2;out[1]=(uint8_t)(n+pad);if(pad)out[2]=0;memcpy(out+2+pad,in,n);return n+pad+2;}
static bool cancelled_now(const uint32_t* c){return c&&__atomic_load_n(c,__ATOMIC_RELAXED);}
static size_t card_operate(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,const uint8_t* input,const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX],bool pki){
    FiEntry e={0};uint8_t raw[64]={0};size_t n=2;out[0]=0x69;out[1]=0x85;
    if(cancelled_now(cancelled)||!api||role>FI_PIV_9D)goto done;
    if(!fi_entry_read(s,profile,id,master,&e)||e.kind!=(pki?FI_PKI:FI_PIV)||(e.key_len!=32&&!(fi_keystore_ref(&e)&&e.key_len==65&&e.key[0]==4))||e.alg!=(pki?0:role)||e.reserved[0]||(pki&&role!=FI_PIV_9C))goto done;
    if(role==FI_PIV_9D){
        if(input[0]!=4||!(fi_keystore_ref(&e)?fi_keystore_derive(s,api,profile,id,master,input,raw):api->weave_security_ecdh&&api->weave_security_ecdh(WeaveCurveP256,e.key,32,input,65,raw,32))||cancelled_now(cancelled))goto done;
        out[0]=0x7c;out[1]=34;out[2]=0x82;out[3]=32;memcpy(out+4,raw,32);out[36]=0x90;out[37]=0;n=38;goto done;
    }
    if(!(fi_keystore_ref(&e)?fi_keystore_sign(s,api,profile,id,master,input,raw):api->weave_security_ecdsa_sign&&api->weave_security_ecdsa_sign(WeaveCurveP256,e.key,32,input,32,raw,sizeof raw))||cancelled_now(cancelled))goto done;
    size_t k=der_int(out+6,raw);k+=der_int(out+6+k,raw+32);
    out[0]=0x7c;out[1]=(uint8_t)(k+4);out[2]=0x82;out[3]=(uint8_t)(k+2);out[4]=0x30;out[5]=(uint8_t)k;
    out[6+k]=0x90;out[7+k]=0;n=k+8;
done:fi_wipe(&e,sizeof e);fi_wipe(raw,sizeof raw);return n;
}

size_t fi_piv_operate(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t role,const uint8_t input[65],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]){
    return card_operate(s,api,profile,id,master,role,input,cancelled,out,false);
}
size_t fi_pki_card_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]){
    return card_operate(s,api,profile,id,master,FI_PIV_9C,digest,cancelled,out,true);
}
size_t fi_piv_sign(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const uint8_t digest[32],const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]){
    uint8_t input[65]={0};memcpy(input,digest,32);size_t n=fi_piv_operate(s,api,profile,id,master,FI_PIV_9E,input,cancelled,out);fi_wipe(input,sizeof input);return n;
}
