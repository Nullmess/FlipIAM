#include "compact.h"
#include "ctapnfc.h"
#include <string.h>
#define CBOR 0x90u
#define MSG 0x83u
static void status(FiNfc* n,uint16_t sw){n->data[0]=(uint8_t)(sw>>8);n->data[1]=(uint8_t)sw;n->size=2;}
/* ISO 7816 short/extended cas 1 à 4 ; pas de chaining APDU */
static bool decode(const uint8_t* a,size_t size,size_t* offset,size_t* lc,size_t* le){
    *offset=4;*lc=0;*le=0;
    if(size==4)return true;
    if(size==5){*le=a[4]?a[4]:256u;return true;}
    if(a[4]){
        *offset=5;*lc=a[4];if(size==5+*lc)return true;
        if(size==6+*lc){*le=a[size-1]?a[size-1]:256u;return true;}return false;
    }
    if(size<7)return false;
    size_t count=((size_t)a[5]<<8)|a[6];*offset=7;
    if(size==7){*le=count?count:65536u;return true;}
    if(!count)return false;
    *lc=count;if(size==7+count)return true;
    if(size==9+count){count=((size_t)a[size-2]<<8)|a[size-1];*le=count?count:65536u;return true;}
    return false;
}
static void cbor_status(FiNfc* n,uint8_t code){n->data[0]=code;n->data[1]=0x90;n->data[2]=0;n->size=3;}
static bool fits(const FiNfc* n,size_t data){return data<=n->le&&data+2<=n->request.response_max;}
bool fi_nfc_begin(FiNfc* n,FiHid* h,const WeaveNfcRequest* req,uint32_t now,bool hmac,bool ed25519){
    if(!n||!h||!req||!n->generation||n->active||h->pending||h->tx||!req->id||req->size>sizeof n->data||req->response_max<2||req->response_max>sizeof n->data)return false;
    if(h->hmac_available&&!hmac)fi_hid_reset(h);
    h->hmac_available=hmac;h->ed25519_available=ed25519;h->connected=true;
    fi_hid_tick(h,now); /* Expirer auth session avant dispatch */
    n->request=*req;n->active=true;n->started=now;n->size=0;n->cbor=false;
    uint8_t* a=n->data;size_t off,lc,le;
    if(req->size<4||!decode(a,req->size,&off,&lc,&le)){status(n,0x6700);return true;}
    n->le=le?le:req->response_max-2;
    if(a[0]==0&&a[1]==0xa4){
        static const uint8_t aid[]={0xa0,0,0,6,0x47,0x2f,0,1};
        n->selected=false;fi_hid_reset(h);
        if(a[2]!=4||(a[3]!=0&&a[3]!=0x0c)){status(n,0x6a86);return true;}
        if(lc!=sizeof aid||memcmp(a+off,aid,sizeof aid)){status(n,0x6a82);return true;}
        if(!fits(n,6)){status(n,0x6700);return true;}
        n->selected=true;memcpy(a,"U2F_V2\x90\x00",8);n->size=8;return true;
    }
    if(!n->selected){status(n,0x6985);return true;}
    if(a[0]==0x80&&a[1]==0x10){
        if((a[2]!=0&&a[2]!=0x80)||a[3]){status(n,0x6a86);return true;}
        if(!lc||lc>FI_NFC_MAX_MSG||!fits(n,1)){status(n,0x6700);return true;}
        n->cbor=true;
        if(lc==1&&a[off]==4){
            fi_hid_reset(h); /* GetInfo invalide la séquence d'auth précédente */
            size_t k=fi_fido_info_limit(hmac,ed25519,FI_NFC_MAX_MSG,h->out);
            if(!k||!fits(n,k)){status(n,0x6700);return true;}
            memcpy(a,h->out,k);a[k]=0x90;a[k+1]=0;n->size=k+2;fi_wipe(h->out,sizeof h->out);return true;
        }
        if(!fi_hid_message(h,a+off,lc,now)){cbor_status(n,FI_CTAP_OTHER);return true;}
        if(h->pending){
            size_t cap=n->request.response_max-2;if(n->le<cap)cap=n->le;
            h->request.response_limit=(uint16_t)cap;
            /* Jamais émettre auth state non retournable atomiquement */
            size_t need=h->request.command==FI_FIDO_AGREEMENT?81u:
                h->request.command==FI_FIDO_UV_TOKEN?(h->request.protocol==2?53u:37u):
                h->request.command==FI_FIDO_UV_RETRIES?5u:1u;
            if(cap<need)fi_hid_fail(h,0x15);
        }
        return true;
    }
    if(a[0]==0&&(a[1]==1||a[1]==2||a[1]==3)){
        fi_hid_reset(h);
        uint8_t ins=a[1];size_t minimum=ins==1?FI_U2F_REPLY_LIMIT-2u:ins==2&&a[2]!=7?77u:ins==3?6u:0;
        if(!fits(n,minimum)){status(n,0x6700);return true;}
        /* Lc short normalisé en extended pour parser CTAP1 */
        if(ins==3){if(lc){status(n,0x6700);return true;}off=4;}
        else {if(!lc||lc>sizeof h->in-7){status(n,0x6700);return true;}memcpy(h->in,a,4);h->in[4]=0;h->in[5]=(uint8_t)(lc>>8);h->in[6]=(uint8_t)lc;memcpy(h->in+7,a+off,lc);}
        uint16_t sw=fi_u2f_parse(ins==3?a:h->in,ins==3?off:7+lc,&h->request);
        fi_wipe(h->in,sizeof h->in);
        if(sw==0x9000){memcpy(a,"U2F_V2\x90\x00",8);n->size=8;}
        else if(sw)status(n,sw);
        else {h->cid=1;h->rx_cmd=MSG;h->pending=true;h->request_at=now;h->keep_at=now;}
        return true;
    }
    status(n,(a[0]==0||a[0]==0x80)?0x6d00:0x6e00);return true;
}
bool fi_nfc_expired(const FiNfc* n,uint32_t now){return n->active&&(uint32_t)(now-n->started)>=FI_NFC_DEADLINE_MS;}
size_t fi_nfc_response(FiNfc* n,const FiHid* h){
    if(!n->active)return 0;
    if(!n->size&&h->tx&&!h->pending){
        size_t k=h->tx_size;
        if(n->cbor&&h->tx_cmd==CBOR&&fits(n,k)){memcpy(n->data,h->out,k);n->data[k]=0x90;n->data[k+1]=0;n->size=k+2;}
        else if(!n->cbor&&h->tx_cmd==MSG&&k>=2&&fits(n,k-2)){memcpy(n->data,h->out,k);n->size=k;}
        else status(n,0x6700);
    }
    if(n->size>n->request.response_max)status(n,0x6700);
    return n->size;
}
void fi_nfc_done(FiNfc* n,FiHid* h){
    bool selected=n->selected;uint32_t generation=n->generation;
    bool success=generation&&selected&&n->active&&n->cbor&&!h->pending&&n->size>=3&&n->size<=sizeof n->data&&n->data[0]==0&&n->data[n->size-2]==0x90&&!n->data[n->size-1];
    fi_wipe(n,sizeof *n);n->selected=selected;n->generation=generation;
    if(!success){fi_hid_reset(h);return;}
    /* Garder auth session bornée ; effacer transaction finie */
    fi_wipe(h->in,sizeof h->in);fi_wipe(h->out,sizeof h->out);fi_wipe(&h->request,sizeof h->request);
    h->pending=false;h->rx=false;h->tx=false;h->rx_size=h->rx_used=h->tx_size=h->tx_used=0;
}
void fi_nfc_session(FiNfc* n,FiHid* h,uint32_t generation){
    fi_wipe(n,sizeof *n);fi_hid_reset(h);n->generation=generation;
}
