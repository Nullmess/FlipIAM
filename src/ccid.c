#include "compact.h"
#include "ccid.h"
#include "crypto.h"
#include <string.h>
/* APDU short T=0 + extended borné ; pas de PIN-pad/escape */
static const uint8_t atr[]={0x3b,0x00};
static const uint8_t parameters[]={0x11,0x00,0x00,0x0a,0x00};
static uint32_t le32(const uint8_t* p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static void response(FiCcid* c,uint8_t type,uint8_t slot,uint8_t seq,uint8_t status,uint8_t error,uint8_t extra,const uint8_t* p,size_t n){
    if(n>FI_CARD_APDU_MAX)return;
    c->frame[0]=type;for(unsigned i=0;i<4;i++)c->frame[i+1]=(uint8_t)(n>>(8*i));
    c->frame[5]=slot;c->frame[6]=seq;c->frame[7]=status;c->frame[8]=error;c->frame[9]=extra;
    if(n)memmove(c->frame+10,p,n);
    c->size=n+10;c->tx=true;c->extension=(status&0xc0)==0x80;
}
static uint8_t status(const FiCcid* c){return c->powered?0:1;}
/* Extended = short si Lc/Le tiennent ; lease USB 261 o ; jamais tronquer Lc/Le */
static bool short_apdu(const uint8_t* input,size_t n,uint8_t* out,size_t* size){
    if(n<4||n>FI_CARD_APDU_MAX)return false;
    if(n<=5||input[4]){memcpy(out,input,n);*size=n;return true;}
    if(n<7)return false;
    size_t value=((size_t)input[5]<<8)|input[6];
    memcpy(out,input,4);
    if(n==7){
        if(value>256||!value)return false;
        out[4]=(uint8_t)value;*size=5;return true;
    }
    if(!value||value>255||(n!=7+value&&n!=9+value))return false;
    out[4]=(uint8_t)value;memcpy(out+5,input+7,value);*size=5+value;
    if(n==9+value){
        size_t le=((size_t)input[n-2]<<8)|input[n-1];
        if(!le||le>256)return false;
        out[(*size)++]=(uint8_t)le;
    }
    return true;
}

void fi_ccid_reset(FiCcid* c,FiCardReset reset,void* ctx){fi_wipe(c,sizeof *c);if(reset)reset(ctx);}
void fi_ccid_sent(FiCcid* c){c->tx=false;c->extension=false;c->size=0;fi_wipe(c->frame,sizeof c->frame);}
void fi_ccid_reply(FiCcid* c,const uint8_t* p,size_t n){
    if(!c->pending)return;
    const uint8_t failure[]={0x6f,0};
    if(!p||n<2||n>FI_CARD_APDU_MAX){p=failure;n=sizeof failure;}
    c->pending=false;response(c,0x80,0,c->seq,status(c),0,0,p,n);
}
void fi_ccid_receive(FiCcid* c,const uint8_t* f,size_t n,uint32_t ms,FiCardApdu apdu,FiCardReset reset,void* ctx){
    if(n<10||c->tx)return;
    uint8_t cmd=f[0],slot=f[5],seq=f[6];uint32_t len=le32(f+1);
    uint8_t type=cmd==0x62||cmd==0x6f?0x80:cmd==0x6c||cmd==0x61||cmd==0x6d?0x82:0x81;
    /* ABORT ref la séquence en cours ; power-off annule toujours */
    if(c->pending&&(slot||len!=0||n!=10||(cmd!=0x63&&cmd!=0x72)||(cmd==0x72&&seq!=c->seq)))return;
    if(slot){response(c,type,slot,seq,0x42,5,0,NULL,0);return;}
    if(len>FI_CARD_APDU_MAX||n!=10u+len){response(c,type,slot,seq,status(c)|0x40,1,0,NULL,0);return;}
    /* 1 slot, 1 cmd en vol ; ignorer le trafic host pipeliné */
    if(c->pending){
        c->pending=false;if(reset)reset(ctx);
    }
    if(cmd==0x62&&len==0&&f[7]<=3){c->powered=true;if(reset)reset(ctx);response(c,0x80,0,seq,0,0,0,atr,sizeof atr);}
    else if(cmd==0x63&&len==0){c->powered=false;if(reset)reset(ctx);response(c,0x81,0,seq,1,0,0,NULL,0);}
    else if(cmd==0x65&&len==0){response(c,0x81,0,seq,status(c),0,0,NULL,0);}
    else if((cmd==0x6c||cmd==0x6d)&&len==0){response(c,0x82,0,seq,status(c),0,0,parameters,sizeof parameters);}
    else if(cmd==0x61&&f[7]==0&&len==sizeof parameters&&!memcmp(f+10,parameters,sizeof parameters)){response(c,0x82,0,seq,status(c),0,0,parameters,sizeof parameters);}
    else if(cmd==0x72&&len==0){response(c,0x81,0,seq,status(c),0,0,NULL,0);}
    else if(cmd==0x6f&&c->powered&&len>=4&&f[8]==0&&f[9]==0&&apdu){
        size_t out=0,short_size=0;uint8_t normalized[FI_CARD_APDU_MAX];
        FiCardAction a;
        if(short_apdu(f+10,len,normalized,&short_size))a=apdu(ctx,normalized,short_size,c->frame+10,&out);
        else {if(reset)reset(ctx);c->frame[10]=0x67;c->frame[11]=0;out=2;a=FiCardReply;}
        fi_wipe(normalized,sizeof normalized);
        if(a==FiCardPending){c->pending=true;c->seq=seq;c->started=ms;c->keep_at=ms;}
        else if(out>=2&&out<=FI_CARD_APDU_MAX)response(c,0x80,0,seq,0,0,0,c->frame+10,out);
        else response(c,0x80,0,seq,0x40,0,0,NULL,0);
    }else response(c,type,0,seq,status(c)|0x40,0,0,NULL,0);
}
void fi_ccid_tick(FiCcid* c,uint32_t ms){
    if(!c->pending)return;
    if((uint32_t)(ms-c->started)>=FI_CCID_REQUEST_TIMEOUT_MS){static const uint8_t denied[]={0x69,0x85};fi_ccid_reply(c,denied,sizeof denied);return;}
    if(!c->tx&&(uint32_t)(ms-c->keep_at)>=250u){response(c,0x80,0,c->seq,status(c)|0x80,1,0,NULL,0);c->keep_at=ms;}
}
