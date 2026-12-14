#include "compact.h"
#include "challenge.h"
#include <string.h>
static const uint8_t aid[]={0xf0,0x46,0x4c,0x49,0x50,0x49,0x41,0x4d,0x01};
static FiCardAction sw(uint8_t* out,size_t* n,uint16_t status){out[0]=(uint8_t)(status>>8);out[1]=(uint8_t)status;*n=2;return FiCardReply;}
void fi_challenge_reset(void* ctx){fi_wipe(ctx,sizeof(FiChallenge));}
FiCardAction fi_challenge_apdu(void* ctx,const uint8_t* a,size_t n,uint8_t* out,size_t* size){
    FiChallenge* c=ctx;fi_wipe(c->input,sizeof c->input);c->size=0;
    if(n<4)return sw(out,size,0x6700);
    if(a[0]==0&&a[1]==0xa4){
        c->selected=false;
        if(a[2]!=4||a[3]!=0x0c)return sw(out,size,0x6a86);
        if(n!=5+sizeof aid||a[4]!=sizeof aid)return sw(out,size,0x6700);
        if(memcmp(a+5,aid,sizeof aid))return sw(out,size,0x6a82);
        c->selected=true;return sw(out,size,0x9000);
    }
    if(a[0]!=0x80)return sw(out,size,0x6e00);
    if(!c->selected)return sw(out,size,0x6985);
    if(a[1]!=0x10)return sw(out,size,0x6d00);
    if(a[2]||a[3])return sw(out,size,0x6a86);
    if(n<6||!a[4]||a[4]>64||(n!=5u+a[4]&&n!=6u+a[4]))return sw(out,size,0x6700);
    if(n==6u+a[4]&&a[n-1]&&a[n-1]!=20)return sw(out,size,0x6c14);
    memcpy(c->input,a+5,a[4]);c->size=a[4];*size=0;return FiCardPending;
}
static bool stopped(const uint32_t* c){return c&&__atomic_load_n(c,__ATOMIC_RELAXED);}
size_t fi_challenge_operate(Storage* s,const char* profile,const char* id,const uint8_t master[32],const uint8_t* input,size_t size,const uint32_t* cancelled,uint8_t out[FI_CARD_APDU_MAX]){
    FiEntry e={0};uint8_t mac[20]={0};size_t n=2;out[0]=0x69;out[1]=0x85;
    if(!stopped(cancelled)&&input&&size&&size<=64&&fi_entry_read(s,profile,id,master,&e)&&e.kind==FI_CHALLENGE&&e.alg==FI_SHA1&&e.key_len==20&&fi_hmac(FI_SHA1,e.key,20,input,size,mac)&&!stopped(cancelled)){
        memcpy(out,mac,20);out[20]=0x90;out[21]=0;n=22;
    }
    fi_wipe(&e,sizeof e);fi_wipe(mac,sizeof mac);return n;
}
