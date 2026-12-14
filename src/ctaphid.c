#include "compact.h"
#include "ctaphid.h"
#include <string.h>
#define INIT 0x86u
#define PING 0x81u
#define CBOR 0x90u
#define MSG 0x83u
#define LOCK 0x84u
#define CANCEL 0x91u
#define KEEP 0xbbu
#define ERROR 0xbfu
#define BROADCAST UINT32_MAX
static uint32_t get32(const uint8_t* p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put32(uint8_t* p,uint32_t v){for(unsigned i=0;i<4;i++)p[3-i]=(uint8_t)(v>>(i*8));}
static bool known(const FiHid* h,uint32_t cid){if(!cid||cid==BROADCAST)return false;for(unsigned i=0;i<4;i++)if(h->channels[i]==cid)return true;return false;}
static void tx(FiHid* h,uint32_t cid,uint8_t cmd,const uint8_t* data,size_t n){
    if(h->tx||n>sizeof h->out)return;
    h->tx=true;h->tx_first=true;h->tx_cid=cid;h->tx_cmd=cmd;h->tx_size=(uint16_t)n;h->tx_used=0;h->tx_seq=0;
    if(n&&data!=h->out)memcpy(h->out,data,n);
}
static void error(FiHid* h,uint32_t cid,uint8_t e){if(h->tx&&h->tx_cmd==KEEP)h->tx=false;tx(h,cid,ERROR,&e,1);}
static void clear_agreement(FiHid* h){fi_wipe(h->agreement_key,32);h->agreement_valid=false;h->agreement_cid=0;h->agreement_protocol=0;h->agreement_at=0;}
static void clear_token(FiHid* h){fi_wipe(h->token,32);fi_wipe(h->token_rp,sizeof h->token_rp);fi_wipe(h->token_profile,sizeof h->token_profile);h->token_valid=false;h->token_cid=0;h->token_at=0;h->token_protocol=0;h->token_permissions=0;}
static void clear_cm(FiHid* h){fi_wipe(&h->cm_cursor,sizeof h->cm_cursor);h->cm_cid=0;h->cm_at=0;}
static bool cm_next_request(const FiFidoRequest* q){return q->command==FI_FIDO_CM&&(q->cm_sub==FI_CM_RP_NEXT||q->cm_sub==FI_CM_CRED_NEXT);}
static bool verify_token(FiHid* h,uint32_t now){
    FiFidoRequest* q=&h->request;uint8_t tag[32]={0};
    bool cm=q->command==FI_FIDO_CM;
    bool scope=cm?(h->token_permissions==FI_CM_PERMISSION&&(!h->token_rp[0]||q->cm_sub==FI_CM_CRED_BEGIN||q->cm_sub==FI_CM_DELETE||q->cm_sub==FI_CM_UPDATE)&&q->large_size&&q->large_size<=sizeof q->large_data):
        ((q->command==FI_FIDO_MAKE||q->command==FI_FIDO_GET)&&(h->token_permissions&(q->command==FI_FIDO_MAKE?1u:2u))&&!strcmp(h->token_rp,q->rp));
    bool ok=scope&&h->token_valid&&h->token_cid==h->cid&&(uint32_t)(now-h->token_at)<30000u&&h->token_protocol==q->pin_protocol&&fi_hmac(FI_SHA256,h->token,32,cm?q->large_data:q->client_hash,cm?q->large_size:32,tag)&&fi_equal(tag,q->pin_auth,q->pin_auth_size);
    fi_wipe(tag,32);
    if(ok){memcpy(q->token_profile,h->token_profile,FI_ID);if(cm)memcpy(q->rp,h->token_rp,sizeof q->rp);clear_token(h);} /* 1 transaction seulement */
    return ok;
}
void fi_hid_reset(FiHid* h){fi_wipe(h,sizeof *h);}
/* Perte capacité = auth invalidée ; reprise ne doit pas ressusciter token */
void fi_hid_set_caps(FiHid* h,bool hmac,bool ed25519){
    if(h->hmac_available&&!hmac){
        clear_agreement(h);clear_token(h);clear_cm(h);
        if(h->pending&&(h->request.command==FI_FIDO_AGREEMENT||h->request.command==FI_FIDO_UV_TOKEN||h->request.command==FI_FIDO_UV_RETRIES||h->request.command==FI_FIDO_CM||h->request.pin_auth_size||h->request.hmac_secret||h->request.hmac_secret_mc))fi_hid_fail(h,FI_CTAP_CANCEL);
    }
    h->hmac_available=hmac;h->ed25519_available=ed25519;
}
void fi_hid_reply(FiHid* h,const uint8_t* data,size_t size){
    if(!h->pending)return;
    /* Keepalive remplaçable avant envoi ; autre réponse jamais écrasée */
    if(h->tx&&(h->tx_cmd==KEEP||h->tx_cmd==ERROR))h->tx=false;
    if(h->tx)return;
    if(!data||!size||size>sizeof h->out){
        const uint8_t sw[]={0x6f,0};const uint8_t status=FI_CTAP_OTHER;
        tx(h,h->cid,h->rx_cmd,h->rx_cmd==MSG?sw:&status,h->rx_cmd==MSG?sizeof sw:1);
    }else tx(h,h->cid,h->rx_cmd,data,size);
    h->pending=false;fi_wipe(&h->request,sizeof h->request);
}
static void expire_lock(FiHid* h,uint32_t now){
    if(h->lock_seconds&&(uint32_t)(now-h->lock_at)>=(uint32_t)h->lock_seconds*1000u){h->lock_cid=0;h->lock_seconds=0;}
}
static void finish(FiHid* h,uint32_t now){
    h->rx=false;
    if(h->rx_cmd!=CBOR)clear_cm(h);
    if(h->rx_cmd==PING)tx(h,h->cid,PING,h->in,h->rx_size);
    else if(h->rx_cmd==LOCK){
        if(h->rx_size!=1)error(h,h->cid,3);
        else if(h->in[0]>10)error(h,h->cid,2);
        else {h->lock_seconds=h->in[0];h->lock_cid=h->lock_seconds?h->cid:0;h->lock_at=now;tx(h,h->cid,LOCK,NULL,0);}
    }else if(h->rx_cmd==CBOR){
        uint8_t status;
        if(h->rx_size==1&&h->in[0]==4){
            clear_cm(h);
            /* GetInfo encode direct ds buffer TX libre */
            if(!h->tx){
                size_t size=fi_fido_info_caps(h->hmac_available,h->ed25519_available,h->out);
                if(size&&size<=sizeof h->out)tx(h,h->cid,CBOR,h->out,size);
                else {fi_wipe(h->out,sizeof h->out);status=FI_CTAP_OTHER;tx(h,h->cid,CBOR,&status,1);}
            }
        }
        else {status=fi_fido_parse_caps(h->in,h->rx_size,&h->request,h->ed25519_available);
            if(!status&&cm_next_request(&h->request)){
                if(h->cm_cursor.kind!=h->request.cm_sub||h->cm_cid!=h->cid||(uint32_t)(now-h->cm_at)>=30000u)status=0x30;
                else {h->request.cm_cursor=h->cm_cursor;memcpy(h->request.token_profile,h->cm_cursor.profile,FI_ID);}
            }
            clear_cm(h); /* Toute cmd consomme ou invalide la continuation */
            if(!status&&(h->request.hmac_secret||h->request.command==FI_FIDO_AGREEMENT||h->request.command==FI_FIDO_UV_TOKEN||h->request.command==FI_FIDO_UV_RETRIES||h->request.command==FI_FIDO_CM||h->request.pin_auth_size)&&!h->hmac_available)status=0x16;
            if(!status&&((h->request.command==FI_FIDO_GET&&h->request.hmac_secret)||h->request.hmac_secret_mc||h->request.command==FI_FIDO_UV_TOKEN)){
                if(!h->agreement_valid||h->agreement_cid!=h->cid||h->agreement_protocol!=h->request.protocol||(uint32_t)(now-h->agreement_at)>=120000u)status=0x33;
                else memcpy(h->request.agreement_key,h->agreement_key,32);
            }
            if(!status&&h->request.pin_auth_size&&!verify_token(h,now))status=0x33;
            if(!status&&h->request.command==FI_FIDO_UV_TOKEN)clear_token(h);
            if(!status&&h->request.command==FI_FIDO_AGREEMENT)clear_agreement(h);
            if(status){tx(h,h->cid,CBOR,&status,1);fi_wipe(&h->request,sizeof h->request);}
            else {h->pending=true;h->request_at=now;h->keep_at=now;}}
    }else if(h->rx_cmd==MSG){
        uint16_t sw=fi_u2f_parse(h->in,h->rx_size,&h->request);
        if(sw==0x9000){const uint8_t version[]={'U','2','F','_','V','2',0x90,0};tx(h,h->cid,MSG,version,sizeof version);}
        else if(sw){uint8_t b[]={(uint8_t)(sw>>8),(uint8_t)sw};tx(h,h->cid,MSG,b,sizeof b);}
        else {h->pending=true;h->request_at=now;h->keep_at=now;}
    }else error(h,h->cid,1);
    fi_wipe(h->in,sizeof h->in);
}
bool fi_hid_message(FiHid* h,const uint8_t* data,size_t size,uint32_t now){
    if(!h||!data||!size||size>sizeof h->in||h->pending||h->tx||h->rx)return false;
    h->cid=1;h->rx_cmd=CBOR;h->rx_size=(uint16_t)size;
    memmove(h->in,data,size);finish(h,now);return true;
}
bool fi_hid_u2f_message(FiHid* h,const uint8_t* data,size_t size,uint32_t now){
    if(!h||!data||!size||size>sizeof h->in||h->pending||h->tx||h->rx)return false;
    h->cid=1;h->rx_cmd=MSG;h->rx_size=(uint16_t)size;
    memmove(h->in,data,size);finish(h,now);return true;
}
void fi_hid_message_cancel(FiHid* h){
    clear_cm(h);clear_token(h);clear_agreement(h);
    if(h->pending)fi_hid_fail(h,FI_CTAP_CANCEL);
}
void fi_hid_receive(FiHid* h,const uint8_t frame[64],uint32_t now,uint32_t random){
    uint32_t cid=get32(frame);uint8_t cmd=frame[4];
    if(h->tx&&h->tx_cmd!=KEEP)return; /* Backpressure borné */
    expire_lock(h,now);
    /* Continuation tardive ne renouvelle pas deadline RX expiré */
    if(h->rx&&(uint32_t)(now-h->rx_at)>=1000u){
        clear_cm(h);h->rx=false;fi_wipe(h->in,sizeof h->in);error(h,h->cid,5);return;
    }
    if(h->lock_seconds&&cid!=h->lock_cid){error(h,cid,6);return;}
    if(cmd==INIT){
        if(frame[5]||frame[6]!=8){error(h,cid,3);return;}
        if(h->pending||h->rx){if(cid!=h->cid){error(h,cid,6);return;}h->pending=false;h->rx=false;fi_wipe(h->in,sizeof h->in);fi_wipe(&h->request,sizeof h->request);}
        clear_cm(h);
        if(cid==h->agreement_cid)clear_agreement(h);
        if(cid==h->token_cid)clear_token(h);
        uint32_t assigned=cid;
        if(cid==BROADCAST){unsigned i=0;while(i<4&&h->channels[i])i++;if(i==4){i=h->channel_slot;h->channel_slot=(uint8_t)((i+1)%4);}
            assigned=random;while(!assigned||assigned==BROADCAST||known(h,assigned))assigned++;if(h->channels[i]==h->agreement_cid)clear_agreement(h);if(h->channels[i]==h->token_cid)clear_token(h);h->channels[i]=assigned;
        }else if(!known(h,cid)){error(h,cid,0x0b);return;}
        uint8_t result[17];memcpy(result,frame+7,8);put32(result+8,assigned);result[12]=2;result[13]=1;result[14]=0;result[15]=0;result[16]=0x04; /* CBOR et MSG supportés */
        if(h->tx&&h->tx_cmd==KEEP)h->tx=false;
        tx(h,cid,INIT,result,sizeof result);return;
    }
    if(!known(h,cid)){error(h,cid,0x0b);return;}
    if(cmd==CANCEL){if(!frame[5]&&!frame[6]){if(cid==h->cm_cid)clear_cm(h);if(cid==h->token_cid)clear_token(h);if(cid==h->agreement_cid)clear_agreement(h);if(h->rx&&cid==h->cid){h->rx=false;fi_wipe(h->in,sizeof h->in);}if(h->pending&&cid==h->cid)fi_hid_fail(h,FI_CTAP_CANCEL);}return;}
    if(h->pending){if(cid!=h->cid)error(h,cid,6);return;}
    if(cmd&0x80){
        if(h->rx){error(h,cid,6);return;}
        size_t size=((size_t)frame[5]<<8)|frame[6];if(size>sizeof h->in){error(h,cid,3);return;}
        if(cmd!=PING&&cmd!=CBOR&&cmd!=MSG&&cmd!=LOCK){error(h,cid,1);return;}
        h->cid=cid;h->rx_cmd=cmd;h->rx_size=(uint16_t)size;h->rx_used=(uint16_t)(size<57?size:57);h->rx_seq=0;h->rx_at=now;h->rx=true;
        memcpy(h->in,frame+7,h->rx_used);if(h->rx_used==h->rx_size)finish(h,now);
    }else if(h->rx&&cid==h->cid){
        if(cmd!=h->rx_seq++){clear_cm(h);h->rx=false;fi_wipe(h->in,sizeof h->in);error(h,cid,4);return;}
        size_t left=h->rx_size-h->rx_used,n=left<59?left:59;memcpy(h->in+h->rx_used,frame+5,n);h->rx_used+=(uint16_t)n;h->rx_at=now;
        if(h->rx_used==h->rx_size)finish(h,now);
    }else error(h,cid,h->rx?6:4);
}
void fi_hid_tick(FiHid* h,uint32_t now){
    expire_lock(h,now);
    if(h->cm_cursor.kind&&(uint32_t)(now-h->cm_at)>=30000u)clear_cm(h);
    if(h->agreement_valid&&(uint32_t)(now-h->agreement_at)>=120000u)clear_agreement(h);
    if(h->token_valid&&(uint32_t)(now-h->token_at)>=30000u)clear_token(h);
    if(h->rx&&(uint32_t)(now-h->rx_at)>=1000){clear_cm(h);h->rx=false;fi_wipe(h->in,sizeof h->in);error(h,h->cid,5);}
    if(h->pending&&(uint32_t)(now-h->request_at)>=FI_HID_REQUEST_TIMEOUT_MS){fi_hid_fail(h,FI_CTAP_TIMEOUT);}
}
void fi_hid_keepalive(FiHid* h,bool processing,uint32_t now){
    if(!h->pending||h->tx||(uint32_t)(now-h->keep_at)<100)return;
    uint8_t b=processing?1:2;tx(h,h->cid,KEEP,&b,1);h->keep_at=now;
}
bool fi_hid_frame(const FiHid* h,uint8_t frame[64]){
    if(!h->tx)return false;
    memset(frame,0,64);put32(frame,h->tx_cid);size_t left=h->tx_size-h->tx_used,offset=h->tx_first?7:5;
    if(h->tx_first){frame[4]=h->tx_cmd;frame[5]=(uint8_t)(h->tx_size>>8);frame[6]=(uint8_t)h->tx_size;}else frame[4]=h->tx_seq;
    size_t n=left<64-offset?left:64-offset;memcpy(frame+offset,h->out+h->tx_used,n);return true;
}
void fi_hid_sent(FiHid* h){
    if(!h->tx)return;
    size_t left=h->tx_size-h->tx_used,cap=h->tx_first?57:59;
    h->tx_used+=(uint16_t)(left<cap?left:cap);if(!h->tx_first)h->tx_seq++;h->tx_first=false;
    if(h->tx_used==h->tx_size){h->tx=false;fi_wipe(h->out,sizeof h->out);}
}

void fi_hid_fail(FiHid* h,uint8_t status){
    if(h->rx_cmd==MSG){uint8_t sw[]={0x69,0x85};if(status==FI_CTAP_OTHER){sw[0]=0x6f;sw[1]=0;}fi_hid_reply(h,sw,2);}
    else fi_hid_reply(h,&status,1);
}

void fi_hid_agreement_reply(FiHid* h,const uint8_t key[32],const uint8_t* data,size_t n,uint32_t now){
    if(!h->pending||h->request.command!=FI_FIDO_AGREEMENT)return;
    clear_agreement(h);
    if((uint32_t)(now-h->request_at)>=FI_HID_REQUEST_TIMEOUT_MS){fi_hid_fail(h,FI_CTAP_TIMEOUT);return;}
    if(h->tx&&h->tx_cmd!=KEEP&&h->tx_cmd!=ERROR)return;
    if(!data||!n||n>sizeof h->out||(data[0]==0&&(!key||n==1))){fi_hid_fail(h,FI_CTAP_OTHER);return;}
    if(data[0]==0){memcpy(h->agreement_key,key,32);h->agreement_valid=true;h->agreement_cid=h->cid;h->agreement_protocol=h->request.protocol;h->agreement_at=now;}
    fi_hid_reply(h,data,n);
}

void fi_hid_token_reply(FiHid* h,const char* profile,const uint8_t token[32],const uint8_t* data,size_t n,uint32_t now){
    if(!h->pending||h->request.command!=FI_FIDO_UV_TOKEN)return;
    clear_token(h);
    if((uint32_t)(now-h->request_at)>=FI_HID_REQUEST_TIMEOUT_MS){fi_hid_fail(h,FI_CTAP_TIMEOUT);return;}
    if(h->tx&&h->tx_cmd!=KEEP&&h->tx_cmd!=ERROR)return;
    if(!data||!n||n>sizeof h->out||(data[0]==0&&(!profile||!token||n==1))){fi_hid_fail(h,FI_CTAP_OTHER);return;}
    if(data[0]==0){memcpy(h->token,token,32);h->token_valid=true;h->token_cid=h->cid;h->token_protocol=h->request.protocol;h->token_permissions=h->request.permissions;h->token_at=now;memcpy(h->token_rp,h->request.rp,sizeof h->token_rp);memcpy(h->token_profile,profile,FI_ID);}
    fi_hid_reply(h,data,n);
}

void fi_hid_cm_reply(FiHid* h,const FiCmCursor* cursor,const uint8_t* data,size_t n,uint32_t now){
    if(!h->pending||h->request.command!=FI_FIDO_CM||(h->tx&&h->tx_cmd!=KEEP&&h->tx_cmd!=ERROR))return;
    clear_cm(h);
    if((uint32_t)(now-h->request_at)>=FI_HID_REQUEST_TIMEOUT_MS){fi_hid_fail(h,FI_CTAP_TIMEOUT);return;}
    if(!data||!n||n>sizeof h->out){fi_hid_fail(h,FI_CTAP_OTHER);return;}
    if(cursor&&data[0]==0&&n>1&&cursor->kind&&cursor->index<cursor->total&&!strcmp(cursor->profile,h->request.token_profile)){
        h->cm_cursor=*cursor;h->cm_cid=h->cid;h->cm_at=now;
    }
    fi_hid_reply(h,data,n);
}
