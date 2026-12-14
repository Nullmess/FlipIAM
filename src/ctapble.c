#include "compact.h"
#include "ctapble.h"
#include <string.h>
#define BLE_PING 0x81u
#define BLE_KEEP 0x82u
#define BLE_MSG 0x83u
#define BLE_CANCEL 0xbeu
#define BLE_ERROR 0xbfu
#define HID_CBOR 0x90u
#define HID_MSG 0x83u
#define HID_KEEP 0xbbu
static void clear_rx(FiBle* b){
    fi_wipe(b->ctap.in,sizeof b->ctap.in);b->rx=false;b->rx_used=0;b->rx_size=0;b->rx_seq=0;
}
void fi_ble_session(FiBle* b,uint32_t generation,bool hmac,bool ed25519){
    fi_wipe(b,sizeof *b);b->generation=generation;
    b->ctap.connected=generation!=0;b->ctap.hmac_available=hmac;b->ctap.ed25519_available=ed25519;
    b->tx_first=true;
}
void fi_ble_u2f_config(WeaveBleConfig* config){
    /* Service FIDO 0xfffd, UUIDs F1D0FFF1/2/3-DEAA-ECEE-B42F-C9BA7ED623BB */
    memset(config,0,sizeof *config);config->service=(WeaveBleUuid){.size=2,.bytes={0xfd,0xff}};config->count=4;
    for(uint8_t i=0;i<3;i++){
        WeaveBleCharacteristic* c=&config->characteristics[i];
        c->uuid=(WeaveBleUuid){.size=16,.bytes={0xbb,0x23,0xd6,0x7e,0xba,0xc9,0x2f,0xb4,0xee,0xec,0xaa,0xde,(uint8_t)(0xf1+i),0xff,0xd0,0xf1}};
        c->properties=i==0?WEAVE_BLE_WRITE:i==1?WEAVE_BLE_NOTIFY:WEAVE_BLE_READ;
        c->max_size=i==2?2:WEAVE_BLE_PACKET_MAX;
    }
    config->characteristics[3]=(WeaveBleCharacteristic){.uuid={.size=2,.bytes={0x28,0x2a}},.properties=WEAVE_BLE_READ,.max_size=WEAVE_BLE_PACKET_MAX};
}
void fi_ble_fido2_config(WeaveBleConfig* config){
    fi_ble_u2f_config(config);
    WeaveBleCharacteristic* c=&config->characteristics[FI_BLE_REVISION_CHAR];
    c->uuid=config->characteristics[2].uuid;c->uuid.bytes[12]=0xf4;
    c->properties=WEAVE_BLE_READ|WEAVE_BLE_WRITE;c->max_size=1;
}
void fi_ble_u2f_session(FiBle* b,uint32_t generation){fi_ble_session(b,generation,false,false);b->u2f=true;b->negotiated=generation!=0;}
bool fi_ble_select(FiBle* b,uint32_t generation,const uint8_t* data,size_t size){
    if(!b->generation||generation!=b->generation||b->u2f)return false;
    if(!data||size!=1||data[0]!=FI_BLE_REVISION){
        clear_rx(b);fi_hid_message_cancel(&b->ctap);b->negotiated=false;return false;
    }
    /* Révision supportée fixe ; resélection idempotente */
    b->negotiated=true;return true;
}
static void queue(FiBle* b,uint8_t cmd,const uint8_t* data,size_t n){
    FiHid* h=&b->ctap;if(h->tx||n>sizeof h->out)return;
    h->tx=true;h->tx_cmd=cmd;h->tx_size=(uint16_t)n;h->tx_used=0;
    b->tx_first=true;b->tx_used=0;b->tx_seq=0;
    if(n)memcpy(h->out,data,n);
}
static void error(FiBle* b,uint8_t code){clear_rx(b);fi_hid_message_cancel(&b->ctap);queue(b,BLE_ERROR,&code,1);}
static void complete(FiBle* b,uint32_t now){
    if(b->rx_command==BLE_PING)queue(b,BLE_PING,b->ctap.in,b->rx_size);
    else if(!(b->u2f?fi_hid_u2f_message:fi_hid_message)(&b->ctap,b->ctap.in,b->rx_size,now))error(b,0x03);
    clear_rx(b);
}
void fi_ble_receive(FiBle* b,uint32_t generation,const uint8_t* data,size_t size,uint32_t now){
    if(!b->generation||generation!=b->generation||!data||!size)return;
    FiHid* h=&b->ctap;
    if(!b->negotiated){if(!h->tx)error(b,0x01);return;}
    /* Cancel abandonne aussi msg partiel ; pas de réponse séparée */
    if(size==3&&data[0]==BLE_CANCEL&&!data[1]&&!data[2]){
        clear_rx(b);
        if(h->tx&&h->tx_cmd==HID_KEEP){h->tx=false;fi_wipe(h->out,sizeof h->out);}
        fi_hid_message_cancel(h);return;
    }
    if(h->pending||h->tx)return;
    /* Deadline appliqué même si dispatcher pas encore tické */
    if(b->rx&&(uint32_t)(now-b->rx_at)>=1000u){error(b,0x05);return;}
    if(size>WEAVE_BLE_PACKET_MAX){error(b,0x03);return;}
    if(data[0]&0x80){
        if(b->rx){error(b,0x04);return;}
        if(size<3){error(b,0x03);return;}
        size_t total=((size_t)data[1]<<8)|data[2],n=size-3;
        if(data[0]==BLE_CANCEL){error(b,0x03);return;}
        if(data[0]!=BLE_PING&&data[0]!=BLE_MSG){error(b,0x01);return;}
        if(total>sizeof b->ctap.in||n>total||(data[0]==BLE_MSG&&!total)||(!n&&total)){error(b,0x03);return;}
        b->rx=true;b->rx_command=data[0];b->rx_size=(uint16_t)total;b->rx_used=(uint16_t)n;b->rx_seq=0;b->rx_at=now;
        if(n)memcpy(b->ctap.in,data+3,n);
    }else{
        if(!b->rx||data[0]!=b->rx_seq){error(b,0x04);return;}
        size_t n=size-1;
        if(!n||n>(size_t)(b->rx_size-b->rx_used)){error(b,0x03);return;}
        memcpy(b->ctap.in+b->rx_used,data+1,n);b->rx_used+=(uint16_t)n;b->rx_seq++;b->rx_at=now;
    }
    if(b->rx_used==b->rx_size)complete(b,now);
    else if(b->rx_seq>127)error(b,0x04);
}
void fi_ble_tick(FiBle* b,uint32_t now){
    if(!b->generation)return;
    if(b->rx&&(uint32_t)(now-b->rx_at)>=1000u)error(b,0x05);
    fi_hid_tick(&b->ctap,now);
}
size_t fi_ble_frame(const FiBle* b,uint8_t frame[WEAVE_BLE_PACKET_MAX]){
    const FiHid* h=&b->ctap;if(!h->tx||!b->generation)return 0;
    size_t offset=b->tx_first?3:1,left=h->tx_size-b->tx_used;
    uint8_t cmd=h->tx_cmd==HID_CBOR?BLE_MSG:h->tx_cmd==HID_KEEP?BLE_KEEP:h->tx_cmd;
    frame[0]=b->tx_first?cmd:b->tx_seq;
    if(b->tx_first){frame[1]=(uint8_t)(h->tx_size>>8);frame[2]=(uint8_t)h->tx_size;}
    size_t n=left<WEAVE_BLE_PACKET_MAX-offset?left:WEAVE_BLE_PACKET_MAX-offset;
    if(n)memcpy(frame+offset,h->out+b->tx_used,n);
    return offset+n;
}
void fi_ble_sent(FiBle* b){
    FiHid* h=&b->ctap;if(!h->tx)return;
    size_t cap=WEAVE_BLE_PACKET_MAX-(b->tx_first?3:1),left=h->tx_size-b->tx_used;
    b->tx_used+=(uint16_t)(left<cap?left:cap);
    if(!b->tx_first)b->tx_seq++;
    b->tx_first=false;
    if(b->tx_used==h->tx_size){h->tx=false;fi_wipe(h->out,sizeof h->out);b->tx_first=true;b->tx_used=0;b->tx_seq=0;}
}
