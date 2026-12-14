#include "compact.h"
#include "keyboard.h"
#include <string.h>
/* Report clavier 8 o standard, sans report ID, layout US ANSI */
static const uint8_t descriptor[]={
    0x05,0x01,0x09,0x06,0xa1,0x01,0x05,0x07,0x19,0xe0,0x29,0xe7,
    0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x08,0x81,0x02,
    0x95,0x01,0x75,0x08,0x81,0x01,
    0x95,0x06,0x75,0x08,0x15,0x00,0x25,0x65,0x05,0x07,0x19,0x00,0x29,0x65,0x81,0x00,0xc0
};
bool fi_keyboard_key(uint8_t c,uint8_t r[8]){
    memset(r,0,8);uint8_t usage=0,shift=0;
    if(c>='a'&&c<='z')usage=(uint8_t)(4+c-'a');
    else if(c>='A'&&c<='Z'){usage=(uint8_t)(4+c-'A');shift=2;}
    else if(c>='1'&&c<='9')usage=(uint8_t)(30+c-'1');
    else if(c=='0')usage=39;
    else if(c==' ')usage=44;
    else {
        static const char normal[]="-=[]\\;'`,./";
        static const char shifted[]="_+{}|:\"~<>?";
        static const uint8_t codes[]={45,46,47,48,49,51,52,53,54,55,56};
        static const char digit_shift[]="!@#$%^&*()";
        if(!c||c>126)return false;
        const char* p=strchr(normal,c);
        if(p)usage=codes[p-normal];
        else if((p=strchr(shifted,c))){usage=codes[p-shifted];shift=2;}
        else if((p=strchr(digit_shift,c))){usage=(uint8_t)(30+p-digit_shift);shift=2;}
        else return false;
    }
    r[0]=shift;r[2]=usage;return true;
}
/* ASCII imprimable, 1 chord/car ; FR fr(basic), DE de(nodeadkeys), host idem */
static const uint16_t fr_ascii[95]={
    0x002c,0x0038,0x0020,0x4020,0x0030,0x0234,0x001e,0x0021,
    0x0022,0x002d,0x0031,0x022e,0x0010,0x0023,0x0236,0x0237,
    0x0227,0x021e,0x021f,0x0220,0x0221,0x0222,0x0223,0x0224,
    0x0225,0x0226,0x0037,0x0036,0x0064,0x002e,0x0264,0x0210,
    0x4004,0x0214,0x0205,0x0206,0x0207,0x0208,0x0209,0x020a,
    0x020b,0x020c,0x020d,0x020e,0x020f,0x0233,0x0211,0x0212,
    0x0213,0x0204,0x0215,0x0216,0x0217,0x0218,0x0219,0x021d,
    0x021b,0x021c,0x021a,0x4022,0x4025,0x402d,0x4026,0x0025,
    0x4024,0x0014,0x0005,0x0006,0x0007,0x0008,0x0009,0x000a,
    0x000b,0x000c,0x000d,0x000e,0x000f,0x0033,0x0011,0x0012,
    0x0013,0x0004,0x0015,0x0016,0x0017,0x0018,0x0019,0x001d,
    0x001b,0x001c,0x001a,0x4021,0x4023,0x402e,0x0235,
};
static const uint16_t de_ascii[95]={
    0x002c,0x021e,0x021f,0x0031,0x0221,0x0222,0x0223,0x0231,
    0x0225,0x0226,0x0230,0x0030,0x0036,0x0038,0x0037,0x0224,
    0x0027,0x001e,0x001f,0x0020,0x0021,0x0022,0x0023,0x0024,
    0x0025,0x0026,0x0237,0x0236,0x0064,0x0227,0x0264,0x022d,
    0x4014,0x0204,0x0205,0x0206,0x0207,0x0208,0x0209,0x020a,
    0x020b,0x020c,0x020d,0x020e,0x020f,0x0210,0x0211,0x0212,
    0x0213,0x0214,0x0215,0x0216,0x0217,0x0218,0x0219,0x021a,
    0x021b,0x021d,0x021c,0x4025,0x402d,0x4026,0x0035,0x0238,
    0x022e,0x0004,0x0005,0x0006,0x0007,0x0008,0x0009,0x000a,
    0x000b,0x000c,0x000d,0x000e,0x000f,0x0010,0x0011,0x0012,
    0x0013,0x0014,0x0015,0x0016,0x0017,0x0018,0x0019,0x001a,
    0x001b,0x001d,0x001c,0x4024,0x4064,0x4027,0x4030,
};
const char* fi_keyboard_layout_name(FiKeyboardLayout layout){
    switch(layout){case FiKeyboardUS:return "US QWERTY";case FiKeyboardFR:return "FR XKB AZERTY";case FiKeyboardDE:return "DE XKB no-dead";default:return "Invalid";}
}
bool fi_keyboard_key_layout(FiKeyboardLayout layout,uint8_t ch,uint8_t r[8]){
    if(layout==FiKeyboardUS)return fi_keyboard_key(ch,r);
    memset(r,0,8);
    if(ch<32||ch>126||(layout!=FiKeyboardFR&&layout!=FiKeyboardDE))return false;
    uint16_t code=layout==FiKeyboardFR?fr_ascii[ch-32]:de_ascii[ch-32];
    if(!code)return false;
    r[0]=(uint8_t)(code>>8);r[2]=(uint8_t)code;return true;
}
bool fi_keyboard_set_layout(FiKeyboard* k,FiKeyboardLayout layout){
    if(!k->leased||(k->state!=FiKeyboardReady&&k->state!=FiKeyboardWaiting)||(layout!=FiKeyboardUS&&layout!=FiKeyboardFR&&layout!=FiKeyboardDE))return false;
    k->layout=layout;return true;
}
bool fi_keyboard_open(FiKeyboard* k,const FiWeave* api,uint32_t now){
    if(k->leased||!api->usb||!api->weave_usb_acquire_ex||!api->weave_usb_release||!api->weave_usb_connected||!api->weave_usb_transmit)return false;
    fi_wipe(k,sizeof *k);
    if(api->weave_usb_acquire_ex(k,WeaveUsbModeHid,descriptor,sizeof descriptor,8)!=WeaveUsbOk)return false;
    k->leased=true;k->state=FiKeyboardWaiting;k->since=k->last=now;return true;
}
bool fi_keyboard_begin(FiKeyboard* k,const FiWeave* api,const uint8_t* data,size_t n,uint32_t now){
    if(k->state!=FiKeyboardReady||!k->leased||!api->weave_usb_connected(k)||!data||!n||n>sizeof k->data)return false;
    uint8_t r[8];for(size_t i=0;i<n;i++)if(!fi_keyboard_key_layout(k->layout,data[i],r)){fi_wipe(r,sizeof r);return false;}
    fi_wipe(r,sizeof r);memcpy(k->data,data,n);k->size=(uint16_t)n;k->index=0;k->state=FiKeyboardTyping;k->since=k->last=now;k->zero_sent=false;return true;
}
static void close_session(FiKeyboard* k,bool success,uint32_t now){
    fi_wipe(k->data,sizeof k->data);k->size=k->index=0;k->state=FiKeyboardClosing;k->success=success;k->zero_sent=false;k->since=k->last=now;
}
void fi_keyboard_cancel(FiKeyboard* k,uint32_t now){
    if(k->leased&&k->state!=FiKeyboardClosing)close_session(k,false,now);
}
void fi_keyboard_poll(FiKeyboard* k,const FiWeave* api,uint32_t now){
    if(!k->leased)return;
    bool connected=api->weave_usb_connected(k);
    if(k->state==FiKeyboardWaiting||k->state==FiKeyboardReady){
        if((uint32_t)(now-k->since)>=30000u){close_session(k,false,now);return;}
        k->state=connected?FiKeyboardReady:FiKeyboardWaiting;return;
    }
    if(k->state==FiKeyboardTyping){
        if(!connected||(uint32_t)(now-k->last)>=3000u||(uint32_t)(now-k->since)>=30000u){close_session(k,false,now);return;}
        if((uint32_t)(now-k->last)<20u)return;
        uint8_t r[8]={0};
        /* Report all-keys-up initial, puis press/release alternés */
        if(k->zero_sent&&!k->pressed&&!fi_keyboard_key_layout(k->layout,k->data[k->index],r)){close_session(k,false,now);return;}
        WeaveUsbResult rc=api->weave_usb_transmit(k,WeaveUsbChannelHid,r,sizeof r);fi_wipe(r,sizeof r);
        if(rc==WeaveUsbBusy)return;
        if(rc!=WeaveUsbOk){close_session(k,false,now);return;}
        k->last=now;
        if(!k->zero_sent){k->zero_sent=true;return;}
        if(k->pressed){k->pressed=false;k->data[k->index++]=0;if(k->index==k->size)close_session(k,true,now);}
        else k->pressed=true;
        return;
    }
    if(k->state==FiKeyboardClosing){
        if(connected&&!k->zero_sent&&(uint32_t)(now-k->since)<1000u){
            uint8_t r[8]={0};WeaveUsbResult rc=api->weave_usb_transmit(k,WeaveUsbChannelHid,r,sizeof r);
            if(rc==WeaveUsbOk){k->zero_sent=true;k->last=now;}
            return;
        }
        if(k->zero_sent&&connected&&(uint32_t)(now-k->last)<100u)return;
        if(api->weave_usb_release(k)!=WeaveUsbOk)return; /* Ne jamais décharger une interface USB possédée */
        bool success=k->success;fi_wipe(k,sizeof *k);k->state=success?FiKeyboardDone:FiKeyboardFailed;
    }
}
