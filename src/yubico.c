#include "compact.h"
#include "yubico.h"
#include <string.h>
static uint16_t crc16(const uint8_t* data,size_t n){
    uint16_t crc=0xffff;
    while(n--){crc^=*data++;for(unsigned i=0;i<8;i++)crc=(uint16_t)((crc>>1)^((crc&1u)?0x8408u:0u));}
    return (uint16_t)~crc;
}
static void modhex(char* out,const uint8_t* in,size_t size){
    static const char alphabet[]="cbdefghijklnrtuv";
    for(size_t i=0;i<size;i++){out[i*2]=alphabet[in[i]>>4];out[i*2+1]=alphabet[in[i]&15u];}
}
bool fi_yubico_available(const FiWeave* api){return api&&api->security&&api->weave_security_random&&api->weave_security_aes_ecb;}
bool fi_yubico_generate(Storage* s,const FiWeave* api,const char* profile,char id[FI_ID],const uint8_t master[32],FiEntry* e,uint32_t timestamp,char out[FI_YUBICO_OUTPUT]){
    fi_wipe(out,FI_YUBICO_OUTPUT);
    if(!fi_yubico_available(api))return false;
    uint16_t session=0;uint8_t block[16]={0},encrypted[16]={0};bool ok=false;
    /* Persister avant chiffrement/sortie ; une erreur consomme la session proprement */
    if(!fi_yubico_reserve(s,profile,id,master,e,&session))goto done;
    memcpy(block,e->key+16,6);
    block[6]=(uint8_t)session;block[7]=(uint8_t)(session>>8);
    block[8]=(uint8_t)timestamp;block[9]=(uint8_t)(timestamp>>8);block[10]=(uint8_t)(timestamp>>16);
    block[11]=0; /* 1 usage par session logique */
    if(!api->weave_security_random(block+12,2))goto done;
    uint16_t crc=crc16(block,14);block[14]=(uint8_t)crc;block[15]=(uint8_t)(crc>>8);
    if(!api->weave_security_aes_ecb(true,e->key,16,block,encrypted))goto done;
    size_t public_size=e->key_len-22u;
    modhex(out,e->key+22,public_size);modhex(out+public_size*2,encrypted,16);
    out[public_size*2+32]=0;ok=true;
done:
    fi_wipe(block,sizeof block);fi_wipe(encrypted,sizeof encrypted);return ok;
}
