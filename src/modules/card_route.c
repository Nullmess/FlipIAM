#include "card_route_api.h"
static FI_CODE_SECTION(".fi_transport") bool card_has_slot(const CardListener* c,unsigned role) {
    return role<4&&(c->kind==FI_CHALLENGE?c->slots[role].challenge!=NULL:c->kind==FI_OPENPGP?c->slots[role].pgp!=NULL:c->slots[role].piv!=NULL);
}
#define FI_CARD_ROUTE_ONLY
#include "card_route.inc"
void fi_card_route_reset(void* c){card_reset(c);}
FiCardAction fi_card_route_apdu(void* c,const uint8_t* a,size_t n,uint8_t* out,size_t* size){return card_apdu(c,a,n,out,size);}
