#pragma once
#include "../call.h"
#include "../app_state.h"
FI_SHORT_CALL void fi_card_route_reset(void*);
FI_SHORT_CALL FiCardAction fi_card_route_apdu(void*,const uint8_t*,size_t,uint8_t*,size_t*);
FI_SHORT_CALL void fi_modules_card_reset(void*);
FI_SHORT_CALL FiCardAction fi_modules_card_apdu(void*,const uint8_t*,size_t,uint8_t*,size_t*);
