#pragma once
#include "call.h"
#include "store.h"
#include "backends/weave/backend.h"
#define FI_YUBICO_OUTPUT 65u
/* Clé AES-128 (16), ID privé (6), ID public (1..16 o) ; pas de wrap compteur */
FI_SHORT_CALL bool fi_yubico_available(const FiWeave* api);
FI_SHORT_CALL bool fi_yubico_generate(Storage* s,const FiWeave* api,const char* profile,char id[FI_ID],const uint8_t master[32],FiEntry* entry,uint32_t timestamp,char output[FI_YUBICO_OUTPUT]);
