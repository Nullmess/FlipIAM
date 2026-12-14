#pragma once
#include "call.h"
#include "store.h"
/* Import local strict ; param inconnus refusés, pas ignorés */
FI_SHORT_CALL bool fi_oath_uri(const char* uri, FiEntry* entry);
FI_SHORT_CALL bool fi_hex_decode(const char* text, uint8_t* out, size_t capacity, size_t* size);
/* URI provisioning canonique (seed OATH privé) ; auth locale + effacer après usage */
#define FI_OATH_URI_MAX 320u
#define FI_OATH_URI_INPUT_MAX 383u
FI_SHORT_CALL bool fi_oath_uri_export(const FiEntry* entry,char* out,size_t capacity);

/* Garde horloge high-water volatile pour TOTP ; pas de RTC fiable entre redémarrages */
FI_SHORT_CALL bool fi_totp_window(uint32_t* high_water,uint32_t timestamp,uint32_t period,uint64_t* counter,uint32_t* remaining);

/* Correction device + offset par entrée s'additionnent ; garder RTC brut d'abord */
FI_SHORT_CALL bool fi_totp_corrected_window(uint32_t* high_water,uint32_t timestamp,int32_t correction,const FiEntry* entry,uint64_t* counter,uint32_t* remaining);
FI_SHORT_CALL bool fi_totp_entry_window(uint32_t* high_water,uint32_t timestamp,const FiEntry* entry,uint64_t* counter,uint32_t* remaining);
