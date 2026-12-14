#pragma once
#include "../app_state.h"
#define FI_RUNTIME_PATH "/ext/apps_assets/flipiam/runtime/flipiam.fap"
#define FI_MAIN_PATH "/ext/apps/USB/flipiam.fap"
#define FI_RUNTIME_MAGIC "FI-RUNTIME-SHA01"
FI_SHORT_CALL bool fi_runtime_handoff(App* a,const char* mode);

#define FI_CARD_RUNTIME_PATH "/ext/apps_assets/flipiam/runtime/cards.fap"
#define FI_CARD_RUNTIME_MAGIC "FI-CARD-RUN-SH01"
FI_SHORT_CALL bool fi_card_runtime_handoff(App* a,bool multi,bool ssh_only);
