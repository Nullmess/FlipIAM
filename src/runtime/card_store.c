#define FI_STORE_CORE
#define FI_FIDO_EXCLUSIVE /* Récup = rôle du FAP management */
#include "../compact.h"
#undef FI_CODE_SECTION
#define FI_CODE_SECTION(name) FI_SHORT_CALL
#include "../store.c"
