/* L'image FIDO exclusive lie seulement le core stockage atteignable */
#define FI_STORE_CORE
#define FI_FIDO_EXCLUSIVE
#define FI_RUNTIME_SCOPE
#include "../compact.h"
#undef FI_CODE_SECTION
#define FI_CODE_SECTION(name) FI_SHORT_CALL
#include "../store.c"
