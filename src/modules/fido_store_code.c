#include "../compact.h"
#define FI_STORE_IMPORTS
#include "store_private.h"
#include <furi_hal.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#ifdef FI_RUNTIME_SCOPE
#include "../runtime/scope.h"
#endif
#include "fido_store_impl.inc"

#include "native_fido.inc"

#include "fido_lookup.inc"
