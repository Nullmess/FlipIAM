#include "../compact.h"
#define FI_STORE_IMPORTS
#include "store_private.h"
#include <furi_hal.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include "backup_legacy.inc"
#include "backup_snapshot.inc"
#include "backup_impl.inc"

#include "native_maintenance.inc"
