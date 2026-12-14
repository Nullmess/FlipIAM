#include "../../compact.h"
#include "backend.h"
#include <loader/firmware_api/firmware_api.h>
#include <toolbox/version.h>

static uintptr_t firmware_resolve(void* ctx,FiWeaveSymbol symbol) {
    const ElfApiInterface* api=ctx;
    /* Même hash GNU de symbole que le resolver ELF Flipper officiel */
    #if defined(__arm__) || defined(FI_WEAVE_HASH_IMPORTS)
    uint32_t hash=symbol;
#else
    uint32_t hash=5381u;
    for(;*symbol;symbol++) hash=hash*33u+(uint8_t)*symbol;
#endif
    Elf32_Addr address=0;
    if(!api || !api->resolver_callback || !api->resolver_callback(api,hash,&address)) return 0;
    return (uintptr_t)address;
}
void fi_weave_init(FiWeave* api) {
    fi_weave_probe(api,version_get_firmware_origin(NULL),version_get_version(NULL),
                   firmware_resolve,(void*)firmware_api_interface);
}
