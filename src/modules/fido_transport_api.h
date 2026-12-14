#pragma once
#include "../call.h"
#include "../app_state.h"
/* Callbacks synchrones dispatcher seul ; overlay FIDO épinglé pour lease et worker */
typedef struct {
    uint32_t (*milliseconds)(App*);
    void (*broker_end)(App*,uint8_t);
    bool (*external_job)(const App*);
    void (*pin_begin)(App*,PinOperation,int);
    uint32_t (*now)(void);
    uint32_t (*seconds_left)(App*,unsigned);
    int (*u2f_hint_profile)(App*,const FiFidoRequest*);
    int (*profile_index)(App*);
    void (*hide_value)(App*);
} FiFidoTransportHooks;
FI_SHORT_CALL void fi_fido_transport_poll(App*,const FiFidoTransportHooks*);
FI_SHORT_CALL void fi_modules_poll_fido(App*,const FiFidoTransportHooks*);
