#include "fido_transport_api.h"
static const FiFidoTransportHooks* hooks;
#define milliseconds (hooks->milliseconds)
#define broker_end (hooks->broker_end)
#define external_job (hooks->external_job)
#define pin_begin (hooks->pin_begin)
#define now (hooks->now)
#define seconds_left (hooks->seconds_left)
#define u2f_hint_profile (hooks->u2f_hint_profile)
#define profile_index (hooks->profile_index)
#define hide_value (hooks->hide_value)
#include "fido_transport.inc"
void fi_fido_transport_poll(App* a,const FiFidoTransportHooks* h){hooks=h;hid_poll(a);hooks=NULL;}
