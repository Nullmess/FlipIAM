void fi_piv_clear_input(FiPiv* p){p->chaining=false;p->chain_size=0;p->input_size=0;p->rsa_digest=0;p->rsa_le=0;fi_wipe(p->input,sizeof p->input);fi_wipe(p->chain,sizeof p->chain);}
void fi_piv_clear_response(FiPiv* p){p->offset=0;p->response_offset=0;p->response_size=0;fi_wipe(p->response,sizeof p->response);}
void fi_piv_reset(void* ctx){FiPiv* p=ctx;p->selected=false;fi_piv_clear_input(p);fi_piv_clear_response(p);}
const char* fi_piv_role_name(uint8_t role){static const char* names[]={"Card auth (9E)","Authentication (9A)","Signature (9C)","Key agreement (9D)"};return role<=FI_PIV_9D?names[role]:"Invalid slot";}
