void fi_openpgp_clear_response(FiOpenPgp* p){p->response_size=p->response_offset=0;fi_wipe(p->response,sizeof p->response);}
void fi_openpgp_clear_input(FiOpenPgp* p){p->chaining=false;p->input_size=0;p->rsa_digest=p->rsa_le=0;fi_wipe(p->input,sizeof p->input);}
void fi_openpgp_reset(void* ctx){FiOpenPgp* p=ctx;p->selected=false;fi_openpgp_clear_input(p);fi_openpgp_clear_response(p);}
