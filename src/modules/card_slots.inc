static FI_CODE_SECTION(".fi_transport") bool card_has_slot(const CardListener* c,unsigned role) {
    return role<4&&(c->kind==FI_CHALLENGE?c->slots[role].challenge!=NULL:c->kind==FI_OPENPGP?c->slots[role].pgp!=NULL:c->slots[role].piv!=NULL);
}
static FI_CODE_SECTION(".fi_transport") uint8_t* card_digest(CardListener* c) {return c->kind==FI_CHALLENGE?c->slots[c->role].challenge->input:c->kind==FI_OPENPGP?c->slots[c->role].pgp->input:c->slots[c->role].piv->input;}
static FI_CODE_SECTION(".fi_transport") size_t card_input_size(const CardListener* c) {return c->kind==FI_OPENPGP?FI_PGP_MESSAGE_MAX:c->kind==FI_PIV?FI_RSA_MAX:65u;}
static FI_CODE_SECTION(".fi_transport") void card_clear_request(CardListener* c) {
    fi_wipe(card_digest(c),card_input_size(c));
    if(c->kind==FI_CHALLENGE)c->slots[c->role].challenge->size=0;
    if(c->kind==FI_OPENPGP)fi_openpgp_clear_input(c->slots[c->role].pgp);
    if(c->kind==FI_PIV)fi_piv_clear_input(c->slots[c->role].piv);
}