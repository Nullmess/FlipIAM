static FI_CODE_SECTION(".fi_transport") void card_reset(void* ctx) {
    CardListener* c=ctx;
    for(unsigned i=0;i<4;i++)if(card_has_slot(c,i)){
        #ifndef FI_CARD_ROUTE_ONLY
        if(c->kind==FI_CHALLENGE)fi_challenge_reset(c->slots[i].challenge);else
#endif
        if(c->kind==FI_OPENPGP)fi_openpgp_reset(c->slots[i].pgp);else fi_piv_reset(c->slots[i].piv);
    }
    c->role=c->primary;c->private_response=false;c->ssh_app_selected=c->ssh_key_selected=false;
}
static FI_CODE_SECTION(".fi_transport") FiCardAction card_one(CardListener* c,unsigned role,const uint8_t* apdu,size_t n,uint8_t* out,size_t* size) {
    return c->kind==FI_OPENPGP?fi_openpgp_apdu(c->slots[role].pgp,apdu,n,out,size):fi_piv_apdu(c->slots[role].piv,apdu,n,out,size);
}
/* Transport SSH FlipIAM sur CCID ; pas de rôles signature/déchiffrement exposés */
static const uint8_t ssh_aid[]={0xf0,0x46,0x49,0x41,0x4d,0x53,0x53,0x48,0x01};
static FI_CODE_SECTION(".fi_transport") FiCardAction ssh_card_status(uint8_t* out,size_t* size,uint16_t sw) {out[0]=(uint8_t)(sw>>8);out[1]=(uint8_t)sw;*size=2;return FiCardReply;}
static FI_CODE_SECTION(".fi_transport") void ssh_clear_slots(CardListener* c) {
    for(unsigned i=0;i<4;i++)if(card_has_slot(c,i))fi_openpgp_reset(c->slots[i].pgp);
    c->ssh_key_selected=false;
}
static FI_CODE_SECTION(".fi_transport") FiCardAction ssh_card_apdu(CardListener* c,const uint8_t* a,size_t n,uint8_t* out,size_t* size) {
    if(n>=2&&a[1]==0xa4){
        card_reset(c);
        if(n!=5+sizeof ssh_aid||a[0]!=0||a[2]!=4||a[3]!=0x0c||a[4]!=sizeof ssh_aid||memcmp(a+5,ssh_aid,sizeof ssh_aid))return ssh_card_status(out,size,0x6a82);
        c->ssh_app_selected=true;return ssh_card_status(out,size,0x9000);
    }
    if(!c->ssh_app_selected)return ssh_card_status(out,size,0x6985);
    if(n==5&&a[0]==0x80&&a[1]==0x10&&!a[2]&&!a[3]&&!a[4]){
        ssh_clear_slots(c);unsigned count=0;while(card_has_slot(c,count))count++;
        out[0]=(uint8_t)count;out[1]=0x90;out[2]=0;*size=3;return FiCardReply;
    }
    if(n==4&&a[0]==0x80&&a[1]==0x11){
        ssh_clear_slots(c);
        if(a[3]||!card_has_slot(c,a[2]))return ssh_card_status(out,size,0x6a88);
        c->role=a[2];c->ssh_key_selected=true;c->slots[c->role].pgp->selected=true;return ssh_card_status(out,size,0x9000);
    }
    if(!c->ssh_key_selected)return ssh_card_status(out,size,0x6985);
    /* Seulement metadata auth, clé publique, signature et chunks de réponse */
    bool allowed=n>=4&&((a[0]==0&&a[1]==0xca&&a[2]==0&&a[3]==0xc3)||
        (a[0]==0&&a[1]==0x47&&n>=7&&a[5]==0xa4)||
        ((a[0]==0||a[0]==0x10)&&a[1]==0x88&&!a[2]&&!a[3])||
        (a[0]==0&&a[1]==0xc0&&!a[2]&&!a[3]));
    if(!allowed){ssh_clear_slots(c);return ssh_card_status(out,size,0x6d00);}
    return fi_openpgp_apdu(c->slots[c->role].pgp,a,n,out,size);
}
static FI_CODE_SECTION(".fi_transport") FiCardAction card_apdu(void* ctx,const uint8_t* apdu,size_t n,uint8_t* out,size_t* size) {
    CardListener* c=ctx;unsigned role=c->primary;
    if(c->ssh_only)return ssh_card_apdu(c,apdu,n,out,size);
#ifndef FI_CARD_ROUTE_ONLY
    if(c->kind==FI_CHALLENGE)return fi_challenge_apdu(c->slots[role].challenge,apdu,n,out,size);
#endif
    if(n<4){
        if(c->kind==FI_OPENPGP)for(unsigned i=0;i<4;i++)if(card_has_slot(c,i)){fi_openpgp_clear_input(c->slots[i].pgp);fi_openpgp_clear_response(c->slots[i].pgp);}
        if(c->kind==FI_PIV)for(unsigned i=0;i<4;i++)if(card_has_slot(c,i)){fi_piv_clear_input(c->slots[i].piv);fi_piv_clear_response(c->slots[i].piv); }
        return card_one(c,role,apdu,n,out,size);
    }
    if(apdu[1]==0xa4){
        card_reset(c);
        FiCardAction result=card_one(c,role,apdu,n,out,size);
        if(result==FiCardReply&&*size>=2&&out[*size-2]==0x90&&out[*size-1]==0){
            for(unsigned i=0;i<4;i++)if(card_has_slot(c,i)){
                if(c->kind==FI_OPENPGP)c->slots[i].pgp->selected=true;else c->slots[i].piv->selected=true;
            }
        }
        return result;
    }
    if(c->kind==FI_PIV){
        if(apdu[1]==0xc0)role=c->role;
        else {
            for(unsigned i=0;i<4;i++)if(card_has_slot(c,i))fi_piv_clear_response(c->slots[i].piv);
            if(apdu[1]==0x87){
                static const uint8_t refs[]={0x9e,0x9a,0x9c,0x9d};
                for(role=0;role<4&&refs[role]!=apdu[3];role++){}
            }else if(apdu[1]==0xcb&&n>=10&&apdu[4]==5&&!memcmp(apdu+5,"\x5c\x03\x5f\xc1",4)){
                static const uint8_t refs[]={1,5,10,11};
                for(role=0;role<4&&refs[role]!=apdu[9];role++){}
            }
        }
    }else{
        if(apdu[1]==0xc0)role=c->role;
        else if(apdu[1]==0x88)role=FI_PGP_AUTH;
        else if(apdu[1]==0x2a)role=apdu[2]==0x80&&apdu[3]==0x86?FI_PGP_DEC:FI_PGP_SIGN;
        else if(apdu[1]==0xca&&apdu[2]==0){
            if(apdu[3]==0xc1)role=FI_PGP_SIGN;
            else if(apdu[3]==0xc2)role=FI_PGP_DEC;
            else if(apdu[3]==0xc3)role=FI_PGP_AUTH;
        }else if(apdu[1]==0x47&&n>=7){
            if(apdu[5]==0xb6)role=FI_PGP_SIGN;
            else if(apdu[5]==0xb8)role=FI_PGP_DEC;
            else if(apdu[5]==0xa4)role=FI_PGP_AUTH;
        }
    }
    if(c->kind==FI_OPENPGP)for(unsigned i=0;i<4;i++)if(i!=role&&card_has_slot(c,i)){fi_openpgp_clear_input(c->slots[i].pgp);fi_openpgp_clear_response(c->slots[i].pgp);}
    if(c->kind==FI_PIV)for(unsigned i=0;i<4;i++)if(i!=role&&card_has_slot(c,i)){fi_piv_clear_input(c->slots[i].piv);fi_piv_clear_response(c->slots[i].piv);}
    if(!card_has_slot(c,role)){out[0]=0x6a;out[1]=apdu[1]==0x87?0x86:(c->kind==FI_PIV&&apdu[1]==0xcb)?0x82:0x88;*size=2;return FiCardReply;}
    c->role=(uint8_t)role;
    return card_one(c,role,apdu,n,out,size);
}
