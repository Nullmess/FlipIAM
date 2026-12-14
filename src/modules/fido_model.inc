        case FidoApprove:
            if(a->hid&&a->hid->pending&&a->hid->request.command==FI_FIDO_SELECT){snprintf(m->title,sizeof m->title,"FIDO selection");snprintf(m->note,sizeof m->note,"Select this device");break;}
#ifndef FI_FIDO_EXCLUSIVE
            if(a->card&&a->card->ccid.pending){
                snprintf(m->title,sizeof m->title,"%s",a->card->kind==FI_CHALLENGE?"HMAC request":a->card->ssh_only?"SSH signature":a->card->kind==FI_OPENPGP?"OpenPGP request":a->card->pki_only?"PKI signature":"PIV request");snprintf(m->note,sizeof m->note,"%s",a->card->kind==FI_CHALLENGE?"HMAC-SHA1":a->card->ssh_only?"Authenticate":a->card->kind==FI_OPENPGP?(a->card->role==FI_PGP_DEC?(a->card->slots[a->card->role].pgp->rsa_algorithm?"RSA decryption":"ECDH decryption"):a->card->role==FI_PGP_AUTH?"Authenticate":a->card->slots[a->card->role].pgp->ed25519?"Ed25519 signature":"Sign digest"):fi_piv_role_name(a->card->role));
                snprintf(m->line[0],35,"%.16s",a->card->slots[a->card->role].name);snprintf(m->line[1],35,"%.16s",a->card->slots[a->card->role].name+16);snprintf(m->line[2],35,"%.16s",a->profiles[a->broker_profile].name);
                if(a->card->kind==FI_CHALLENGE){
                    const FiChallenge* request=a->card->slots[0].challenge;uint8_t fingerprint[32];
                    if(request->size&&fi_hash(FI_SHA256,request->input,request->size,fingerprint))snprintf(m->line[3],35,"SHA:%02x%02x%02x%02x%02x%02x",fingerprint[0],fingerprint[1],fingerprint[2],fingerprint[3],fingerprint[4],fingerprint[5]);
                    fi_wipe(fingerprint,sizeof fingerprint);
                }else if(a->card->kind==FI_OPENPGP&&a->card->slots[a->card->role].pgp->ed25519){
                    const FiOpenPgp* request=a->card->slots[a->card->role].pgp;uint8_t fingerprint[32];
                    if(request->input_size&&fi_hash(FI_SHA256,request->input,request->input_size,fingerprint))snprintf(m->line[3],35,"%uB SHA:%02x%02x%02x%02x",(unsigned)request->input_size,fingerprint[0],fingerprint[1],fingerprint[2],fingerprint[3]);
                    fi_wipe(fingerprint,sizeof fingerprint);
                }
                break;
            }
#endif
            if(a->hid&&a->hid->pending&&(a->hid->request.command==FI_FIDO_CM||(a->hid->request.command==FI_FIDO_UV_TOKEN&&a->hid->request.permissions==FI_CM_PERMISSION))){
                const FiFidoRequest* q=&a->hid->request;
                snprintf(m->title,sizeof m->title,"FIDO management");
                snprintf(m->note,sizeof m->note,"%s",q->command==FI_FIDO_UV_TOKEN?"Authorize management":q->cm_sub==FI_CM_METADATA?"Count passkeys":q->cm_sub==FI_CM_DELETE?"Delete passkey":q->cm_sub==FI_CM_UPDATE?"Update account":q->cm_sub==FI_CM_RP_BEGIN||q->cm_sub==FI_CM_RP_NEXT?"List services":"List passkeys");
                if(q->count)for(unsigned i=0;i<32;i++)snprintf(m->line[i/8]+2*(i%8),3,"%02x",q->ids[0][i]);
                else if(q->rp[0]){size_t n=strlen(q->rp);for(size_t i=0;i<3&&i*16<n;i++)snprintf(m->line[i],35,"%.16s",q->rp+i*16);}
                else if(q->command==FI_FIDO_CM&&(q->cm_sub==FI_CM_CRED_BEGIN||q->cm_sub==FI_CM_CRED_NEXT)){
                    const uint8_t* hash=q->cm_sub==FI_CM_CRED_BEGIN?q->application_hash:q->cm_cursor.rp_hash;
                    for(unsigned i=0;i<32;i++)snprintf(m->line[i/8]+2*(i%8),3,"%02x",hash[i]);
                }
                break;
            }
            if(a->hid&&a->hid->pending&&a->hid->request.command>=FI_U2F_REGISTER){
                snprintf(m->title,sizeof m->title,"U2F app hash");
                snprintf(m->note,sizeof m->note,"%s",a->hid->request.command==FI_U2F_REGISTER?"Register (hash only)":"Sign in (hash only)");
                for(unsigned i=0;i<32;i++)snprintf(m->line[i/8]+2*(i%8),3,"%02x",a->hid->request.application_hash[i]);
                break;
            }
            snprintf(m->title,sizeof m->title,"%s",a->hid&&a->hid->pending&&!strncmp(a->hid->request.rp,"ssh:",4)?"SSH request":"FIDO2 request");
            if(a->hid&&a->hid->pending){
                snprintf(m->note,sizeof m->note,"%s",a->hid->request.command==FI_FIDO_UV_TOKEN?(a->hid->request.permissions==1?"Authorize registration":a->hid->request.permissions==2?"Authorize sign in":"Authorize both"):a->hid->request.command==FI_FIDO_MAKE?(a->hid->request.resident?"Register passkey":"Register credential"):a->hid->request.large_op==4?"Write large blob":a->hid->request.large_op==3?"Read large blob":"Sign in");
                size_t n=strlen(a->hid->request.rp);for(size_t i=0;i<3&&i*16<n;i++)snprintf(m->line[i],35,"%.16s",a->hid->request.rp+i*16);
            }break;
        case FidoProfiles:{
            snprintf(m->title,sizeof m->title,"Choose profile");
            unsigned start=a->broker_profile>=4?a->broker_profile-3:0;m->sel=a->broker_profile-start;
            for(size_t i=start;i<a->np&&m->count<4;i++)snprintf(m->line[m->count++],35,"%s",a->profiles[i].name);
            break;
        }
        case FidoAccounts:{
            if(!a->job)break;
            snprintf(m->title,sizeof m->title,"Choose account");
            unsigned start=a->broker_account>=4?a->broker_account-3:0;m->sel=a->broker_account-start;
            for(size_t i=start;i<a->job->candidate_count&&m->count<4;i++)snprintf(m->line[m->count++],35,"%s",a->job->candidates[i].label);
            break;
        }
        case FidoPin:
            snprintf(m->title,sizeof m->title,"%s",a->profiles[a->broker_profile].name);
            snprintf(m->note,sizeof m->note,"%s",a->card?(a->card->kind==FI_OPENPGP?"Authorize OpenPGP":"Authorize PIV"):"Authorize FIDO");m->pos=a->pos;
            for(unsigned i=0;i<6;i++)m->pin[i]=i==a->pos?a->pin[i]:'*';
            break;
