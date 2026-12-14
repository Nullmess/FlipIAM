        case PinAgreement:
            j->reply_size=fi_fido_agreement(j->kdf.provider,j->key,j->reply);j->result=FI_OK;break;
        case PinRoute:{
            /* Lookup local seul après approbation physique ; handle unique, profil ouvert */
            FiEntry entry={0};char id[FI_ID];size_t count=0;bool found=false,ok=false;
            const FiFidoRequest* q=&j->request;const FiWeave* api=j->kdf.provider;
            if(job_live(j)&&q->count==1&&!fi_restore_pending(j->storage,j->profile.id)){
                if(q->command==FI_U2F_AUTH)ok=fi_u2f_find(j->storage,j->profile.id,j->key,q->application_hash,q->ids[0],&entry,id,&found,&count);
                else if(q->command==FI_FIDO_GET&&api&&api->weave_security_sha256){
                    uint8_t hash[32];
                    ok=api->weave_security_sha256((const uint8_t*)q->rp,strlen(q->rp),hash)&&fi_fido_find_id(j->storage,j->profile.id,j->key,hash,q->ids[0],1,&entry,id,&found,&count);
                    fi_wipe(hash,sizeof hash);
                }
            }
            j->route_match=ok&&found;j->result=FI_OK;
            fi_wipe(&entry,sizeof entry);fi_wipe(j->key,sizeof j->key);break;
        }
        case PinFido:
            if((j->request.pin_auth_size||j->request.command==FI_FIDO_CM)&&(!j->request.token_profile[0]||strcmp(j->profile.id,j->request.token_profile))){j->result=FI_CONFLICT;break;}
#ifdef FI_FIDO_EXCLUSIVE
            if(j->reuse_profile_pin)j->result=FI_OK;
            else
#endif
            {
                j->pin_attempted=true;
                j->result=fi_unlock_progress(j->storage,j->profile.id,j->pin,j->key,&j->failed,pin_progress,j,&j->kdf);
            }
            if(j->result==FI_OK&&job_live(j)){
                if(j->request.command==FI_FIDO_UV_TOKEN){
                    j->reply_size=fi_fido_uv_token(j->kdf.provider,&j->request,j->uv_token,j->reply);
                }else if(j->request.command==FI_FIDO_GET){
                    uint8_t rp[32];bool duplicate=false;const FiWeave* api=j->kdf.provider;
                    bool ok=api&&api->weave_security_sha256&&api->weave_security_sha256((const uint8_t*)j->request.rp,strlen(j->request.rp),rp)&&
                        !(j->request.allow_list&&!j->request.count)&&fi_fido_candidates(j->storage,j->profile.id,j->key,rp,(const uint8_t*)j->request.ids,j->request.count,j->candidates,&j->candidate_count,NULL,0,&duplicate);
                    fi_wipe(rp,sizeof rp);
                    if(!ok||!j->candidate_count){fi_wipe(j->reply,sizeof j->reply);j->reply[0]=ok?FI_CTAP_NO_CREDENTIALS:FI_CTAP_OTHER;j->reply_size=1;}
                    else if(j->candidate_count>1)break; /* Clé limitée gardée seulement pour choix local */
                    else {memcpy(j->request.ids[0],j->candidates[0].handle,32);j->request.count=1;j->request.allow_list=true;fi_wipe(j->reply,sizeof j->reply);}
                }
                if(j->request.command==FI_FIDO_CM)j->reply_size=fi_fido_cm_execute(j->storage,j->kdf.provider,j->profile.id,j->key,&j->request,&j->cancelled,j->reply,&j->cm_cursor);
                if(!j->reply_size){
#ifdef FI_FIDO_EXCLUSIVE
                    j->reply_size=(j->request.command>=FI_U2F_REGISTER?fi_u2f_execute_created:fi_fido_execute_created)(j->storage,j->kdf.provider,j->profile.id,j->key,&j->request,&j->cancelled,j->reply,j->entry_id);
#else
                    j->reply_size=(j->request.command>=FI_U2F_REGISTER?fi_u2f_execute:fi_fido_execute)(j->storage,j->kdf.provider,j->profile.id,j->key,&j->request,&j->cancelled,j->reply);
#endif
                }
            }
#ifdef FI_FIDO_EXCLUSIVE
            /* Garder clé d'enrôlement jusqu'à prise en charge du credential commit ou token UV 1 usage */
            if(j->result==FI_OK&&job_live(j)&&(j->entry_id[0]||(j->request.command==FI_FIDO_UV_TOKEN&&(j->request.permissions&1u)&&j->reply_size>1&&j->reply[0]==0)))break;
#endif
            fi_wipe(j->key,sizeof j->key);break;
        case PinFidoSign:
            if(job_live(j))j->reply_size=fi_fido_execute(j->storage,j->kdf.provider,j->profile.id,j->key,&j->request,&j->cancelled,j->reply);
            fi_wipe(j->key,sizeof j->key);break;
