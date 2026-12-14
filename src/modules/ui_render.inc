static const char* fido_actions[]={"Use key","Rename entry","Delete entry","Back"};
static const char* actions[]={"Rename entry","Delete entry","Back"};
static const char* secret_actions[]={"Rename entry","Edit value","Delete entry","Back"};
static const char* piv_actions[]={"Start CCID listener","Export CSR","Import certificate","Export certificate","Delete certificate","Delete key","Profile CCID","Back"};
static const char* piv_derive_actions[]={"Start CCID listener","Export public key","Import certificate","Export certificate","Delete certificate","Delete key","Profile CCID","Back"};
static const char* piv_derive_stop_actions[]={"Stop CCID listener","Export public key","Import certificate","Export certificate","Delete certificate","Delete key","Back"};
static const char* piv_stop_actions[]={"Stop CCID listener","Export CSR","Import certificate","Export certificate","Delete certificate","Delete key","Back"};
static const char* pgp_actions[]={"Start CCID listener","Delete key","Profile CCID","Back"};
static const char* pgp_auth_actions[]={"Start CCID listener","Delete key","Profile CCID","SSH keys CCID","Back"};
static const char* pgp_stop_actions[]={"Stop CCID listener","Delete key","Back"};
static const char* challenge_actions[]={"Start CCID listener","Rename entry","Delete entry","Back"};
static const char* challenge_stop_actions[]={"Stop CCID listener","Rename entry","Delete entry","Back"};
static const char* pki_actions[]={"Export CSR","Import certificate","Export certificate","Delete certificate","Delete key","Back"};
static const char* pki_usb_actions[]={"Export CSR","Import certificate","Export certificate","Delete certificate","Delete key","Start signing CCID","Back"};
static const char* pki_usb_stop[]={"Stop signing CCID","Back"};
static const char* typing_actions[]={"Rename entry","Delete entry","Type via USB","Back"};
static const char* typing_secret_actions[]={"Rename entry","Edit value","Delete entry","Type via USB","Back"};
static const char* vault_test_actions[]={"Rename entry","Edit value","Delete entry","Move to Weave Vault","Back"};
static const char* typing_vault_test_actions[]={"Rename entry","Edit value","Delete entry","Type via USB","Move to Weave Vault","Back"};
static const char* vault_native_actions[]={"Rename entry","Edit value","Delete entry","Disable Weave Vault","Back"};
static const char* typing_vault_native_actions[]={"Rename entry","Edit value","Delete entry","Type via USB","Disable Weave Vault","Back"};
static const char* restore_modes[]={"Merge credentials","Replace credentials"};
static const char* restore_native_modes[]={"Merge to Weave Vault","Replace to Weave Vault"};
static const char* settings[]= {
    "Rename profile","Change PIN","Auto-lock","Delete profile","Firmware info","Export backup","Restore backup","Lock profile","Check Weave keys","Receive backup USB","Receive backup BLE","Receive cert USB","Receive cert BLE","Export identity list","Discard staged cert","UTC reference","TOTP clock test"
};
static const char* algs[]= {
    "SHA1","SHA256","SHA512"
};
static const char* kinds[]= {
    "TOTP","HOTP","Import URI","Import QR file","Import via USB","Import via BLE"
};
static const char* kinds_ble_only[]={"TOTP","HOTP","Import URI","Import QR file","Import via BLE"};
static const char* digits_opts[]= {
    "6 digits","7 digits","8 digits"
};
static const char* times[]= {
    "30 seconds","1 minute","5 minutes","15 minutes","Never"
};
static const char* piv_kinds[]={"Card auth (9E)","Authentication (9A)","Signature (9C)","Key agreement (9D)"};
static const char* pgp_kinds[]={"Signing","Authentication","Decryption (ECDH)"};
static const char* otp_kinds[]={"Static password","HMAC-SHA1","Yubico OTP"};
_Static_assert(sizeof settings/sizeof *settings==FI_SETTINGS_COUNT,"settings count");
static void render_cold(App* a,Model* m){
    switch(a->screen){
        case Settings:snprintf(m->title,sizeof m->title,"Settings");
        list_model(m,settings,sizeof settings/sizeof *settings,a->selection);
        break;
        case Backups: {
            snprintf(m->title,sizeof m->title,"Select backup");
            unsigned start=a->selection>=4?a->selection-3:0;
            m->sel=a->selection-start;
            for(size_t i=start;i<a->nb&&m->count<4;i++)snprintf(m->line[m->count++],35,"%.16s",a->backups[i]);
            break;
        }
        case RestoreMode:
            snprintf(m->title,sizeof m->title,"Restore mode");list_model(m,fi_weave_vault_available(&a->weave)?restore_native_modes:restore_modes,2,a->selection);break;
        case RestoreConfirm:
            snprintf(m->title,sizeof m->title,"Replace credentials");
            snprintf(m->note,sizeof m->note,"Replace local data?\nNative + keys retained");break;
        case AutoLock:snprintf(m->title,sizeof m->title,"Auto-lock");
        list_model(m,times,5,a->selection);
        break;
        case AddKind:snprintf(m->title,sizeof m->title,"Add %s",a->category==3?"PIV":a->category==4?"OpenPGP":a->category==2?"OTP":"OATH");
        list_model(m,a->category==3?piv_kinds:a->category==4?pgp_kinds:a->category==2?otp_kinds:(!provision_cdc_available(a)&&provision_ble_available(a)?kinds_ble_only:kinds),a->category==1?4u+provision_cdc_available(a)+provision_ble_available(a):a->category==3?(a->weave.weave_security_ecdh?4:3):((a->category==4&&!a->weave.weave_security_ecdh)||(a->category==2&&!fi_yubico_available(&a->weave))?2:3),a->selection);
        break;
        case OathSetup:{
            char algorithm[24],digits[24],moving[35];
            snprintf(m->title,sizeof m->title,"%s",a->entry.kind==FI_HOTP?"New HOTP / SHA1":"New TOTP");
            snprintf(digits,sizeof digits,"Digits: %u",(unsigned)a->entry.digits);
            if(a->entry.kind==FI_TOTP){
                unsigned alg=a->entry.alg;
                snprintf(algorithm,sizeof algorithm,"Algorithm: %s",alg>=FI_SHA1&&alg<=FI_SHA512?algs[alg-1]:"Invalid");
                snprintf(moving,sizeof moving,"Period: %lu s",(unsigned long)a->entry.period);
                const char* options[]={algorithm,digits,moving,"Date & time","Save"};list_model(m,options,5,a->selection);
            }else{
                snprintf(moving,sizeof moving,"Counter: %llu",(unsigned long long)a->entry.counter);
                const char* options[]={digits,moving,"Save"};list_model(m,options,3,a->selection);
            }
            if(a->selection<(a->entry.kind==FI_TOTP?4u:2u)&&m->sel<m->count)snprintf(m->right[m->sel],10,"< >");
            break;
        }
        case OtpAlgorithm:case Algorithm:snprintf(m->title,sizeof m->title,"Algorithm");
        if(a->entry.kind==FI_OPENPGP){const char* pgp_algs[4]={"P-256"};unsigned count=1;if(a->entry.alg!=FI_PGP_DEC&&fi_pgp_ed_available(&a->weave))pgp_algs[count++]="Ed25519";if(a->entry.alg==FI_PGP_DEC?fi_piv_rsa_decrypt_available(&a->weave):fi_pki_rsa_available(&a->weave)){pgp_algs[count++]="RSA-2048";pgp_algs[count++]="RSA-3072";}list_model(m,pgp_algs,count,a->selection);}
        else if(a->entry.kind==FI_PKI||a->entry.kind==FI_PIV){static const char* pki_algs[]={"P-256","RSA-2048","RSA-3072"};list_model(m,pki_algs,3,a->selection);}
        else list_model(m,algs,3,a->selection);
        break;
        case OtpDigits:case Digits:snprintf(m->title,sizeof m->title,"Digits");
        list_model(m,digits_opts,3,a->selection);
        break;
        case EntryMenu:snprintf(m->title,sizeof m->title,"Options");
        if(fi_fido_kind(&a->entry))list_model(m,fido_actions,4,a->selection);
        else if(a->entry.kind==FI_PIV){bool derive=fi_keystore_ref(&a->entry)&&a->entry.alg==FI_PIV_9D;list_model(m,derive?(a->card?piv_derive_stop_actions:piv_derive_actions):(a->card?piv_stop_actions:piv_actions),a->card?7:8,a->selection);}
        else if(a->entry.kind==FI_OPENPGP)list_model(m,a->card?pgp_stop_actions:a->entry.alg==FI_PGP_AUTH?pgp_auth_actions:pgp_actions,a->card?3:a->entry.alg==FI_PGP_AUTH?5:4,a->selection);
        else if(a->entry.kind==FI_CHALLENGE&&challenge_available(a))list_model(m,a->card?challenge_stop_actions:challenge_actions,4,a->selection);
        else if(a->entry.kind==FI_PKI){if(a->card)list_model(m,pki_usb_stop,2,a->selection);else if(piv_available(a))list_model(m,pki_usb_actions,7,a->selection);else list_model(m,pki_actions,6,a->selection);}
        else if(vault_test_available(a))list_model(m,vault_active(a)?(typing_available(a)?typing_vault_native_actions:vault_native_actions):(typing_available(a)?typing_vault_test_actions:vault_test_actions),typing_available(a)?6:5,a->selection);
        else if(oath_kind(a->entry.kind)){
            const char* options[8]={"Rename entry","Delete entry","Code length"};unsigned count=3;
            if(a->entry.kind==FI_TOTP){options[count++]="Algorithm";options[count++]="Period (seconds)";options[count++]="Date & time";}
            if(typing_available(a))options[count++]="Type code via USB";
            options[count++]="Back";list_model(m,options,count,a->selection);
        }
        else if(typing_available(a))list_model(m,secret_kind(a->entry.kind)?typing_secret_actions:typing_actions,secret_kind(a->entry.kind)?5:4,a->selection);
        else list_model(m,secret_kind(a->entry.kind)?secret_actions:actions,secret_kind(a->entry.kind)?4:3,a->selection);
        break;
        default:break;
    }
}
