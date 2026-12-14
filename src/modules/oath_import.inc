/* Import OATH strict partagé ; pas de copie résidente ds le FAP cible */
static int hex(unsigned char c) {
    if(c>='0'&&c<='9')return c-'0';
    if(c>='a'&&c<='f')return c-'a'+10;
    if(c>='A'&&c<='F')return c-'A'+10;
    return -1;
}
#if defined(FI_IMPORT_WITH_HEX)
FI_IMPORT_LINKAGE bool FI_IMPORT_HEX(const char* text,uint8_t* out,size_t capacity,size_t* size) {
    *size=0;
    size_t n=0;
    int high=-1;
    for(;*text;text++) {
        if(*text==' ')continue;
        int v=hex((unsigned char)*text);
        if(v<0)goto fail;
        if(high<0)high=v;
        else {if(n==capacity)goto fail;out[n++]=(uint8_t)(high*16+v);high=-1;}
    }
    if(high>=0||!n)goto fail;
    *size=n;
    return true;
fail:fi_wipe(out,capacity);return false;
}
#endif
static bool decode(const char* begin,const char* end,char* out,size_t cap) {
    size_t n=0;
    while(begin<end) {
        unsigned char c=(unsigned char)*begin++;
        if(c=='%') {
            if(end-begin<2)return false;
            int a=hex((unsigned char)begin[0]),b=hex((unsigned char)begin[1]);
            if(a<0||b<0)return false;
            c=(unsigned char)(16*a+b);begin+=2;
        }
        if(c<32||c>126||n+1>=cap)return false;
        out[n++]=(char)c;
    }
    out[n]=0;
    return n!=0;
}
static bool number(const char* s,uint64_t max,uint64_t* value) {
    uint64_t n=0;
    if(!*s)return false;
    for(;*s;s++) {
        if(*s<'0'||*s>'9')return false;
        unsigned d=(unsigned)(*s-'0');
        if(d>max||n>(max-d)/10)return false;
        n=n*10+d;
    }
    *value=n;return true;
}
FI_IMPORT_LINKAGE bool FI_IMPORT_URI(const char* uri,FiEntry* entry) {
    FiEntry e={0};
    char value[161]={0};
    char key[16]={0};
    char issuer[161]={0};
    unsigned seen=0;
    bool ok=false;
    if(!entry)return false;
    if(!uri||strlen(uri)>FI_OATH_URI_INPUT_MAX)goto end;
    for(const unsigned char* p=(const unsigned char*)uri;*p;p++)if(*p<32||*p>126)goto end;
    if(!strncmp(uri,"otpauth://totp/",15)){e.kind=FI_TOTP;uri+=15;}
    else if(!strncmp(uri,"otpauth://hotp/",15)){e.kind=FI_HOTP;uri+=15;}
    else goto end;
    e.alg=FI_SHA1;e.digits=6;e.period=30;
    const char* query=strchr(uri,'?');
    if(!query||strchr(uri,'#')||!decode(uri,query,e.name,sizeof e.name))goto end;
    bool nonspace=false;for(const char* p=e.name;*p;p++)if(*p!=' ')nonspace=true;
    if(!nonspace)goto end;
    for(const char* p=query+1;*p;) {
        const char* next=strchr(p,'&');
        if(!next)next=p+strlen(p);
        const char* eq=memchr(p,'=',(size_t)(next-p));
        if(!eq||!decode(p,eq,key,sizeof key)||!decode(eq+1,next,value,sizeof value))goto end;
        unsigned flag;uint64_t n;
        if(!strcmp(key,"secret")) {
            flag=1;size_t len=0;
            if(!FI_IMPORT_BASE32(value,e.key,sizeof e.key,&len))goto end;
            e.key_len=(uint8_t)len;
        } else if(!strcmp(key,"algorithm")) {
            flag=2;
            if(!strcmp(value,"SHA1"))e.alg=FI_SHA1;
            else if(!strcmp(value,"SHA256"))e.alg=FI_SHA256;
            else if(!strcmp(value,"SHA512"))e.alg=FI_SHA512;
            else goto end;
        } else if(!strcmp(key,"digits")) {
            flag=4;if(!number(value,8,&n)||n<6)goto end;e.digits=(uint8_t)n;
        } else if(!strcmp(key,"period")) {
            flag=8;if(e.kind!=FI_TOTP||!number(value,86400,&n)||!n)goto end;e.period=(uint32_t)n;
        } else if(!strcmp(key,"counter")) {
            flag=16;if(e.kind!=FI_HOTP||!number(value,UINT64_MAX-1,&n))goto end;e.counter=n;
        } else if(!strcmp(key,"issuer")){flag=32;memcpy(issuer,value,strlen(value)+1);}
        else goto end;
        if(seen&flag)goto end;
        seen|=flag;
        if(*next&&!next[1])goto end;
        p=*next?next+1:next;
        fi_wipe(value,sizeof value);
    }
    if(!(seen&1)||(e.kind==FI_HOTP&&(!(seen&16)||e.alg!=FI_SHA1)))goto end;
    /* Préfixe + issuer conflictuels = rejet ; dépassement rejeté, pas tronqué */
    if(seen&32){
        const char* colon=strchr(e.name,':');
        bool meaningful=false;for(const char* p=issuer;*p;p++)if(*p!=' ')meaningful=true;
        if(!meaningful||strchr(issuer,':'))goto end;
        if(colon){size_t prefix=(size_t)(colon-e.name);if(!prefix||strlen(issuer)!=prefix||memcmp(e.name,issuer,prefix))goto end;}
        else {
            size_t prefix=strlen(issuer),label=strlen(e.name);
            if(prefix+1+label>=sizeof e.name)goto end;
            memmove(e.name+prefix+1,e.name,label+1);
            memcpy(e.name,issuer,prefix);e.name[prefix]=':';
        }
    }
    *entry=e;ok=true;
end:
    fi_wipe(&e,sizeof e);fi_wipe(value,sizeof value);fi_wipe(key,sizeof key);fi_wipe(issuer,sizeof issuer);
    if(!ok)fi_wipe(entry,sizeof *entry);
    return ok;
}

