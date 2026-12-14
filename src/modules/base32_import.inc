/* Parser strict partagé, compilé seulement par ses appelants */
FI_IMPORT_LINKAGE bool FI_IMPORT_BASE32(const char* text,uint8_t* out,size_t cap,size_t* len) {
    uint32_t acc=0;
    unsigned bits=0;
    size_t n=0,chars=0,pads=0;
    bool end=false;
    for(;*text;text++) {
        unsigned c=(unsigned char)*text;
        if(c==' '||c=='-')continue;
        if(c=='=') {
            end=true;
            pads++;
            continue;
        }
        if(end)goto bad;
        if(c>='a'&&c<='z')c-=32;
        if(c>='A'&&c<='Z')c-='A';
        else if(c>='2'&&c<='7')c=c-'2'+26;
        else goto bad;
        chars++;
        acc=(acc<<5)|c;
        bits+=5;
        if(bits>=8) {
            bits-=8;
            if(n>=cap)goto bad;
            out[n++]=(uint8_t)(acc>>bits);
            acc&=(1u<<bits)-1;
        }
    }
    if(!n||acc||chars%8==1||chars%8==3||chars%8==6||(pads&&((chars+pads)%8||pads!=(8-chars%8)%8)))goto bad;
    *len=n;
    return true;
    bad:fi_wipe(out,cap);
    *len=0;
    return false;
}
