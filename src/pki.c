#include "compact.h"
#include "pki.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __arm__
#include <furi_hal.h>
#else
#include <time.h>
#endif
/* Période FIE1 inutilisée pour OpenPGP ; garder zéro si date legacy inconnue */
static uint32_t pgp_creation_time(void){
#ifdef __arm__
    uint32_t now=furi_hal_rtc_get_timestamp();
#else
    time_t t=time(NULL);uint32_t now=(t>=0&&(uint64_t)t<=UINT32_MAX)?(uint32_t)t:0;
#endif
    return now>=1577836800u?now:0;
}
/* Writer DER borné ; longueurs canoniques ; ni parser ASN.1 ni CA embarqués */
typedef struct {uint8_t* data;size_t size,cap;bool ok;} Der;
static void append(Der* d,const void* data,size_t n){if(!d->ok||n>d->cap-d->size){d->ok=false;return;}memcpy(d->data+d->size,data,n);d->size+=n;}
static void byte(Der* d,uint8_t b){append(d,&b,1);}
static void tlv(Der* d,uint8_t tag,const void* data,size_t n){
    byte(d,tag);if(n<128)byte(d,(uint8_t)n);else if(n<=255){byte(d,0x81);byte(d,(uint8_t)n);}else if(n<=65535){byte(d,0x82);byte(d,(uint8_t)(n>>8));byte(d,(uint8_t)n);}else {d->ok=false;return;}
    if(n)append(d,data,n);
}
static void integer(Der* d,const uint8_t* p,size_t n){
    while(n>1&&!*p){p++;n--;}
    uint8_t v[FI_RSA_MAX+1];if(!n||n>FI_RSA_MAX){d->ok=false;return;}
    size_t pad=(*p&0x80)?1:0;if(pad)v[0]=0;memcpy(v+pad,p,n);tlv(d,2,v,n+pad);fi_wipe(v,sizeof v);
}
#include "modules/pki_common.inc"

static bool name_valid(const char* name,size_t* n){*n=0;while(*n<FI_NAME&&name[*n]){unsigned c=(unsigned char)name[*n];if(c<32||c>126)return false;(*n)++;}return *n>0&&*n<FI_NAME;}

bool fi_pgp_ed_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t role,char id[FI_ID]){
    size_t n;id[0]=0;if(role>FI_PGP_AUTH||!fi_pgp_ed_available(api)||!name_valid(name,&n))return false;
    if(api->keystore)return fi_keystore_create_algorithm(s,api,profile,master,name,FI_OPENPGP,role,FI_PGP_ED25519,pgp_creation_time(),id);
    FiEntry e={.kind=FI_OPENPGP,.key_len=64,.alg=role,.reserved={FI_PGP_ED25519},.period=pgp_creation_time()};uint8_t check[32];memcpy(e.name,name,n);
    bool ok=api->weave_security_ed25519_generate(e.key,32,e.key+32,32)&&api->weave_security_ed25519_public(e.key,32,check,32)&&fi_equal(check,e.key+32,32)&&fi_entry_write(s,profile,id,master,&e);
    fi_wipe(&e,sizeof e);fi_wipe(check,sizeof check);if(!ok)id[0]=0;return ok;
}
bool fi_pki_create_role(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,char id[FI_ID]){
    size_t n;id[0]=0;if((kind!=FI_PKI&&kind!=FI_PIV&&kind!=FI_OPENPGP)||!fi_pki_available(api)||!name_valid(name,&n))return false;
    if((kind==FI_PKI&&role)||(kind==FI_OPENPGP&&(role>FI_PGP_DEC||(role==FI_PGP_DEC&&!api->weave_security_ecdh)))||(kind==FI_PIV&&(role>FI_PIV_9D||(role==FI_PIV_9D&&!api->weave_security_ecdh))))return false;
    if(api->keystore)return fi_keystore_create_role(s,api,profile,master,name,kind,role,kind==FI_OPENPGP?pgp_creation_time():0,id);
    FiEntry e={.kind=kind,.key_len=32,.alg=role};uint8_t public[65];memcpy(e.name,name,n);
    bool ok=api->weave_security_ec_generate(WeaveCurveP256,e.key,32,public,sizeof public)&&public[0]==4;
    if(ok&&kind==FI_OPENPGP){e.period=pgp_creation_time();e.key_len=96;memcpy(e.key+32,public+1,64);}
    if(ok)ok=fi_entry_write(s,profile,id,master,&e);
    fi_wipe(&e,sizeof e);fi_wipe(public,sizeof public);if(!ok)id[0]=0;return ok;
}
bool fi_pki_create_kind(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,char id[FI_ID]){return fi_pki_create_role(s,api,profile,master,name,kind,0,id);}
bool fi_pki_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,char id[FI_ID]){return fi_pki_create_kind(s,api,profile,master,name,FI_PKI,id);}
static bool pki_csr(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t out[FI_PKI_CSR_MAX],size_t* size){
    *size=0;fi_wipe(out,FI_PKI_CSR_MAX);size_t n;
    bool native=fi_keystore_ref(e);
    if(!fi_pki_available(api)||(e->kind!=FI_PKI&&e->kind!=FI_PIV)||e->reserved[0]||!name_valid(e->name,&n)||
        (native?(!s||!profile||!id||!master||fi_keystore_derive_role(e->kind,e->alg)||e->key_len!=65||e->key[0]!=4):e->key_len!=32))return false;
    static const uint8_t cn_oid[]={0x55,0x04,0x03};
    static const uint8_t ec_algorithm[]={0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
    static const uint8_t sig_algorithm[]={0x30,0x0a,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
    uint8_t pub[66]={0},hash[32],raw[64],a[176],b[176],info[192],signature[80],outer[360];
    bool ok=native?(memcpy(pub+1,e->key,65),true):api->weave_security_ec_public(WeaveCurveP256,e->key,32,pub+1,65)&&pub[1]==4;
    if(!ok)goto end;
    Der d={a,0,sizeof a,true};tlv(&d,6,cn_oid,sizeof cn_oid);tlv(&d,0x0c,e->name,n);
    Der subject={b,0,sizeof b,true};tlv(&subject,0x30,a,d.size);
    d.size=0;tlv(&d,0x31,b,subject.size);
    Der cri={info,0,sizeof info,true};byte(&cri,2);byte(&cri,1);byte(&cri,0);tlv(&cri,0x30,a,d.size);
    d.size=0;append(&d,ec_algorithm,sizeof ec_algorithm);tlv(&d,3,pub,sizeof pub);tlv(&cri,0x30,a,d.size);tlv(&cri,0xa0,NULL,0);
    Der encoded={b,0,sizeof b,true};tlv(&encoded,0x30,info,cri.size);
    ok=d.ok&&subject.ok&&cri.ok&&encoded.ok&&api->weave_security_sha256(b,encoded.size,hash)&&(native?fi_keystore_sign(s,api,profile,id,master,hash,raw):api->weave_security_ecdsa_sign(WeaveCurveP256,e->key,32,hash,32,raw,sizeof raw));
    if(!ok)goto end;
    d.size=0;integer(&d,raw,32);integer(&d,raw+32,32);
    Der sig={signature,0,sizeof signature,true};byte(&sig,0);tlv(&sig,0x30,a,d.size);
    Der full={outer,0,sizeof outer,true};append(&full,b,encoded.size);append(&full,sig_algorithm,sizeof sig_algorithm);tlv(&full,3,signature,sig.size);
    Der final={out,0,FI_PKI_CSR_MAX,true};tlv(&final,0x30,outer,full.size);
    ok=d.ok&&sig.ok&&full.ok&&final.ok;if(ok)*size=final.size;
end:
    fi_wipe(pub,sizeof pub);fi_wipe(hash,sizeof hash);fi_wipe(raw,sizeof raw);fi_wipe(a,sizeof a);fi_wipe(b,sizeof b);fi_wipe(info,sizeof info);fi_wipe(signature,sizeof signature);fi_wipe(outer,sizeof outer);
    if(!ok)fi_wipe(out,FI_PKI_CSR_MAX);
    return ok;
}
bool fi_pki_csr(const FiWeave* api,const FiEntry* e,uint8_t out[FI_PKI_CSR_MAX],size_t* size){return pki_csr(NULL,api,NULL,NULL,NULL,e,out,size);}
bool fi_pki_export_csr(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id,char output[FI_ID]){
    output[0]=0;FiEntry e;uint8_t der[FI_PKI_CSR_MAX];size_t n=0;
    bool ok=fi_entry_read(s,profile,id,master,&e)&&(fi_rsa_width(&e)?fi_pki_rsa_csr(s,api,profile,id,master,&e,der,&n):pki_csr(s,api,profile,id,master,&e,der,&n))&&storage_simply_mkdir(s,FI_CSR_DIR);
    if(ok){
        /* CSR public seul ; nom d'export unique, pas d'écrasement */
        uint8_t random[8];ok=api->weave_security_random&&api->weave_security_random(random,sizeof random);
        if(ok){for(size_t i=0;i<sizeof random;i++)snprintf(output+i*2,3,"%02x",random[i]);char path[100];snprintf(path,sizeof path,FI_CSR_DIR "/%.16s.der",output);
            File* f=storage_file_alloc(s);bool opened=storage_file_open(f,path,FSAM_WRITE,FSOM_CREATE_NEW);
            ok=opened&&storage_file_write(f,der,n)==n&&storage_file_sync(f);
            if(opened&&!storage_file_close(f))ok=false;
            storage_file_free(f);
            if(opened&&!ok)storage_common_remove(s,path);
        }
        fi_wipe(random,sizeof random);
    }
    fi_wipe(&e,sizeof e);fi_wipe(der,sizeof der);if(!ok)output[0]=0;return ok;
}

/* Walker DER borné pour binding clé publique seul ; pas de validation chaîne ni trust store */
typedef struct {const uint8_t* p;size_t n;} DRead;
static bool read_tlv(DRead* r,uint8_t tag,DRead* v){
    if(r->n<2||r->p[0]!=tag)return false;
    size_t header=2,len=r->p[1];
    if(len&128){unsigned k=(unsigned)(len&127);if(!k||k>2||r->n<2u+k||!r->p[2])return false;len=0;for(unsigned i=0;i<k;i++)len=(len<<8)|r->p[2+i];header+=k;if(len<128||(k==2&&len<256))return false;}
    if(len>r->n-header)return false;
    v->p=r->p+header;v->n=len;r->p+=header+len;r->n-=header+len;return true;
}
bool fi_pki_cert_matches(const FiWeave* api,const FiEntry* e,const uint8_t* der,size_t n){
    static const uint8_t ec[]={0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
    if(!api||!e||(e->kind!=FI_PKI&&e->kind!=FI_PIV)||(e->key_len!=32&&!(fi_keystore_ref(e)&&e->key_len==65&&e->key[0]==4))||!der||!n||n>FI_CERT_MAX)return false;
    DRead root={der,n},outer,tbs,alg,sig,item,spki,spk_alg,point,tbs_alg;
    if(!read_tlv(&root,0x30,&outer)||root.n||!read_tlv(&outer,0x30,&tbs)||!read_tlv(&outer,0x30,&alg)||!alg.n||!read_tlv(&outer,3,&sig)||sig.n<2||sig.p[0]||outer.n)return false;
    if(tbs.n&&tbs.p[0]==0xa0){DRead version;if(!read_tlv(&tbs,0xa0,&version)||!read_tlv(&version,2,&item)||version.n||item.n!=1||item.p[0]>2)return false;}
    if(!read_tlv(&tbs,2,&item)||!item.n||!read_tlv(&tbs,0x30,&tbs_alg)||tbs_alg.n!=alg.n||memcmp(tbs_alg.p,alg.p,alg.n)||
       !read_tlv(&tbs,0x30,&item)||!read_tlv(&tbs,0x30,&item)||!read_tlv(&tbs,0x30,&item)||!read_tlv(&tbs,0x30,&spki))return false;
    if(!read_tlv(&spki,0x30,&spk_alg)||!read_tlv(&spki,3,&point)||spki.n||point.n<2||point.p[0])return false;
    /* Rejeter champs TBSCertificate inconnus/en trop ; extensions non fiables */
    const uint8_t optional[]={0x81,0x82,0xa3};for(unsigned i=0;i<3;i++)if(tbs.n&&tbs.p[0]==optional[i]&&!read_tlv(&tbs,optional[i],&item))return false;
    if(tbs.n)return false;
    size_t width=fi_rsa_width(e);
    if(width){
        static const uint8_t rsa_alg[]={0x06,9,0x2a,0x86,0x48,0x86,0xf7,0x0d,1,1,1,5,0};
        DRead bits={point.p+1,point.n-1},seq,mod,exp;
        if(spk_alg.n!=sizeof rsa_alg||memcmp(spk_alg.p,rsa_alg,sizeof rsa_alg)||!read_tlv(&bits,0x30,&seq)||bits.n||!read_tlv(&seq,2,&mod)||!read_tlv(&seq,2,&exp)||seq.n||mod.n!=width+1||mod.p[0]||!(mod.p[1]&0x80)||!(mod.p[width]&1)||exp.n!=3||memcmp(exp.p,"\x01\x00\x01",3))return false;
        uint8_t hash[32];bool ok=fi_hash(FI_SHA256,mod.p+1,width,hash)&&fi_equal(hash,e->key,32);fi_wipe(hash,sizeof hash);return ok;
    }
    if(e->reserved[0]||!api->weave_security_ec_public||spk_alg.n!=sizeof ec||memcmp(spk_alg.p,ec,sizeof ec)||point.n!=66||point.p[1]!=4)return false;
    if(fi_keystore_ref(e))return fi_equal(e->key,point.p+1,65);
    uint8_t public_key[65];bool ok=api->weave_security_ec_public(WeaveCurveP256,e->key,32,public_key,sizeof public_key)&&fi_equal(public_key,point.p+1,65);fi_wipe(public_key,sizeof public_key);return ok;
}
bool fi_pki_import_cert(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id){
    FiEntry e={0};uint8_t der[FI_CERT_MAX],extra=0;bool ok=fi_entry_read(s,profile,id,master,&e);
    char pending[112];snprintf(pending,sizeof pending,FI_CERT_PENDING_FMT,profile);
    FS_Error status=ok?storage_common_stat(s,pending,NULL):FSE_NOT_READY;
    bool received=status==FSE_OK;
    ok=ok&&(received||status==FSE_NOT_EXIST);
    if(ok){File* f=storage_file_alloc(s);bool opened=f&&storage_file_open(f,received?pending:FI_CERT_IMPORT,FSAM_READ,FSOM_OPEN_EXISTING);uint64_t size=opened?storage_file_size(f):0;
        ok=opened&&size&&size<=sizeof der&&storage_file_read(f,der,(size_t)size)==size&&storage_file_get_error(f)==FSE_OK&&storage_file_read(f,&extra,1)==0&&storage_file_get_error(f)==FSE_OK&&storage_file_size(f)==size;
        if(opened&&!storage_file_close(f))ok=false;
        if(f)storage_file_free(f);
        if(ok)ok=fi_pki_cert_matches(api,&e,der,(size_t)size)&&fi_cert_write(s,profile,id,master,der,(size_t)size);
        if(ok&&received)(void)storage_common_remove(s,pending); /* Cert lié reste valide si le nettoyage échoue */
    }fi_wipe(&e,sizeof e);fi_wipe(der,sizeof der);return ok;
}
bool fi_pki_export_cert(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* id,char output[FI_ID]){
    FiEntry e={0};uint8_t der[FI_CERT_MAX],random[8];size_t n=0;output[0]=0;
    bool ok=fi_entry_read(s,profile,id,master,&e)&&fi_cert_read(s,profile,id,master,der,&n)==FI_CERT_OK&&fi_pki_cert_matches(api,&e,der,n)&&storage_simply_mkdir(s,FI_CERT_EXPORT)&&api->weave_security_random&&api->weave_security_random(random,sizeof random);
    if(ok){for(size_t i=0;i<sizeof random;i++)snprintf(output+i*2,3,"%02x",random[i]);char path[112];snprintf(path,sizeof path,FI_CERT_EXPORT "/%.16s.der",output);
        File* f=storage_file_alloc(s);bool opened=storage_file_open(f,path,FSAM_WRITE,FSOM_CREATE_NEW);ok=opened&&storage_file_write(f,der,n)==n&&storage_file_sync(f);
        if(opened&&!storage_file_close(f))ok=false;
        storage_file_free(f);if(opened&&!ok)storage_common_remove(s,path);
    }fi_wipe(&e,sizeof e);fi_wipe(der,sizeof der);fi_wipe(random,sizeof random);if(!ok)output[0]=0;return ok;
}

/* RSA via provider Weave, jamais fallback logiciel ; PKCS#1 v1.5 SHA-256 seul */

static bool rsa_cancelled(const uint32_t* c){return c&&__atomic_load_n(c,__ATOMIC_RELAXED);}
bool fi_pki_rsa_create_role(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t kind,uint8_t role,uint8_t algorithm,const uint32_t* cancelled,char id[FI_ID]){
    size_t n;id[0]=0;if(!fi_pki_rsa_available(api)||(((kind==FI_PIV&&role==FI_PIV_9D)||(kind==FI_OPENPGP&&role==FI_PGP_DEC))&&!fi_piv_rsa_decrypt_available(api))||!name_valid(name,&n)||rsa_cancelled(cancelled))return false;
    FiEntry e={.kind=kind,.alg=role,.key_len=32,.reserved={algorithm}};
    size_t width=fi_rsa_width(&e);if(!width)return false;memcpy(e.name,name,n);
    if(kind==FI_OPENPGP)e.period=pgp_creation_time();
    if(api->keystore&&!fi_keystore_derive_role(kind,role))return fi_keystore_create_algorithm(s,api,profile,master,name,kind,role,algorithm,e.period,id);
    uint8_t private_key[FI_RSA_MAX]={0},modulus[FI_RSA_MAX]={0},check[FI_RSA_MAX]={0};
    bool ok=api->weave_security_rsa_generate((uint16_t)(width*8),private_key,width,modulus,width)&&!rsa_cancelled(cancelled)&&
        api->weave_security_rsa_public(private_key,width,check,width)&&fi_equal(check,modulus,width)&&(modulus[0]&0x80)&&(modulus[width-1]&1)&&
        fi_hash(FI_SHA256,modulus,width,e.key)&&!rsa_cancelled(cancelled)&&fi_rsa_entry_create(s,profile,master,&e,private_key,width,id);
    fi_wipe(&e,sizeof e);fi_wipe(private_key,sizeof private_key);fi_wipe(modulus,sizeof modulus);fi_wipe(check,sizeof check);return ok;
}
typedef struct {
    uint8_t key[FI_RSA_MAX],mod[FI_RSA_MAX],hash[32],sig[FI_RSA_MAX+1];
    uint8_t a[512],b[512],info[640],encoded[640],outer[FI_PKI_CSR_MAX];
} RsaCsr;
bool fi_pki_rsa_csr(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],const FiEntry* e,uint8_t out[FI_PKI_CSR_MAX],size_t* size){
    *size=0;fi_wipe(out,FI_PKI_CSR_MAX);size_t n,width=fi_rsa_width(e);
    if((e->kind!=FI_PKI&&e->kind!=FI_PIV)||!width||!fi_pki_rsa_available(api)||!name_valid(e->name,&n))return false;
    RsaCsr* r=calloc(1,sizeof *r);if(!r)return false;
    bool native=fi_keystore_ref(e);
    bool ok=(native?fi_keystore_rsa_public(s,api,profile,id,master,r->mod):(fi_rsa_entry_read(s,profile,id,master,e,r->key)&&api->weave_security_rsa_public(r->key,width,r->mod,width)))&&fi_hash(FI_SHA256,r->mod,width,r->hash)&&fi_equal(r->hash,e->key,32);
    if(!ok)goto end;
    static const uint8_t cn[]={0x55,4,3},exponent[]={1,0,1};
    static const uint8_t rsa_alg[]={0x30,13,0x06,9,0x2a,0x86,0x48,0x86,0xf7,0x0d,1,1,1,5,0};
    static const uint8_t sig_alg[]={0x30,13,0x06,9,0x2a,0x86,0x48,0x86,0xf7,0x0d,1,1,11,5,0};
    Der a={r->a,0,sizeof r->a,true},b={r->b,0,sizeof r->b,true},info={r->info,0,sizeof r->info,true};
    tlv(&a,6,cn,sizeof cn);tlv(&a,0x0c,e->name,n);tlv(&b,0x30,a.data,a.size);
    a.size=0;tlv(&a,0x31,b.data,b.size);byte(&info,2);byte(&info,1);byte(&info,0);tlv(&info,0x30,a.data,a.size);
    a.size=0;b.size=0;integer(&a,r->mod,width);integer(&a,exponent,sizeof exponent);byte(&b,0);tlv(&b,0x30,a.data,a.size);
    a.size=0;append(&a,rsa_alg,sizeof rsa_alg);tlv(&a,3,b.data,b.size);tlv(&info,0x30,a.data,a.size);tlv(&info,0xa0,NULL,0);
    Der encoded={r->encoded,0,sizeof r->encoded,true};tlv(&encoded,0x30,info.data,info.size);
    ok=a.ok&&b.ok&&info.ok&&encoded.ok&&fi_hash(FI_SHA256,encoded.data,encoded.size,r->hash)&&
        (native?fi_keystore_rsa_sign(s,api,profile,id,master,false,WeaveDigestSha256,r->hash,32,r->sig+1):api->weave_security_rsa_sign(false,WeaveDigestSha256,r->key,width,r->hash,32,r->sig+1,width))&&
        api->weave_security_rsa_verify(false,WeaveDigestSha256,r->mod,width,r->hash,32,r->sig+1,width);
    if(!ok)goto end;
    Der outer={r->outer,0,sizeof r->outer,true};append(&outer,encoded.data,encoded.size);append(&outer,sig_alg,sizeof sig_alg);tlv(&outer,3,r->sig,width+1);
    Der final={out,0,FI_PKI_CSR_MAX,true};tlv(&final,0x30,outer.data,outer.size);ok=outer.ok&&final.ok;if(ok)*size=final.size;
end:
    fi_wipe(r,sizeof *r);free(r);if(!ok)fi_wipe(out,FI_PKI_CSR_MAX);return ok;
}

bool fi_pki_rsa_create(Storage* s,const FiWeave* api,const char* profile,const uint8_t master[32],const char* name,uint8_t algorithm,const uint32_t* cancelled,char id[FI_ID]){
    return fi_pki_rsa_create_role(s,api,profile,master,name,FI_PKI,0,algorithm,cancelled,id);
}
size_t fi_rsa_sign_digest(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t kind,uint8_t role,uint8_t algorithm,WeaveDigest digest,const uint8_t* hash,size_t hash_size,const uint32_t* cancelled,uint8_t signature[FI_RSA_MAX]){
    fi_wipe(signature,FI_RSA_MAX);size_t expected=digest==WeaveDigestSha256?32u:digest==WeaveDigestSha384?48u:digest==WeaveDigestSha512?64u:0u;
    if((kind==FI_PIV&&role==FI_PIV_9D)||(kind==FI_OPENPGP&&role==FI_PGP_DEC)||!expected||expected!=hash_size||!hash||!fi_pki_rsa_available(api)||rsa_cancelled(cancelled))return 0;
    FiEntry e={0};uint8_t priv[FI_RSA_MAX],pub[FI_RSA_MAX],commit[32];size_t width=0;
    bool ok=fi_entry_read(s,profile,id,master,&e)&&e.kind==kind&&e.alg==role&&e.reserved[0]==algorithm&&(width=fi_rsa_width(&e))&&
        !rsa_cancelled(cancelled)&&(fi_keystore_ref(&e)?fi_keystore_rsa_sign(s,api,profile,id,master,false,digest,hash,hash_size,signature):
        (fi_rsa_entry_read(s,profile,id,master,&e,priv)&&api->weave_security_rsa_public(priv,width,pub,width)&&fi_hash(FI_SHA256,pub,width,commit)&&fi_equal(commit,e.key,32)&&!rsa_cancelled(cancelled)&&
        api->weave_security_rsa_sign(false,digest,priv,width,hash,hash_size,signature,width)&&!rsa_cancelled(cancelled)&&api->weave_security_rsa_verify(false,digest,pub,width,hash,hash_size,signature,width)))&&!rsa_cancelled(cancelled);
    fi_wipe(&e,sizeof e);fi_wipe(priv,sizeof priv);fi_wipe(pub,sizeof pub);fi_wipe(commit,sizeof commit);
    if(!ok)fi_wipe(signature,FI_RSA_MAX);
    return ok?width:0;
}


static size_t rsa_private_role(uint8_t kind,uint8_t role,Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t algorithm,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t output[FI_RSA_MAX]){
    fi_wipe(output,FI_RSA_MAX);
    if(!input||!fi_piv_rsa_decrypt_available(api)||rsa_cancelled(cancelled))return 0;
    FiEntry e={0};uint8_t priv[FI_RSA_MAX]={0},pub[FI_RSA_MAX]={0},commit[32]={0};size_t width=0;
    bool ok=fi_entry_read(s,profile,id,master,&e)&&e.kind==kind&&e.alg==role&&e.reserved[0]==algorithm&&(width=fi_rsa_width(&e))&&input_size==width&&
        fi_rsa_entry_read(s,profile,id,master,&e,priv)&&api->weave_security_rsa_public(priv,width,pub,width)&&fi_hash(FI_SHA256,pub,width,commit)&&fi_equal(commit,e.key,32)&&!rsa_cancelled(cancelled)&&
        api->weave_security_rsa_private_block(priv,width,input,width,output,width)&&!rsa_cancelled(cancelled);
    fi_wipe(&e,sizeof e);fi_wipe(priv,sizeof priv);fi_wipe(pub,sizeof pub);fi_wipe(commit,sizeof commit);
    if(!ok)fi_wipe(output,FI_RSA_MAX);
    return ok?width:0;
}

size_t fi_piv_rsa_private(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t algorithm,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t output[FI_RSA_MAX]){
    return rsa_private_role(FI_PIV,FI_PIV_9D,s,api,profile,id,master,algorithm,input,input_size,cancelled,output);
}
/* Inspecter tout le padding avant validité ; pas oracle-free ni audité timing */
size_t fi_pgp_rsa_decipher(Storage* s,const FiWeave* api,const char* profile,const char* id,const uint8_t master[32],uint8_t algorithm,const uint8_t* input,size_t input_size,const uint32_t* cancelled,uint8_t output[FI_RSA_MAX]){
    uint8_t block[FI_RSA_MAX]={0};fi_wipe(output,FI_RSA_MAX);
    size_t width=rsa_private_role(FI_OPENPGP,FI_PGP_DEC,s,api,profile,id,master,algorithm,input,input_size,cancelled,block);
    size_t scan=algorithm==FI_RSA_2048?256u:algorithm==FI_RSA_3072?384u:0u;
    size_t sep=0;unsigned found=0;
    for(size_t i=2;i<scan;i++){
        unsigned zero=((unsigned)block[i]-1u)>>(sizeof(unsigned)*8u-1u);
        size_t mask=(size_t)0-(size_t)(zero&(found^1u));
        sep=(sep&~mask)|(i&mask);found|=zero;
    }
    size_t len=0;
    if(width&&block[0]==0&&block[1]==2&&found&&sep>=10&&sep+1<width&&!rsa_cancelled(cancelled)){
        len=width-sep-1;memcpy(output,block+sep+1,len);
    }
    fi_wipe(block,sizeof block);return len;
}
