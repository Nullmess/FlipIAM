#include "compact.h"
#include "crypto.h"
#include <string.h>
/* FAP portable, pas d'import direct weave_security ; SHA/HMAC natifs */
void fi_wipe(void* p,size_t n) {
    volatile uint8_t* q=p;
    while(n--)*q++=0;
}
bool fi_equal(const void* a,const void* b,size_t n) {
    const uint8_t *x=a,*y=b;
    uint8_t d=0;
    while(n--)d|=*x++^*y++;
    return d==0;
}
static uint32_t r32(uint32_t x,unsigned n) {
    return (x>>n)|(x<<(32-n));
}
static uint64_t r64(uint64_t x,unsigned n) {
    return (x>>n)|(x<<(64-n));
}
static uint64_t be(const uint8_t* p,unsigned n) {
    uint64_t x=0;
    while(n--)x=(x<<8)|*p++;
    return x;
}
static void put(uint8_t* p,uint64_t x,unsigned n) {
    while(n) {
        p[--n]=(uint8_t)x;
        x>>=8;
    }
}
static const uint64_t K[80]= {
    UINT64_C(0x428a2f98d728ae22),UINT64_C(0x7137449123ef65cd),UINT64_C(0xb5c0fbcfec4d3b2f),UINT64_C(0xe9b5dba58189dbbc),
    UINT64_C(0x3956c25bf348b538),UINT64_C(0x59f111f1b605d019),UINT64_C(0x923f82a4af194f9b),UINT64_C(0xab1c5ed5da6d8118),
    UINT64_C(0xd807aa98a3030242),UINT64_C(0x12835b0145706fbe),UINT64_C(0x243185be4ee4b28c),UINT64_C(0x550c7dc3d5ffb4e2),
    UINT64_C(0x72be5d74f27b896f),UINT64_C(0x80deb1fe3b1696b1),UINT64_C(0x9bdc06a725c71235),UINT64_C(0xc19bf174cf692694),
    UINT64_C(0xe49b69c19ef14ad2),UINT64_C(0xefbe4786384f25e3),UINT64_C(0x0fc19dc68b8cd5b5),UINT64_C(0x240ca1cc77ac9c65),
    UINT64_C(0x2de92c6f592b0275),UINT64_C(0x4a7484aa6ea6e483),UINT64_C(0x5cb0a9dcbd41fbd4),UINT64_C(0x76f988da831153b5),
    UINT64_C(0x983e5152ee66dfab),UINT64_C(0xa831c66d2db43210),UINT64_C(0xb00327c898fb213f),UINT64_C(0xbf597fc7beef0ee4),
    UINT64_C(0xc6e00bf33da88fc2),UINT64_C(0xd5a79147930aa725),UINT64_C(0x06ca6351e003826f),UINT64_C(0x142929670a0e6e70),
    UINT64_C(0x27b70a8546d22ffc),UINT64_C(0x2e1b21385c26c926),UINT64_C(0x4d2c6dfc5ac42aed),UINT64_C(0x53380d139d95b3df),
    UINT64_C(0x650a73548baf63de),UINT64_C(0x766a0abb3c77b2a8),UINT64_C(0x81c2c92e47edaee6),UINT64_C(0x92722c851482353b),
    UINT64_C(0xa2bfe8a14cf10364),UINT64_C(0xa81a664bbc423001),UINT64_C(0xc24b8b70d0f89791),UINT64_C(0xc76c51a30654be30),
    UINT64_C(0xd192e819d6ef5218),UINT64_C(0xd69906245565a910),UINT64_C(0xf40e35855771202a),UINT64_C(0x106aa07032bbd1b8),
    UINT64_C(0x19a4c116b8d2d0c8),UINT64_C(0x1e376c085141ab53),UINT64_C(0x2748774cdf8eeb99),UINT64_C(0x34b0bcb5e19b48a8),
    UINT64_C(0x391c0cb3c5c95a63),UINT64_C(0x4ed8aa4ae3418acb),UINT64_C(0x5b9cca4f7763e373),UINT64_C(0x682e6ff3d6b2b8a3),
    UINT64_C(0x748f82ee5defb2fc),UINT64_C(0x78a5636f43172f60),UINT64_C(0x84c87814a1f0ab72),UINT64_C(0x8cc702081a6439ec),
    UINT64_C(0x90befffa23631e28),UINT64_C(0xa4506cebde82bde9),UINT64_C(0xbef9a3f7b2c67915),UINT64_C(0xc67178f2e372532b),
    UINT64_C(0xca273eceea26619c),UINT64_C(0xd186b8c721c0c207),UINT64_C(0xeada7dd6cde0eb1e),UINT64_C(0xf57d4f7fee6ed178),
    UINT64_C(0x06f067aa72176fba),UINT64_C(0x0a637dc5a2c898a6),UINT64_C(0x113f9804bef90dae),UINT64_C(0x1b710b35131c471b),
    UINT64_C(0x28db77f523047d84),UINT64_C(0x32caab7b40c72493),UINT64_C(0x3c9ebe0a15c9bebc),UINT64_C(0x431d67c49c100d4c),
    UINT64_C(0x4cc5d4becb3e42b6),UINT64_C(0x597f299cfc657e2a),UINT64_C(0x5fcb6fab3ad6faec),UINT64_C(0x6c44198c4a475817),
};
#define K256_AT(i) ((uint32_t)(K[i]>>32))
/* SHA-256 utilise moitiés hautes des constantes SHA-512 (0..63) ; 1 compresseur 16 mots */
static void sha256_words(uint32_t state[8],uint32_t w[16]) {
    uint32_t a=state[0],b=state[1],c=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
    for(unsigned i=0;i<64;i++) {
        unsigned j=i&15u;
        if(i>=16) {
            uint32_t x=w[(i-15)&15u],y=w[(i-2)&15u];
            w[j]+=(r32(x,7)^r32(x,18)^(x>>3))+w[(i-7)&15u]+(r32(y,17)^r32(y,19)^(y>>10));
        }
        uint32_t t=h+(r32(e,6)^r32(e,11)^r32(e,25))+((g)^((e)&(f^g)))+K256_AT(i)+w[j];
        uint32_t u=(r32(a,2)^r32(a,13)^r32(a,22))+((a&b)|(c&(a|b)));
        h=g;g=f;f=e;e=d+t;d=c;c=b;b=a;a=t+u;
    }
    state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;
    state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;
}
typedef struct {
    uint64_t h[8], bytes;
    uint8_t buf[128];
    size_t used;
    unsigned alg;
}
Hash;
size_t fi_digest_size(unsigned a) {
    return a==FI_SHA1?20:a==FI_SHA256?32:a==FI_SHA512?64:0;
}
static size_t block_size(unsigned a) {
    return a==FI_SHA512?128:64;
}
static void init(Hash* h,unsigned a) {
    memset(h,0,sizeof *h);
    h->alg=a;
    static const uint64_t iv1[]= {
        0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0
    };
    static const uint64_t iv2[]= {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    static const uint64_t iv3[]= {
        UINT64_C(0x6a09e667f3bcc908),UINT64_C(0xbb67ae8584caa73b),UINT64_C(0x3c6ef372fe94f82b),UINT64_C(0xa54ff53a5f1d36f1),UINT64_C(0x510e527fade682d1),UINT64_C(0x9b05688c2b3e6c1f),UINT64_C(0x1f83d9abfb41bd6b),UINT64_C(0x5be0cd19137e2179)
    };
    if(a==FI_SHA1)memcpy(h->h,iv1,sizeof iv1);
    else memcpy(h->h,a==FI_SHA256?iv2:iv3,sizeof iv2);
}
static void compress(Hash* s,const uint8_t* p) {
    if(s->alg==FI_SHA512) {
        uint64_t w[16],a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4],f=s->h[5],g=s->h[6],h=s->h[7];
        for(unsigned i=0;i<80;i++) {
            unsigned j=i&15;
            if(i<16)w[j]=be(p+8*i,8);
            else {
                uint64_t x=w[(i-15)&15],y=w[(i-2)&15];
                w[j]+=(r64(x,1)^r64(x,8)^(x>>7))+w[(i-7)&15]+(r64(y,19)^r64(y,61)^(y>>6));
            }
            uint64_t t=h+(r64(e,14)^r64(e,18)^r64(e,41))+((e&f)^(~e&g))+K[i]+w[j],u=(r64(a,28)^r64(a,34)^r64(a,39))+((a&b)^(a&c)^(b&c));
            h=g;
            g=f;
            f=e;
            e=d+t;
            d=c;
            c=b;
            b=a;
            a=t+u;
        }
        uint64_t v[]= {
            a,b,c,d,e,f,g,h
        };
        for(unsigned i=0;i<8;i++)s->h[i]+=v[i];
        fi_wipe(w,sizeof w);
        fi_wipe(v,sizeof v);
    } else if(s->alg==FI_SHA256) {
        uint32_t w[16],state[8];
        for(unsigned i=0;i<16;i++)w[i]=(uint32_t)be(p+4*i,4);
        for(unsigned i=0;i<8;i++)state[i]=(uint32_t)s->h[i];
        sha256_words(state,w);
        for(unsigned i=0;i<8;i++)s->h[i]=state[i];
        fi_wipe(w,sizeof w);fi_wipe(state,sizeof state);
    } else {
        uint32_t w[16],a=s->h[0],b=s->h[1],c=s->h[2],d=s->h[3],e=s->h[4];
        for(unsigned i=0;i<80;i++) {
            unsigned j=i&15u;
            if(i<16)w[j]=(uint32_t)be(p+4*i,4);
            else w[j]=r32(w[(i-3)&15]^w[(i-8)&15]^w[(i-14)&15]^w[j],31);
            uint32_t m,k;
            if(i<20){m=(b&c)|(~b&d);k=0x5a827999u;}
            else if(i<40){m=b^c^d;k=0x6ed9eba1u;}
            else if(i<60){m=(b&c)|(b&d)|(c&d);k=0x8f1bbcdcu;}
            else {m=b^c^d;k=0xca62c1d6u;}
            uint32_t t=r32(a,27)+m+e+k+w[j];
            e=d;d=c;c=r32(b,2);b=a;a=t;
        }
        uint32_t v[]={a,b,c,d,e};
        for(unsigned i=0;i<5;i++)s->h[i]=(uint32_t)(s->h[i]+v[i]);
        fi_wipe(w,sizeof w);
        fi_wipe(v,sizeof v);
    }
}
static void update(Hash* s,const uint8_t* p,size_t n) {
    size_t bs=block_size(s->alg);
    s->bytes+=n;
    while(n) {
        size_t k=bs-s->used;
        if(k>n)k=n;
        memcpy(s->buf+s->used,p,k);
        s->used+=k;
        p+=k;
        n-=k;
        if(s->used==bs) {
            compress(s,s->buf);
            s->used=0;
        }
    }
}
static void final(Hash* s,uint8_t* out) {
    size_t bs=block_size(s->alg),tail=bs==128?16:8;
    uint64_t bits=s->bytes*8;
    s->buf[s->used++]=0x80;
    if(s->used>bs-tail) {
        memset(s->buf+s->used,0,bs-s->used);
        compress(s,s->buf);
        s->used=0;
    }
    memset(s->buf+s->used,0,bs-s->used);
    put(s->buf+bs-8,bits,8);
    compress(s,s->buf);
    unsigned word=bs==128?8:4;
    for(size_t i=0;i<fi_digest_size(s->alg)/word;i++)put(out+i*word,s->h[i],word);
    fi_wipe(s,sizeof *s);
}
typedef struct {
    Hash inner,outer;
}
Mac;
static void mac_init(Mac* m,unsigned a,const uint8_t* key,size_t n) {
    uint8_t pad[128]= {
        0
    };
    size_t bs=block_size(a);
    if(n>bs) {
        Hash h;
        init(&h,a);
        update(&h,key,n);
        final(&h,pad);
    } else if(n)memcpy(pad,key,n);
    for(size_t i=0;i<bs;i++)pad[i]^=0x36;
    init(&m->inner,a);
    update(&m->inner,pad,bs);
    for(size_t i=0;i<bs;i++)pad[i]^=0x36^0x5c;
    init(&m->outer,a);
    update(&m->outer,pad,bs);
    fi_wipe(pad,sizeof pad);
}
static void mac_run(const Mac* m,const uint8_t* msg,size_t n,uint8_t* out) {
    Hash h=m->inner,o=m->outer;
    uint8_t tmp[64];
    update(&h,msg,n);
    final(&h,tmp);
    update(&o,tmp,fi_digest_size(m->inner.alg));
    final(&o,out);
    fi_wipe(tmp,sizeof tmp);
}
bool fi_hash(unsigned a,const uint8_t* msg,size_t n,uint8_t* out){
    if(!fi_digest_size(a)||!out||(!msg&&n))return false;
    Hash h;init(&h,a);update(&h,msg,n);final(&h,out);return true;
}
bool fi_sha256_read(FiHashReader reader,void* context,size_t length,uint8_t out[32]){
    if(!out)return false;
    fi_wipe(out,32);if(!reader)return false;
    Hash h;init(&h,FI_SHA256);uint8_t chunk[256];bool ok=true;
    while(length){size_t take=length<sizeof chunk?length:sizeof chunk;
        if(reader(context,chunk,take)!=take){ok=false;break;}
        update(&h,chunk,take);length-=take;
    }
    if(ok)final(&h,out);else fi_wipe(&h,sizeof h);
    fi_wipe(chunk,sizeof chunk);return ok;
}
bool fi_hmac(unsigned a,const uint8_t* key,size_t kn,const uint8_t* msg,size_t mn,uint8_t* out) {
    if(!fi_digest_size(a)||!out||(!key&&kn)||(!msg&&mn))return false;
    Mac m;
    mac_init(&m,a,key,kn);
    mac_run(&m,msg,mn,out);
    fi_wipe(&m,sizeof m);
    return true;
}
bool fi_crypto_selftest(void){
    static const uint8_t key[]="12345678901234567890",msg[]="abc";
    static const uint8_t expected[6][64]={
        {0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d},
        {0xb1,0x91,0x3d,0x5c,0x2a,0x61,0xb9,0xe8,0x51,0x51,0xef,0x4a,0x99,0xc1,0x11,0x97,0x95,0xf2,0x42,0xf8},
        {0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad},
        {0x24,0xa5,0x72,0x0e,0xfa,0x75,0x3b,0xd5,0x4f,0x7e,0xba,0x65,0xee,0x05,0x00,0xe7,0x39,0x52,0x55,0x10,0x2c,0x6a,0x02,0x22,0xce,0x22,0x61,0xd9,0xa4,0x0f,0x2e,0x5a},
        {0xdd,0xaf,0x35,0xa1,0x93,0x61,0x7a,0xba,0xcc,0x41,0x73,0x49,0xae,0x20,0x41,0x31,0x12,0xe6,0xfa,0x4e,0x89,0xa9,0x7e,0xa2,0x0a,0x9e,0xee,0xe6,0x4b,0x55,0xd3,0x9a,0x21,0x92,0x99,0x2a,0x27,0x4f,0xc1,0xa8,0x36,0xba,0x3c,0x23,0xa3,0xfe,0xeb,0xbd,0x45,0x4d,0x44,0x23,0x64,0x3c,0xe8,0x0e,0x2a,0x9a,0xc9,0x4f,0xa5,0x4c,0xa4,0x9f},
        {0x3d,0xe8,0xe1,0xa7,0x0b,0x86,0x7a,0x6c,0xdd,0xe5,0x09,0x68,0x3e,0x57,0xa9,0xba,0xd9,0xd9,0xad,0x5d,0x9f,0x5e,0xdb,0xd3,0x7d,0x04,0x10,0xd5,0xd7,0xe1,0x2a,0x90,0x0d,0x5d,0xc9,0xaa,0xbe,0xf0,0xf4,0x81,0x0a,0x1b,0xa6,0x21,0xa8,0x69,0x9a,0x41,0xe3,0x07,0x05,0xf9,0x8c,0x99,0x81,0x51,0xe7,0x05,0x5d,0xa4,0xca,0xe2,0xb4,0xbb}
    };
    uint8_t out[64]={0};bool ok=true;
    for(unsigned a=FI_SHA1;a<=FI_SHA512&&ok;a++){
        size_t n=fi_digest_size(a);unsigned i=2*(a-1);
        ok=fi_hash(a,msg,sizeof msg-1,out)&&fi_equal(out,expected[i],n)&&
           fi_hmac(a,key,sizeof key-1,msg,sizeof msg-1,out)&&fi_equal(out,expected[i+1],n);
    }
    fi_wipe(out,sizeof out);return ok;
}
/* Chemin chaud PBKDF2 sur mots SHA-256 ; pads HMAC compressés 1 fois ; U2..Uc = 32 o */
static const uint32_t iv256[8]={0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u};
static inline uint32_t load32(const uint8_t* p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}
/* w = tmp réutilisé ds tout le KDF, effacé à la sortie */
static void kdf_block(const uint32_t pad[8],const uint32_t* input,unsigned words,
                      uint32_t state[8],uint32_t w[16]) {
    memcpy(w,input,words*sizeof(uint32_t));
    w[words]=0x80000000u;
    for(unsigned i=words+1;i<15;i++)w[i]=0;
    w[15]=(64u+4u*words)*8u;
    memcpy(state,pad,32);
    sha256_words(state,w);
}
bool fi_kdf_progress(const char pin[6],const uint8_t salt[16],uint32_t rounds,uint8_t out[32],
                     FiKdfProgress report,void* context) {
    if(!out)return false;
    if(!pin||!salt||!rounds||rounds>2000000) {fi_wipe(out,32);return false;}
    for(unsigned i=0;i<6;i++)if(pin[i]<'0'||pin[i]>'9') {fi_wipe(out,32);return false;}
    uint32_t inner[8],outer[8],u[8],t[8],w[16],first[5];
    for(unsigned i=0;i<16;i++)w[i]=0x36363636u;
    for(unsigned i=0;i<6;i++)w[i/4]^=(uint32_t)(uint8_t)pin[i]<<(24-8*(i%4));
    memcpy(inner,iv256,32);sha256_words(inner,w);
    /* Schedule circulaire écrase le bloc d'entrée ; reconstruire opad */
    for(unsigned i=0;i<16;i++)w[i]=0x5c5c5c5cu;
    for(unsigned i=0;i<6;i++)w[i/4]^=(uint32_t)(uint8_t)pin[i]<<(24-8*(i%4));
    memcpy(outer,iv256,32);sha256_words(outer,w);
    for(unsigned i=0;i<4;i++)first[i]=load32(salt+4*i);
    first[4]=1;
    if(report)report(context,0,rounds);
    kdf_block(inner,first,5,u,w);
    kdf_block(outer,u,8,u,w);
    memcpy(t,u,32);
    for(uint32_t i=1;i<rounds;i++) {
        kdf_block(inner,u,8,u,w);
        kdf_block(outer,u,8,u,w);
        for(unsigned j=0;j<8;j++)t[j]^=u[j];
        if(report&&((i+1u)%256u==0u)&&(i+1u<rounds))report(context,i+1u,rounds);
    }
    for(unsigned i=0;i<8;i++)put(out+4*i,t[i],4);
    fi_wipe(inner,sizeof inner);fi_wipe(outer,sizeof outer);fi_wipe(u,sizeof u);
    fi_wipe(t,sizeof t);fi_wipe(w,sizeof w);fi_wipe(first,sizeof first);
    if(report)report(context,rounds,rounds);
    return true;
}
bool fi_kdf(const char pin[6],const uint8_t salt[16],uint32_t rounds,uint8_t out[32]) {
    return fi_kdf_progress(pin,salt,rounds,out,NULL,NULL);
}
#if !defined(__arm__) || defined(FI_NATIVE_LINKED)
#define FI_IMPORT_LINKAGE
#define FI_IMPORT_BASE32 fi_base32
#include "modules/base32_import.inc"
#undef FI_IMPORT_BASE32
#undef FI_IMPORT_LINKAGE
#endif
bool fi_otp(unsigned a,const uint8_t* key,size_t n,uint64_t moving,unsigned digits,uint32_t* code) {
    if(!code)return false;
    *code=0;
    if(digits<6||digits>8||!n||!key||!fi_digest_size(a))return false;
    uint8_t b[8],mac[64]={0};
    put(b,moving,8);
    if(!fi_hmac(a,key,n,b,8,mac)){fi_wipe(mac,sizeof mac);fi_wipe(b,sizeof b);return false;}
    unsigned off=mac[fi_digest_size(a)-1]&15;
    uint32_t x=(uint32_t)be(mac+off,4)&0x7fffffff,mod=1;
    for(unsigned i=0;i<digits;i++)mod*=10;
    *code=x%mod;
    fi_wipe(b,sizeof b);fi_wipe(mac,sizeof mac);
    return true;
}
