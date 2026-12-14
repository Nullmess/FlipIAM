#include "clock_editor.h"
#include "app_state.h"
#if defined(__arm__) && !defined(FI_NATIVE_LINKED)
#include "runtime/handoff.h"
#endif
#include "runtime/scope.h"
#include "modules/ui_api.h"
#include "modules/card_route_api.h"
#define FLIPIAM_VERSION "1.0.0"
#define TAG "FlipIAM"
/* Tailles cibles dérivées du compilo, lues par le rapport de build scellé */
#ifdef __arm__
__attribute__((used,section(".fi_budget")))
static const volatile uint32_t fi_budget[]={0x32424946u,sizeof(App),sizeof(Model),sizeof(PinJob),sizeof(FiHid),sizeof(FiBle),sizeof(FiNfc),sizeof(CardListener),sizeof(ProvisionCdc),PIN_STACK,FIDO_STACK,FI_MAX_ENTRIES*sizeof(FiEntryRef),FI_MAX_BACKUPS*FI_ID,sizeof(FiPiv),sizeof(FiOpenPgp),sizeof(FiChallenge)};
#endif
static const char* cats[]= {
    "FIDO","OATH","OTP","PIV","OpenPGP","SSH","Vault","PKI","Settings"
};
#include "icons.h"
static uint32_t now(void) {
    return furi_get_tick();
}
static uint32_t seconds_left(App* a,unsigned i) {
    if(i>=a->np||!a->deadline[i])return 0;
    int32_t d=(int32_t)(a->deadline[i]-now());
    return d>0?((uint32_t)d+a->tick_hz-1)/a->tick_hz:0;
}
static int profile_index(App* a) {
    for(size_t i=0;i<a->np;i++)if(!strcmp(a->active.id,a->profiles[i].id))return (int)i;
    return -1;
}
static void touch(App* a) {
    a->last=now();
}
static void provision_cdc_close(App* a){
    if(!a->provision_cdc)return;
    ProvisionCdc* c=a->provision_cdc;bool ble=c->ble;
    if(c->export_file){storage_file_close(c->export_file);storage_file_free(c->export_file);c->export_file=NULL;}
    if(c->upload_owned)(void)storage_common_remove(a->storage,c->upload_path);
    if(c->inventory){fi_wipe(c->inventory,c->export_offer.size);free(c->inventory);}
    fi_wipe(c,sizeof *c);c->closing=true;c->ble=ble;
    bool released;
    if(ble){WeaveBleResult r=a->weave.weave_ble_release(c);released=r==WeaveBleOk||r==WeaveBleNotOwner;}
    else {WeaveUsbResult r=a->weave.weave_usb_release(c);released=r==WeaveUsbOk||r==WeaveUsbNotOwner;}
    if(released){free(c);a->provision_cdc=NULL;}
}
static void job_release(App* a) {
    if(!a->job)return;
    fi_wipe(a->job,sizeof *a->job);
    if(a->job!=a->job_reserve)free(a->job);
    a->job=NULL;
}
static void refs_release(App* a){if(a->refs){fi_wipe(a->refs,FI_MAX_ENTRIES*sizeof *a->refs);free(a->refs);a->refs=NULL;}a->nr=0;}
static void backups_release(App* a){if(a->backups){fi_wipe(a->backups,FI_MAX_BACKUPS*sizeof *a->backups);free(a->backups);a->backups=NULL;}a->nb=0;}
static void lock(App* a) {
    fi_wipe(&a->export_offer,sizeof a->export_offer);
    a->export_offered_at=0;
    provision_cdc_close(a);
    fi_wipe(a->provision_key,sizeof a->provision_key);
    fi_wipe(a->provision_receipt,sizeof a->provision_receipt);a->provision_v2=false;
    a->provision_started=a->provision_review=0;
    fi_wipe(a->master,32);
    fi_wipe(&a->entry,sizeof a->entry);
    refs_release(a);
    fi_wipe(a->pin,sizeof a->pin);
    fi_wipe(a->first,sizeof a->first);
    fi_wipe(a->buffer,sizeof a->buffer);
    fi_wipe(&a->active,sizeof a->active);
    a->opened=false;
    a->has_code=false;
    a->code_value=0;
    fi_wipe(a->response,sizeof a->response);
    a->value_page=0;
    a->editing=false;
    a->clock_frozen=false;a->clock_draft=0;a->clock_field=0;
    a->screen=Home;
    a->selection=0;
    a->nr=0;
    backups_release(a);fi_wipe(a->backup,sizeof a->backup);
}
static void notify(App* a,const char* message,Screen ret) {
    fi_wipe(&a->export_offer,sizeof a->export_offer);a->export_offered_at=0;
    if(ret==Entries||ret==Dash){fi_wipe(&a->entry,sizeof a->entry);fi_wipe(a->response,sizeof a->response);a->has_code=false;a->code_value=0;a->value_page=0;}
    snprintf(a->message,sizeof a->message,"%s",message);
    a->return_to=ret;
    if(ret==Entries||ret==Dash)a->selection=ret==Dash?a->category:0;
    a->screen=Notice;
}
static bool reload(App* a) {
    /* Garder deadlines par session (ID) ; init nouveaux profils prudemment */
    size_t old=a->np;
    if(old>FI_MAX_PROFILES)return false;
    size_t bytes=old*sizeof(FiProfile);FiProfile* prev=NULL;
    if(bytes){
        if(memmgr_get_free_heap()<bytes+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<bytes+256u)return false;
        prev=malloc(bytes);if(!prev)return false;
        memcpy(prev,a->profiles,bytes);
    }
    uint32_t d[FI_MAX_PROFILES];
    memcpy(d,a->deadline,sizeof d);
    a->np=0;
    bool ok=fi_profiles(a->storage,a->profiles,FI_MAX_PROFILES,&a->np);
    for(size_t i=0;i<a->np;i++) {
        bool found=false;
        for(size_t j=0;j<old;j++)if(!strcmp(prev[j].id,a->profiles[i].id)) {
            a->deadline[i]=d[j];
            found=true;
            break;
        }
        if(!found) {
            FiMeta m;
            if(!fi_meta_read(a->storage,a->profiles[i].id,&m)) {
                ok=false;
                break;
            }
            uint32_t delay=fi_delay(m.failed);
            a->deadline[i]=delay?now()+delay*a->tick_hz:0;
        }
    }
    free(prev);
    if(!ok)a->np=0;
    a->storage_ok=ok;
    return ok;
}
/* Logo FlipIAM (assets/flipiam_icon.png). */
static const uint16_t brand_icon[10]={0x030,0x0FC,0x3FF,0x3CF,0x387,0x3CF,0x1CE,0x1FE,0x0FC,0x030};
static void draw_icon(Canvas* c,uint8_t i,int x,int y) {
    if(i<9) {
        for(unsigned yy=0;yy<12;yy++)for(unsigned xx=0;xx<12;xx++)if(icons[i][yy]&(1u<<xx))canvas_draw_dot(c,x+xx,y+yy);
    } else if(i==9) {
        canvas_draw_disc(c,x+6,y+3,3);
        canvas_draw_box(c,x+2,y+7,9,5);
    } else {
        canvas_draw_box(c,x+5,y+1,2,10);
        canvas_draw_box(c,x+1,y+5,10,2);
    }
}
static const char* keyboard_pages[]= {
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123",
    "abcdefghijklmnopqrstuvwxyz4567",
    "0123456789-_.@+:/=!?#$%&*()[];",
    "\"',<>\\^`{|}~000000000000000000"
};
#define KEYBOARD_PAGES (sizeof keyboard_pages/sizeof keyboard_pages[0])
static void center(Canvas* c,int y,const char* text) {
    canvas_draw_str_aligned(c,64,y,AlignCenter,AlignBottom,text);
}
static bool otp_family(const App* a){return a->category==1||a->category==2;}
static void fit(Canvas* c,char* text,unsigned width) {
    while(*text&&canvas_string_width(c,text)>width)text[strlen(text)-1]=0;
}
static FI_CODE_SECTION(".fi_draw") void draw(Canvas* c,void* ctx) {
    Model* m=ctx;
    canvas_clear(c);
    canvas_set_color(c,ColorBlack);
    canvas_set_font(c,FontSecondary);
    char temp[sizeof m->note];
    snprintf(temp,sizeof temp,"%s",m->title);
    fit(c,temp,96);
    if(m->screen==Home||m->screen==Dash){fit(c,temp,83);for(unsigned yy=0;yy<10;yy++)for(unsigned xx=0;xx<10;xx++)if(brand_icon[yy]&(1u<<xx))canvas_draw_dot(c,2+xx,1+yy);canvas_draw_str(c,14,10,temp);}
    else canvas_draw_str(c,3,10,temp);
    canvas_draw_str_aligned(c,125,10,AlignRight,AlignBottom,m->page);
    /* Cartes credentials ; espaces, pas de séparateurs horizontaux */
    if(!m->carousel&&m->screen!=ClockEdit)canvas_draw_line(c,0,12,127,12);
    if(m->carousel&&!m->long_value) {
        /* x du triangle = base, pas pointe ; garder chaque point à l'écran */
        canvas_draw_triangle(c,8,33,5,5,CanvasDirectionRightToLeft);
        canvas_draw_triangle(c,119,33,5,5,CanvasDirectionLeftToRight);
        if(m->screen==Entries){
            canvas_draw_disc(c,64,32,12);canvas_set_color(c,ColorWhite);canvas_draw_disc(c,64,32,10);
            canvas_set_color(c,ColorBlack);canvas_draw_box(c,59,31,11,3);canvas_draw_box(c,63,27,3,11);
            center(c,61,"OK Add");
        }else{
            snprintf(temp,sizeof temp,"%s",m->labels[0]);fit(c,temp,120);center(c,20,temp);
            canvas_set_font(c,m->code[0]>='0'&&m->code[0]<='9'?FontBigNumbers:FontPrimary);
            if(canvas_string_width(c,m->code)>104)canvas_set_font(c,FontPrimary);
            center(c,39,m->code);canvas_set_font(c,FontSecondary);
            if(m->period){
                /* Pill 84 x 7 sous les chiffres ; clamp progress, pas de forme largeur 0 */
                uint32_t remain=m->remain>m->period?m->period:m->remain;
                size_t fill=(80u*remain)/m->period;
                canvas_draw_rframe(c,22,44,84,7,3);
                if(fill>=3)canvas_draw_rbox(c,24,46,fill,3,1);
                else if(fill)canvas_draw_box(c,24,46,fill,3);
            }else if(m->note[0]){
                /* Garder prompts génération/reveal et erreurs horloge lisibles */
                snprintf(temp,sizeof temp,"%s",m->note);fit(c,temp,120);
                center(c,m->code[0]?49:35,temp);
            }
            center(c,61,"OK Options");
        }
    } else if(m->grid) {
        for(unsigned i=0;i<m->count;i++) {
            int x=2+(i%3)*42,y=15+(i/3)*24;
            bool sel=i==m->sel;
            canvas_set_color(c,ColorBlack);
            if(sel)canvas_draw_box(c,x,y,40,23);
            else canvas_draw_frame(c,x,y,40,23);
            canvas_set_color(c,sel?ColorWhite:ColorBlack);
            draw_icon(c,m->icon[i],x+14,y+2);
            if(m->barred[i]) {
                canvas_set_color(c,sel?ColorBlack:ColorWhite);
                canvas_draw_line(c,x+11,y+14,x+28,y+1);
                canvas_draw_line(c,x+11,y+15,x+28,y+2);
                canvas_set_color(c,sel?ColorWhite:ColorBlack);
                canvas_draw_line(c,x+11,y+15,x+28,y+1);
            }
            char t[FI_NAME];
            snprintf(t,sizeof t,"%s",m->labels[i]);
            fit(c,t,38);
            canvas_draw_str_aligned(c,x+20,y+21,AlignCenter,AlignBottom,t);
        }
    } else if(m->screen==ClockEdit) {
        if(m->pos==3){canvas_set_font(c,FontPrimary);center(c,37,"Default time");}
        else if(m->code[0]){
            /* Champs soulignés 0-2 heure, 4-6 date (jour, mois, année) */
            bool date=m->pos>=4&&m->pos<=6;const char* text=date?m->note:m->code;
            canvas_set_font(c,FontPrimary);center(c,25,m->note);
            canvas_set_font(c,FontBigNumbers);center(c,47,m->code);
            if(m->pos<3||date){
                unsigned field=date?m->pos-4u:m->pos,from=field*3u,len=date&&field==2?4u:2u;
                canvas_set_font(c,date?FontPrimary:FontBigNumbers);
                char prefix[8],part[5];memcpy(prefix,text,from);prefix[from]=0;memcpy(part,text+from,len);part[len]=0;
                int x=64-(int)canvas_string_width(c,text)/2+(int)canvas_string_width(c,prefix);
                canvas_draw_line(c,x,date?27:49,x+(int)canvas_string_width(c,part)-1,date?27:49);
            }
        }else center(c,37,"Check device clock");
        canvas_set_font(c,FontSecondary);
        canvas_draw_str(c,4,61,"Back Cancel");
        canvas_draw_str_aligned(c,124,61,AlignRight,AlignBottom,m->pos==7?"OK Edit":"OK Save");
    } else if(m->screen==Text) {
        canvas_draw_frame(c,1,14,126,12);
        snprintf(temp,sizeof temp,"%s",m->edit);
        fit(c,temp,119);
        canvas_draw_str(c,4,23,temp);
        for(unsigned i=0;i<30;i++) {
            int x=1+i%10*12,y=27+i/10*9;
            bool sel=m->sel==i;
            canvas_set_color(c,ColorBlack);
            if(sel)canvas_draw_box(c,x,y,12,9);
            canvas_set_color(c,sel?ColorWhite:ColorBlack);
            char v[2]= {
                keyboard_pages[m->keyboard][i],0
            };
            canvas_draw_str_aligned(c,x+6,y+8,AlignCenter,AlignBottom,v);
        }
        const char* keys[]= {
            "ABC","Space","Del","Save"
        };
        for(unsigned i=0;i<4;i++) {
            int x=1+(int)i*32;
            bool sel=m->sel==30+i;
            canvas_set_color(c,ColorBlack);
            if(sel)canvas_draw_box(c,x,54,i==3?24:30,10);
            canvas_set_color(c,sel?ColorWhite:ColorBlack);
            canvas_draw_str_aligned(c,x+(i==3?12:15),62,AlignCenter,AlignBottom,keys[i]);
        }
    } else if(m->screen==Busy) {
        /* Progress KDF réel ; transaction stockage finale reste indéterminée */
        static const int8_t dx[]={0,8,11,8,0,-8,-11,-8};
        static const int8_t dy[]={-11,-8,0,8,11,8,0,-8};
        center(c,23,m->note);
        for(unsigned i=0;i<8;i++) {
            unsigned age=(m->animation+8-i)%8;
            if(age<3)canvas_draw_disc(c,64+dx[i],40+dy[i],age==0?3:2);
            else canvas_draw_dot(c,64+dx[i],40+dy[i]);
        }
        if(!strcmp(m->note,"Finding credential")||!strcmp(m->note,"Preparing FIDO"))center(c,62,"Please wait");
        else if(m->progress==100)center(c,62,"Finalizing...");
        else {
            char progress[20];
            snprintf(progress,sizeof progress,"KDF %u%%",(unsigned)m->progress);
            center(c,62,progress);
        }
    } else if(m->screen==ProvisionWait||m->screen==ProvisionApprove||m->screen==ProvisionSend) {
        canvas_set_font(c,FontKeyboard);
        for(unsigned i=0;i<3;i++)center(c,25+i*10,m->line[i]);
        canvas_set_font(c,FontSecondary);
        center(c,62,m->screen==ProvisionSend?"Back Close":m->screen==ProvisionWait?m->note:m->note[0]?m->note:"Back Deny   OK Import");
    } else if(m->screen==FidoApprove) {
        center(c,22,m->note);
        canvas_set_font(c,FontKeyboard);
        for(unsigned i=0;i<4;i++)canvas_draw_str(c,3,30+i*8,m->line[i]);
        canvas_set_font(c,FontSecondary);
        center(c,63,"Back Deny   OK Allow");
    } else if(m->screen==Pin||m->screen==FidoPin) {
        center(c,23,m->note);
        for(unsigned i=0;i<6;i++) {
            int x=8+19*i;
            canvas_set_color(c,ColorBlack);
            if(i==m->pos)canvas_draw_box(c,x,28,17,17);
            else canvas_draw_frame(c,x,28,17,17);
            canvas_set_color(c,i==m->pos?ColorWhite:ColorBlack);
            char t[2]= {
                m->pin[i],0
            };
            canvas_draw_str_aligned(c,x+8,41,AlignCenter,AlignBottom,t);
        }
        canvas_set_color(c,ColorBlack);
        canvas_draw_triangle(c,16+19*m->pos,25,3,3,CanvasDirectionBottomToTop);
        canvas_draw_triangle(c,16+19*m->pos,48,3,3,CanvasDirectionTopToBottom);
        center(c,61,"OK Confirm");
    } else if(m->screen==Notice||m->screen==Lockout||m->screen==ConfirmDelete||m->screen==RestoreConfirm||m->screen==KeyboardWait||m->screen==KeyboardSend) {
        snprintf(temp,sizeof temp,"%s",m->note);
        char* second=strchr(temp,'\n');
        if(second) *second++=0;
        fit(c,temp,124);
        center(c,29,temp);
        if(second) {fit(c,second,124);center(c,43,second);}
        if(m->screen==Lockout) {
            canvas_set_font(c,FontPrimary);
            center(c,45,m->code);
            canvas_set_font(c,FontSecondary);
        }
        center(c,61,m->screen==ConfirmDelete?"Back Cancel   OK Delete":m->screen==RestoreConfirm?"Back Cancel   OK Confirm":m->screen==KeyboardWait?"Up/Down Layout OK Type":m->screen==KeyboardSend?"Back Cancel":m->screen==Notice&&m->line[0][0]?m->line[0]:"OK / Back");
    } else if(m->screen==Entry) {
        if(m->long_value) {
            if(m->carousel){snprintf(temp,sizeof temp,"%s",m->labels[0]);fit(c,temp,120);center(c,20,temp);}
            canvas_set_font(c,FontKeyboard);
            for(unsigned i=0;i<3;i++)canvas_draw_str(c,3,(m->carousel?30:25)+i*10,m->line[i]);
            canvas_set_font(c,FontSecondary);
            center(c,61,m->note);
        } else if(m->period) {
            canvas_set_font(c,FontPrimary);
            center(c,37,m->code);
            canvas_set_font(c,FontSecondary);
            canvas_draw_frame(c,8,43,112,6);
            canvas_draw_box(c,10,45,(108*m->remain)/m->period,2);
            center(c,60,m->note);
        } else {
            center(c,29,m->code);
            center(c,43,m->note);
            center(c,61,"OK Options");
        }
    }
    else {
        for(unsigned i=0;i<m->count;i++) {
            int y=15+i*12;
            canvas_set_color(c,ColorBlack);
            if(i==m->sel)canvas_draw_box(c,1,y,126,12);
            canvas_set_color(c,i==m->sel?ColorWhite:ColorBlack);
            snprintf(temp,sizeof temp,"%s",m->line[i]);
            fit(c,temp,m->right[i][0]?85:120);
            canvas_draw_str(c,5,y+9,temp);
            canvas_draw_str_aligned(c,123,y+9,AlignRight,AlignBottom,m->right[i]);
        }
    }
}
static bool vault_active(const App* a){return a->opened&&fi_vault_native_state(a->storage,a->active.id,a->entry_id,a->master)==FI_VAULT_READY;}

static bool provision_cdc_available(const App* a){return a->weave.usb&&a->weave.weave_usb_acquire&&a->weave.weave_usb_release&&a->weave.weave_usb_receive&&a->weave.weave_usb_transmit&&a->weave.weave_usb_connected;}
static bool provision_ble_available(const App* a){
    return a->weave.ble&&a->weave.weave_ble_acquire_ex&&a->weave.weave_ble_release&&a->weave.weave_ble_state&&a->weave.weave_ble_receive&&a->weave.weave_ble_update;
}
static bool export_offer_live(const App* a){
    return a->export_offer.kind&&a->opened&&!a->hid&&!a->nfc&&!a->ble&&!a->card&&!a->broker_active&&!a->pin_worker&&!a->usb_keyboard.leased&&!a->provision_cdc&&a->tick_hz&&
        (uint32_t)(now()-a->export_offered_at)<120u*a->tick_hz&&(!a->auto_lock||(uint32_t)(now()-a->last)<a->auto_lock*a->tick_hz);
}
static bool oath_kind(uint8_t kind){return kind==FI_TOTP||kind==FI_HOTP;}
static bool secret_kind(uint8_t kind){return kind==FI_SECRET||kind==FI_STATIC;}
static bool vault_test_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->opened&&secret_kind(a->entry.kind)&&!a->hid&&!a->card&&!a->broker_active&&!a->usb_keyboard.leased&&fi_weave_vault_available(&a->weave);
#else
    (void)a;return false;
#endif
}
static bool typing_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->weave.usb&&a->weave.weave_usb_acquire_ex&&!a->hid&&!a->card&&(secret_kind(a->entry.kind)||a->entry.kind==FI_TOTP||a->entry.kind==FI_HOTP||(a->entry.kind==FI_YUBICO&&fi_yubico_available(&a->weave)));
#else
    (void)a;return false;
#endif
}
static uint32_t milliseconds(App* a){return (uint32_t)((uint64_t)now()*1000u/a->tick_hz);}
static bool category_match(unsigned category,uint8_t kind){
    return (category==0&&kind==FI_FIDO)||(category==5&&kind==FI_SSH_SK)||
           (category==1&&(kind==FI_TOTP||kind==FI_HOTP))||
           (category==2&&(kind==FI_STATIC||kind==FI_CHALLENGE||kind==FI_YUBICO))||
           (category==6&&kind==FI_SECRET)||(category==7&&kind==FI_PKI)||(category==3&&kind==FI_PIV)||(category==4&&kind==FI_OPENPGP);
}
static void hide_value(App* a){a->has_code=false;a->code_value=0;a->value_page=0;fi_wipe(a->response,sizeof a->response);}
static void long_value(Model* m,const uint8_t* data,size_t size,unsigned page){
    /* FontKeyboard = police compacte à chasse fixe ; 16 car par ligne */
    const unsigned per_page=48;
    unsigned pages=(unsigned)((size+per_page-1)/per_page);
    if(!pages)return;
    if(page>=pages)page=pages-1;
    m->long_value=true;
    snprintf(m->page,sizeof m->page,"%u/%u",page+1,pages);
    for(unsigned row=0;row<3;row++){
        size_t offset=page*per_page+row*16;
        if(offset>=size)break;
        size_t n=size-offset;if(n>16)n=16;
        memcpy(m->line[row],data+offset,n);m->line[row][n]=0;
    }
    snprintf(m->note,sizeof m->note,"%s",pages>1?"Up/Down  OK Menu":"OK Menu");
}
static bool sk_category(const App* a){return a->category==0||a->category==5;}
static size_t filtered(App* a) {
    size_t n=0;
    for(size_t i=0;i<a->nr;i++)if(category_match(a->category,a->refs[i].kind))n++;
    return n;
}
static FiEntryRef* ref_at(App* a,size_t index) {
    for(size_t i=0;i<a->nr;i++)if(category_match(a->category,a->refs[i].kind)) {
        if(!index)return &a->refs[i];
        index--;
    }
    return NULL;
}
static unsigned otp_index(App* a){
    unsigned index=0;
    for(size_t i=0;i<a->nr;i++)if(category_match(a->category,a->refs[i].kind)){
        index++;if(!strcmp(a->entry_id,a->refs[i].id))return index;
    }
    return 0;
}
static void otp_select(App* a,unsigned index){
    FiEntryRef* r=index?ref_at(a,index-1):NULL;
    hide_value(a);fi_wipe(&a->entry,sizeof a->entry);fi_wipe(a->entry_id,sizeof a->entry_id);
    a->selection=0;a->screen=Entries;
    if(index&&r){memcpy(a->entry_id,r->id,FI_ID);
        if(fi_entry_read(a->storage,a->active.id,r->id,a->master,&a->entry)&&category_match(a->category,a->entry.kind))a->screen=Entry;
        else notify(a,"Read failed",Entries);
    }
}
static void list_model(Model* m,const char* const* list,size_t count,unsigned selected) {
    unsigned start=selected>=4?selected-3:0;
    m->count=0;
    m->sel=selected-start;
    for(size_t i=start;i<count&&m->count<4;i++)snprintf(m->line[m->count++],35,"%s",list[i]);
}
/* Formater seulement les largeurs OTP supportées, même si record malformé */
static void format_otp(char out[20], uint8_t digits, uint32_t code) {
    switch(digits) {
    case 6: snprintf(out,20,"%06lu",(unsigned long)code); break;
    case 7: snprintf(out,20,"%07lu",(unsigned long)code); break;
    case 8: snprintf(out,20,"%08lu",(unsigned long)code); break;
    default: out[0]=0; break;
    }
}
static bool fido_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->weave.usb&&a->weave.security;
#else
    (void)a;return false; /* Ne peut pas prouver la saisie physique */
#endif
}
static bool nfc_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->weave.nfc&&a->weave.security;
#else
    (void)a;return false;
#endif
}
static bool ble_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return a->weave.ble&&a->weave.security;
#else
    (void)a;return false;
#endif
}
static bool show_nfc(const App* a){return a->category==0&&(a->nfc||nfc_available(a));}
static bool show_ble(const App* a){return a->category==0&&(a->ble||ble_available(a));}
static bool pki_available(const App* a){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return fi_pki_available(&a->weave);
#else
    (void)a;return false;
#endif
}
/* Firmware de base, renvoie vers Weave au lieu d'une API absente */
static const char* weave_missing(const App* a,const char* fallback){return a->weave.recognized?fallback:"Requires Weave firmware";}
/* Sur Weave, Light mode libère la RAM du miroir d'écran */
static const char* low_ram(const App* a){return a->weave.recognized?"Low RAM\nUse Light mode":"Low RAM\nClose other apps";}
static bool challenge_available(const App* a){return fido_available(a)&&a->weave.weave_usb_ccid_notify;}
static bool piv_available(const App* a){return fido_available(a)&&pki_available(a)&&a->weave.weave_usb_ccid_notify;}
/* Observations numériques seules ; discovery capacité ≠ preuve d'opé */
static void hardware_snapshot(const App* a) {
    (void)a;
    FURI_LOG_I(TAG,"FIHW1 snapshot free=%lu largest=%lu stack=%lu hz=%lu recognized=%u version_ok=%u security_version=%lu caps=%lu kdf=%u oath=%u vault=%u keystore=%u hid=%u ccid=%u cdc=%u ble=%u nfc=%u",
        (unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block(),
        (unsigned long)furi_thread_get_stack_space(furi_thread_get_current_id()),(unsigned long)a->tick_hz,
        (unsigned)a->weave.recognized,(unsigned)a->weave.version_ok,(unsigned long)a->weave.security_version,
        (unsigned long)a->weave.capabilities,(unsigned)a->weave.kdf_mode,(unsigned)a->weave.oath,
        (unsigned)fi_weave_vault_available(&a->weave),(unsigned)a->weave.keystore,(unsigned)fido_available(a),
        (unsigned)piv_available(a),(unsigned)provision_cdc_available(a),(unsigned)ble_available(a),(unsigned)nfc_available(a));
}
#if defined(__arm__) || defined(FI_UI_DYNAMIC)
static const FiUiHooks ui_hooks;
#else
#include "modules/ui_render.inc"
#endif
static FI_CODE_SECTION(".fi_refresh") void refresh(App* a) {
    a->emergency_menu=false;
#if defined(__arm__) || defined(FI_UI_DYNAMIC)
    const FiUiModule* ui=NULL;
    /* Pas d'I/O loader/stockage pendant que le modèle GUI est verrouillé */
    if(fi_ui_cold_screen(a->screen)){
        ui=fi_modules_open_ui();
        if(!ui){if(a->screen==EntryMenu&&a->card){a->emergency_menu=true;a->selection=0;}else notify(a,"Menu unavailable\nCheck memory / module",a->opened?Dash:Home);}
    }
#endif
    Model* m=view_get_model(a->view);
    fi_wipe(m,sizeof *m);
    m->screen=a->screen;
    snprintf(m->title,sizeof m->title,"%s",a->opened?a->active.name:"FlipIAM");
    switch(a->screen) {
        case Home:case Dash: {
            bool home=a->screen==Home;
            size_t total=home?a->np+1:9;
            unsigned page=a->selection/6;
            snprintf(m->page,sizeof m->page,"%u/%u",page+1,(unsigned)((total+5)/6));
            m->grid=true;
            m->sel=a->selection%6;
            for(size_t i=page*6;i<total&&m->count<6;i++) {
                unsigned j=m->count++;
                m->icon[j]=home?(i==a->np?10:9):i;
                snprintf(m->labels[j],FI_NAME,"%s",home?(i==a->np?"":a->profiles[i].name):cats[i]);
                m->barred[j]=!home&&i!=1&&i!=2&&i!=6&&i!=8&&((i!=0&&i!=5)||(!fido_available(a)&&(i!=0||(!nfc_available(a)&&!ble_available(a)))))&&(i!=7||!pki_available(a))&&((i!=3&&i!=4)||!piv_available(a));
            }
            break;
        }
        case ClockEdit: {
            snprintf(m->title,sizeof m->title,"%s",a->clock_return==Settings?"UTC reference":"Local date & time");
            uint32_t t=a->clock_draft;bool valid=a->clock_frozen||fi_clock_editor_live(a,furi_hal_rtc_get_timestamp(),&t);
            if(valid){
                unsigned v=t%86400u,y,mo,d;snprintf(m->code,sizeof m->code,"%02u:%02u:%02u",v/3600u,v/60u%60u,v%60u);
                fi_clock_civil(t,&y,&mo,&d);snprintf(m->note,sizeof m->note,"%02u/%02u/%04u",d,mo,y);
            }
            m->pos=a->clock_frozen?a->clock_field:7;break;
        }
        case Text: {
            /* Champ affiche toujours la saisie locale ; offre distante = points après titre */
            if(__atomic_load_n(&a->remote.state,__ATOMIC_ACQUIRE)==RemoteWaiting) {
                m->animation=(uint8_t)(((uint64_t)now()*4/a->tick_hz)%4);
                static const char* const dots[]={"",".","..","..."};
                snprintf(m->title,sizeof m->title,"%s%s",a->text_header,dots[m->animation]);
            } else snprintf(m->title,sizeof m->title,"%s",a->text_header);
            m->sel=a->key_selection;
            m->keyboard=a->keyboard;
            size_t n=strlen(a->buffer),k=n>23?23:n;
            if(a->tp==TSecret||a->tp==TUri||a->tp==TEditSecret||a->tp==TChallenge||a->tp==TYubiPrivate) {
                memset(m->edit,'*',k);
                /* Jamais de secret partiel ds l'éditeur */
            } else memcpy(m->edit,a->buffer+n-k,k);
            m->edit[k]=0;
            break;
        }
        case FidoControl: {
            if(a->entry_id[0]&&fi_fido_kind(&a->entry))snprintf(m->title,sizeof m->title,"%s",a->entry.name);
            else snprintf(m->title,sizeof m->title,"Add %s",a->category==5?"SSH":"FIDO");
            const char* items[5]={a->hid&&!a->nfc&&!a->ble?"Stop USB listener":"Start USB listener"};
            unsigned count=1;
            if(show_nfc(a))items[count++]=a->nfc?"Stop NFC listener":"Start NFC (experimental)";
            if(show_ble(a)){items[count++]=a->ble?"Stop BLE listener":"Start BLE (FIDO2)";if(!a->ble)items[count++]="Start BLE (U2F)";}
            items[count++]="Back";list_model(m,items,count,a->selection);break;
        }
#include "modules/fido_model.inc"
        case Pin:snprintf(m->title,sizeof m->title,"%s",a->purpose==Create?a->name:a->active.id[0]?a->active.name:a->profiles[a->selection].name);
        snprintf(m->note,sizeof m->note,"%s",a->purpose==RestoreSource?"Backup PIN":(a->purpose==Create||(a->purpose==Change&&a->confirmed))?(a->first[0]?"Confirm PIN":"Create PIN"):"Enter PIN");
        m->pos=a->pos;
        for(unsigned i=0;i<6;i++)m->pin[i]=i==a->pos?a->pin[i]:'*';
        break;
        case Busy:
            if(!a->job)break;
            snprintf(m->title,sizeof m->title,"%s",a->job->operation==PinCreate?a->name:a->job->profile.name);
            snprintf(m->note,sizeof m->note,"%s",a->job->operation==PinCreate?"Creating profile":a->job->operation==PinRewrap?"Changing PIN":a->job->operation==PinExport?"Exporting backup":a->job->operation==PinRestore?"Restoring backup":a->job->operation==PinAgreement?"Preparing FIDO":a->job->operation==PinRoute?"Finding credential":(a->job->operation==PinFido||a->job->operation==PinFidoSign)?"Authorizing FIDO":a->job->operation==PinCard?(a->job->key_kind==FI_CHALLENGE?"Authorizing HMAC":a->job->key_kind==FI_OPENPGP?"Authorizing OpenPGP":"Authorizing PIV"):a->job->operation==PinPkiCreate?"Generating key":a->job->operation==PinPkiCsr?(a->job->public_export?"Exporting public key":"Signing CSR"):a->job->operation==PinCertImport?"Importing certificate":a->job->operation==PinCertExport?"Exporting certificate":a->job->operation==PinCertDelete?"Deleting certificate":a->job->operation==PinNativeDelete?"Deleting Weave key":a->job->operation==PinKeystoreCheck?"Checking Weave keys":(a->job->operation==PinVaultTest||a->job->operation==PinVaultCrud)?"Updating Weave Vault":"Verifying PIN");
            m->animation=(uint8_t)(((uint64_t)now()*8/a->tick_hz)%8);
            m->progress=(uint8_t)__atomic_load_n(&a->job->progress,__ATOMIC_RELAXED);
            break;
        case Lockout: {
            snprintf(m->title,sizeof m->title,"Locked");
            snprintf(m->note,sizeof m->note,"Too many attempts");
            int i=a->opened?profile_index(a):(int)a->selection;
            uint32_t t=i<0?0:seconds_left(a,i);
            snprintf(m->code,sizeof m->code,"%02lu:%02lu:%02lu",(unsigned long)(t/3600),(unsigned long)(t/60%60),(unsigned long)(t%60));
            break;
        }
        case ProvisionWait:
            snprintf(m->title,sizeof m->title,"%s",a->provision_cdc&&a->provision_cdc->upload_kind?"One-time upload key":a->provision_cdc&&a->provision_cdc->export_offer.kind?"One-time export key":"One-time QR key");
            for(unsigned i=0;i<16;i++)snprintf(m->line[i/8]+2*(i%8),3,"%02x",(unsigned)a->provision_key[i]);
            snprintf(m->line[2],35,"%s",a->provision_cdc?(a->provision_cdc->ble?"Connect Companion BLE":"Connect Companion CDC"):"Copy provision.fip");
            snprintf(m->note,sizeof m->note,"%s",a->provision_cdc?"Back Cancel":"Back Cancel   OK Read");break;
        case ProvisionSend:
            snprintf(m->title,sizeof m->title,"%s",a->provision_cdc&&a->provision_cdc->upload_kind?"Receiving file":a->provision_cdc&&a->provision_cdc->export_offer.kind?"Export in progress":"Import saved");
            snprintf(m->line[0],35,"%s",a->provision_cdc&&a->provision_cdc->upload_kind?"Staging only":a->provision_cdc&&a->provision_cdc->export_offer.kind?"Sending file":"Sending receipt");
            snprintf(m->line[1],35,"Wait for Companion");break;
        case ProvisionApprove:
            if(a->provision_cdc&&a->provision_cdc->upload_kind){
                snprintf(m->title,sizeof m->title,"Receive file?");
                snprintf(m->line[0],35,"%s",a->provision_cdc->upload_kind==FiExportBackup?"Encrypted backup":"Certificate DER");
                snprintf(m->line[1],35,"%u bytes",(unsigned)a->provision_cdc->export_left);
                snprintf(m->line[2],35,"%.24s",a->active.name);
                snprintf(m->note,sizeof m->note,"Back Deny   OK Receive");break;
            }
            if(a->provision_cdc&&a->provision_cdc->export_offer.kind){
                unsigned k=a->provision_cdc->export_offer.kind;
                snprintf(m->title,sizeof m->title,"Export file?");
                snprintf(m->line[0],35,"%s",k==FiExportBackup?"Encrypted backup":k==FiExportCertificate?"Certificate":k==FiExportCsr?"CSR":k==FiExportInventory?"Identity list":"Public key");
                snprintf(m->line[1],35,"%.16s",a->provision_cdc->export_offer.id);
                snprintf(m->line[2],35,"%.24s",a->active.name);
                snprintf(m->note,sizeof m->note,"Back Deny   OK Send");break;
            }
            snprintf(m->title,sizeof m->title,"Import %s?",a->entry.kind==FI_HOTP?"HOTP":"TOTP");
            snprintf(m->line[0],35,"%.16s",a->entry.name);
            snprintf(m->line[1],35,"%.8s",a->entry.name+16);
            snprintf(m->line[2],35,"%.24s",a->active.name);break;
        case Notice:
        if(!strncmp(a->message,"Requires Weave",14)||!strcmp(a->message,"Weave API unavailable")||!strcmp(a->message,"Protocol in development"))
            snprintf(m->title,sizeof m->title,"Unavailable");
        snprintf(m->note,sizeof m->note,"%s",a->message);
        if(export_offer_live(a))snprintf(m->line[0],35,"%s",provision_cdc_available(a)&&provision_ble_available(a)?"Left BLE  Right USB":provision_cdc_available(a)?"Right USB  OK Back":provision_ble_available(a)?"Left BLE  OK Back":"");
        break;
        case ConfirmDelete:snprintf(m->note,sizeof m->note,"Delete %s?",a->opened&&a->purpose==Remove?"profile":"entry");
        break;
        case Settings:case Backups:case RestoreMode:case RestoreConfirm:case AutoLock:case AddKind:case OathSetup:case Algorithm:case Digits:case OtpAlgorithm:case OtpDigits:case EntryMenu:
#if defined(__arm__) || defined(FI_UI_DYNAMIC)
            if(ui)ui->render(a,m,&ui_hooks);
            else if(a->emergency_menu){snprintf(m->title,sizeof m->title,"Low memory");m->count=1;snprintf(m->line[0],35,"Stop CCID listener");}
#else
            render_cold(a,m);
#endif
            break;
        case KeyboardWait:
            snprintf(m->title,sizeof m->title,"USB keyboard");
            snprintf(m->note,sizeof m->note,"%s\n%s",a->usb_keyboard.state==FiKeyboardReady?"Focus target field":"Connect USB host",fi_keyboard_layout_name(a->usb_keyboard.layout));break;
        case KeyboardSend:
            snprintf(m->title,sizeof m->title,"USB keyboard");
            snprintf(m->note,sizeof m->note,"%s",a->usb_keyboard.state==FiKeyboardClosing?"Restoring USB mode":"Typing credential...");break;
        case Entries: {
            snprintf(m->title,sizeof m->title,"%s",cats[a->category]);
            if(otp_family(a)){m->carousel=true;snprintf(m->page,sizeof m->page,"1/%u",(unsigned)filtered(a)+1u);snprintf(m->line[0],35,"+ Add");break;}
            unsigned start=a->selection>=4?a->selection-3:0;
            m->sel=a->selection-start;
            for(unsigned i=start;i<filtered(a)+1u&&m->count<4;i++) {
                FiEntryRef* r=i?ref_at(a,i-1):NULL;
                unsigned j=m->count++;
                snprintf(m->line[j],35,"%s",r?r->name:"+ Add");
                if(r)snprintf(m->right[j],10,"%s",r->kind==FI_TOTP?"TOTP":r->kind==FI_HOTP?"HOTP":r->kind==FI_STATIC?"Static":r->kind==FI_CHALLENGE?"HMAC":r->kind==FI_YUBICO?"Yubico":r->kind==FI_FIDO?"FIDO":r->kind==FI_SSH_SK?"SK":r->kind==FI_PKI?"PKI":r->kind==FI_PIV?"PIV":r->kind==FI_OPENPGP?"PGP":"Secret");
            }
            break;
        }
        case Entry:snprintf(m->title,sizeof m->title,"%s",a->entry.name);
        if(otp_family(a)){
            m->carousel=true;
            snprintf(m->labels[0],sizeof m->labels[0],"%s",a->entry.name);
            snprintf(m->title,sizeof m->title,"%s",cats[a->category]);
            snprintf(m->page,sizeof m->page,"%u/%u",otp_index(a)+1u,(unsigned)filtered(a)+1u);
        }
        if(a->entry.kind==FI_TOTP) {
            uint32_t ts=furi_hal_rtc_get_timestamp(),code,remaining;uint64_t counter;
            bool clock_ok=fi_totp_corrected_window(&a->totp_high_water,ts,a->clock_correction,&a->entry,&counter,&remaining);
            if(clock_ok&&fi_weave_otp(&a->weave,a->entry.alg,a->entry.key,a->entry.key_len,counter,a->entry.digits,&code)) {
                format_otp(m->code,a->entry.digits,code);
                m->period=a->entry.period;
                m->remain=remaining;
                /* RTC = heure locale ; sans réf UTC le code est faux */
                if(a->clock_configured)snprintf(m->note,sizeof m->note,"%lus   OK Options",(unsigned long)m->remain);
                else snprintf(m->note,sizeof m->note,"%lus  Set UTC in Settings",(unsigned long)m->remain);
            } else snprintf(m->note,sizeof m->note,"%s",!clock_ok?"Check device clock":"OTP generation failed");
        } else if(a->entry.kind==FI_HOTP) {
            if(a->has_code)format_otp(m->code,a->entry.digits,a->code_value);
            else snprintf(m->note,sizeof m->note,"Up: generate");
        } else if((a->entry.kind==FI_FIDO||a->entry.kind==FI_SSH_SK)) {
            snprintf(m->code,sizeof m->code,"%s",a->entry.alg==FI_FIDO_EDDSA_ALG?"Ed25519":a->entry.alg==FI_FIDO_U2F_ALG?"U2F":"ES256");snprintf(m->note,sizeof m->note,"%s",fi_keystore_ref(&a->entry)?(!fi_keystore_ready(&a->entry)?"Weave key pending":"Weave security key"):a->entry.reserved[0]==FI_FIDO_RESIDENT?"Discoverable key":a->entry.kind==FI_SSH_SK?"SSH security key":"USB authentication");
        } else if(a->entry.kind==FI_PKI||a->entry.kind==FI_PIV||a->entry.kind==FI_OPENPGP) {
            snprintf(m->code,sizeof m->code,"%s",fi_rsa_width(&a->entry)==256?(fi_keystore_ref(&a->entry)?"RSA-2048 / Weave":"RSA-2048"):fi_rsa_width(&a->entry)==384?(fi_keystore_ref(&a->entry)?"RSA-3072 / Weave":"RSA-3072"):a->entry.kind==FI_OPENPGP&&a->entry.reserved[0]==FI_PGP_ED25519?(fi_keystore_ref(&a->entry)?"Ed25519 / Weave":"Ed25519"):fi_keystore_ref(&a->entry)?"P-256 / Weave":"P-256");snprintf(m->note,sizeof m->note,"%s",fi_keystore_ref(&a->entry)&&!fi_keystore_ready(&a->entry)?"Weave key pending":a->entry.kind==FI_PIV?fi_piv_role_name(a->entry.alg):a->entry.kind==FI_OPENPGP?(a->entry.alg==FI_PGP_DEC?"OpenPGP decryption":a->entry.alg==FI_PGP_AUTH?"OpenPGP authentication":"OpenPGP signing key"):fi_keystore_ref(&a->entry)?"Weave signing key":"Private signing key");
        } else if(a->entry.kind==FI_YUBICO) {
            if(!fi_yubico_available(&a->weave))snprintf(m->note,sizeof m->note,"%s",weave_missing(a,"Requires Weave Security"));
            else if(a->has_code)long_value(m,(const uint8_t*)a->response,strlen(a->response),a->value_page);
            else snprintf(m->note,sizeof m->note,"Up: generate");
        } else if(a->entry.kind==FI_CHALLENGE) {
            if(a->has_code)long_value(m,(const uint8_t*)a->response,40,a->value_page);
            else snprintf(m->note,sizeof m->note,"Up: challenge");
        } else {
            if(a->has_code)long_value(m,a->entry.key,a->entry.key_len,a->value_page);
            else {snprintf(m->code,sizeof m->code,"********");snprintf(m->note,sizeof m->note,"%s",otp_family(a)?"Up: reveal":"Right: reveal");}
        }
        break;
    }
    a->rendered_screen=a->screen;a->rendered_selection=a->selection;
    view_commit_model(a->view,true);
#if defined(__arm__) || defined(FI_UI_DYNAMIC)
    if(ui)fi_modules_close_ui();
#endif
}
static void pin_reset(App* a) {
    memset(a->pin,'0',6);
    a->pin[6]=0;
    a->pos=0;
    a->screen=Pin;
}
static void start_pin(App* a,Purpose p) {
    a->purpose=p;
    a->confirmed=false;
    fi_wipe(a->first,sizeof a->first);
    int i=a->opened?profile_index(a):(int)a->selection;
    if(p!=Create&&i>=0&&seconds_left(a,i)) {
        a->screen=Lockout;
        return;
    }
    pin_reset(a);
}
static void remote_callback(const WeaveResponse* r,void* ctx) {
    App* a=ctx;
    uint8_t next=RemoteFailed;
    if(r&&r->status==WeaveStatusDenied)next=RemoteDenied;
    else if(r&&r->status==WeaveStatusOffline)next=RemoteOffline;
    else if(r&&r->status==WeaveStatusTimeout)next=RemoteTimeout;
    else if(r&&r->status==WeaveStatusOk&&r->data&&r->size&&r->size<=sizeof a->remote.data&&!r->more&&
            __atomic_load_n(&a->remote.state,__ATOMIC_ACQUIRE)==RemoteWaiting) {
        bool ascii=true;
        for(size_t i=0;i<r->size;i++)if(r->data[i]<0x20||r->data[i]>0x7e)ascii=false;
        if(ascii){memcpy(a->remote.data,r->data,r->size);a->remote.size=(uint8_t)r->size;next=RemoteDone;}
    }
    /* Requête abandonnée libère le slot seul ; son texte jamais utilisé */
    if(__atomic_load_n(&a->remote.state,__ATOMIC_ACQUIRE)==RemoteAbandoned)next=RemoteIdle;
    __atomic_store_n(&a->remote.state,next,__ATOMIC_RELEASE);
}
static bool remote_secret_purpose(TextPurpose p) {
    return p==TSecret||p==TUri||p==TEditSecret||p==TChallenge||p==TYubiPrivate;
}
static void remote_forget(App* a) {
    fi_wipe(a->remote.data,sizeof a->remote.data);a->remote.size=0;
    uint8_t s=__atomic_load_n(&a->remote.state,__ATOMIC_ACQUIRE);
    if(s==RemoteWaiting) {
        /* Cancel aussi côté Flipper ; mailbox libérée, prompt phone/PC expire */
        bool released=false;
        if(a->weave.weave_context_release){
            Weave* weave=furi_record_open(RECORD_WEAVE);
            released=a->weave.weave_context_release(weave,a,300);
            furi_record_close(RECORD_WEAVE);
        }
        __atomic_store_n(&a->remote.state,released?RemoteIdle:RemoteAbandoned,__ATOMIC_RELEASE);
    }
    else if(s!=RemoteAbandoned)__atomic_store_n(&a->remote.state,RemoteIdle,__ATOMIC_RELEASE);
}
/* silent true pour offre auto ; false pour retry explicite (touche Phone) */
/* Toujours silencieux (pas de retry explicite) ; remote_poll retente seul */
static void remote_request(App* a) {
    if(!a->weave.input||!a->weave.weave_input_request)return;
    uint8_t s=__atomic_load_n(&a->remote.state,__ATOMIC_ACQUIRE);
    if(s==RemoteWaiting||s==RemoteAbandoned)return;
    size_t max=a->text_capacity>1?a->text_capacity-1u:0;
    if(max>sizeof a->remote.data)max=sizeof a->remote.data;
    if(sizeof a->buffer-1u<max)max=sizeof a->buffer-1u;
    char prompt[49];size_t n=0;
    for(const char* p=a->text_header;*p&&n<sizeof prompt-1u;p++)if(*p>=0x20&&*p<=0x7e)prompt[n++]=*p;
    prompt[n]=0;if(!n)strcpy(prompt,"Flipper input");
    if(!max){return;}
    __atomic_store_n(&a->remote.state,RemoteWaiting,__ATOMIC_RELEASE);
    Weave* weave=furi_record_open(RECORD_WEAVE);
    WeaveStatus status=a->weave.weave_input_request(weave,prompt,remote_secret_purpose(a->tp)?WeaveInputSecret:WeaveInputText,
        max,remote_callback,a);
    furi_record_close(RECORD_WEAVE);
    if(status==WeaveStatusOk){a->remote.issued=1;a->remote.attempted=true;return;}
    __atomic_store_n(&a->remote.state,RemoteIdle,__ATOMIC_RELEASE);
}
static void remote_poll(App* a) {
    uint8_t s=__atomic_load_n(&a->remote.state,__ATOMIC_ACQUIRE);
    bool live=a->editing&&a->screen==Text;
    if(s>=RemoteDone&&s!=RemoteAbandoned) {
        /* Saisie locale prime toujours ; réponse tardive phone/PC jetée sans commentaire */
        if(s==RemoteDone&&live&&!a->buffer[0]) {
            size_t n=a->remote.size;
            if(n<sizeof a->buffer&&n<a->text_capacity) {
                memcpy(a->buffer,a->remote.data,n);a->buffer[n]=0;
                a->key_selection=34;
            }
            refresh(a);
        } else if(s!=RemoteDone&&live&&!a->buffer[0]) {
            notify(a,s==RemoteDenied?"Cancelled on phone or PC":s==RemoteOffline?"Phone or PC disconnected":s==RemoteTimeout?"No answer from phone or PC":"Remote input failed",Text);
            refresh(a);
        }
        fi_wipe(a->remote.data,sizeof a->remote.data);a->remote.size=0;
        __atomic_store_n(&a->remote.state,RemoteIdle,__ATOMIC_RELEASE);
        s=RemoteIdle;
    }
    /* Retente offre silencieuse ~2 s si offline ; coût nul sans transport */
    if(live&&!a->remote.attempted&&s==RemoteIdle&&a->weave.input&&!a->buffer[0]) {
        uint32_t t=milliseconds(a);
        if(!a->remote.retry_at||t-a->remote.retry_at>=2000u) {
            a->remote.retry_at=t?t:1;
            remote_request(a);
        }
    }
}
static void text_start(App* a,TextPurpose p,const char* header,const char* initial,size_t cap) {
    remote_forget(a); /* Annuler requête orpheline d'un champ précédent */
    a->editing=true;
    a->tp=p;
    fi_wipe(a->buffer,sizeof a->buffer);
    if(initial)snprintf(a->buffer,sizeof a->buffer,"%s",initial);
    a->text_capacity=cap;
    a->keyboard=0;
    a->key_selection=0;
    snprintf(a->text_header,sizeof a->text_header,"%s",header);
    a->screen=Text;
    a->remote.attempted=false;a->remote.retry_at=0;
    /* Offre le companion direct ; saisie Flipper reste possible, rien ne bloque */
    remote_request(a);
}
static bool load_entries(App* a) {
    if(!a->refs){
        size_t bytes=FI_MAX_ENTRIES*sizeof *a->refs;a->nr=0;
        if(memmgr_get_free_heap()<bytes+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<bytes+256u)return false;
        a->refs=calloc(FI_MAX_ENTRIES,sizeof *a->refs);if(!a->refs)return false;
    }
    if(fi_entries(a->storage,a->active.id,a->master,a->refs,FI_MAX_ENTRIES,&a->nr))return true;
    refs_release(a);return false;
}
static bool load_backups(App* a){
    backups_release(a);size_t bytes=FI_MAX_BACKUPS*sizeof *a->backups;
    if(memmgr_get_free_heap()<bytes+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<bytes+256u)return false;
    a->backups=calloc(FI_MAX_BACKUPS,sizeof *a->backups);if(!a->backups)return false;
    if(fi_backup_list(a->storage,a->backups,FI_MAX_BACKUPS,&a->nb))return true;
    backups_release(a);return false;
}
static void save_entry_as(App* a,bool edit) {
    char id[FI_ID]={0};
    if(edit)memcpy(id,a->entry_id,sizeof id);
    bool ok=(edit||a->nr<FI_MAX_ENTRIES)&&fi_entry_write(a->storage,a->active.id,id,a->master,&a->entry)&&load_entries(a);
    hide_value(a);
    fi_wipe(&a->entry,sizeof a->entry);
    a->selection=0;
    if(ok){a->screen=Entries;if(edit&&otp_family(a)){memcpy(a->entry_id,id,FI_ID);unsigned index=otp_index(a);if(index)otp_select(a,index);}
    }else notify(a,"Storage error / full",Dash);
}
static void save_entry(App* a){save_entry_as(a,false);}
static void vault_mutation_prompt(App* a,Purpose purpose){
    hide_value(a);start_pin(a,purpose);
    if(a->screen==Pin)notify(a,purpose==VaultCreate?"Create in Weave Vault?":purpose==VaultDelete?"Delete Weave secret?":"Update Weave Vault?",Pin);
}
/* Provisioning OATH hors ligne, 1 tentative ; host reçoit seulement secret 128 bits */
#include "modules/companion_files.inc"
static FI_CODE_SECTION(".fi_comp_setup") bool provision_live(const App* a){
    return a->opened&&!a->hid&&!a->nfc&&!a->ble&&!a->card&&!a->broker_active&&!a->pin_worker&&!a->usb_keyboard.leased&&a->tick_hz&&
        (uint32_t)(now()-a->provision_started)<FI_PROVISION_SECONDS*a->tick_hz&&
        (!a->auto_lock||(uint32_t)(now()-a->last)<a->auto_lock*a->tick_hz);
}
static FI_CODE_SECTION(".fi_comp_setup") void provision_clear(App* a){
    provision_cdc_close(a);
    fi_wipe(a->provision_key,sizeof a->provision_key);fi_wipe(&a->entry,sizeof a->entry);
    fi_wipe(a->provision_receipt,sizeof a->provision_receipt);a->provision_v2=false;
    a->provision_started=a->provision_review=0;
}
static FI_CODE_SECTION(".fi_comp_setup") void provision_finish(App* a,const char* message){
    char staged_note[45];
    Screen ret=a->provision_cdc&&(a->provision_cdc->export_offer.kind==FiExportBackup||a->provision_cdc->export_offer.kind==FiExportInventory)?Settings:Entries;
    if(a->provision_cdc&&a->provision_cdc->upload_kind){
        ret=Settings;ProvisionCdc* c=a->provision_cdc;
        if(c->upload_published&&c->upload_kind==FiExportBackup){
            const char* file=strrchr(c->upload_target,'/');
            snprintf(staged_note,sizeof staged_note,"%s\n%.21s",!strcmp(message,"Upload confirmed")?"Backup staged":"Backup receipt uncertain",file?file+1:"");message=staged_note;
        }else message=c->upload_published?(!strcmp(message,"Upload confirmed")?"Certificate staged; import locally":"Cert staged; receipt uncertain"):"Upload rejected / incomplete";
    }
    if(a->provision_cdc&&a->provision_cdc->export_offer.kind){
        if(a->screen==ProvisionSend&&strcmp(message,"Export confirmed"))message="Export incomplete";
        else if(!strcmp(message,"QR import cancelled"))message="Export cancelled";
        else if(!strcmp(message,"QR session expired"))message="Export session expired";
    }
    provision_clear(a);__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
    notify(a,message,ret);
}
/* Worker prend snapshot de l'export généré device, jamais un chemin host */
static FI_CODE_SECTION(".fi_comp_setup") void export_snapshot(PinJob* j,uint8_t kind){
    FiExportOffer* o=&j->export_offer;o->kind=kind;memcpy(o->id,j->backup,FI_ID);
    char path[112];bool ok=export_path(o,path);File* f=ok?storage_file_alloc(j->storage):NULL;
    bool opened=f&&storage_file_open(f,path,FSAM_READ,FSOM_OPEN_EXISTING);
    uint64_t n=opened?storage_file_size(f):0;uint8_t extra;
    ok=opened&&export_size_ok(kind,n)&&fi_sha256_read(export_hash_read,f,(size_t)n,o->hash)&&
        storage_file_read(f,&extra,1)==0&&storage_file_get_error(f)==FSE_OK&&storage_file_size(f)==n;
    if(opened&&!storage_file_close(f))ok=false;
    if(f)storage_file_free(f);
    if(ok)o->size=(uint16_t)n;else fi_wipe(o,sizeof *o);
}
#if defined(__arm__) || defined(FI_COMPANION_DYNAMIC)
#include "modules/companion_api.h"
static const FiCompanionHooks companion_hooks = {
    .now=now, .live=provision_live, .clear=provision_clear, .finish=provision_finish,
    .close=provision_cdc_close, .cdc_available=provision_cdc_available,
    .ble_available=provision_ble_available, .offer_live=export_offer_live,
    .load_entries=load_entries, .hide_value=hide_value, .notify=notify,
    .hash_read=fi_sha256_read, .backup_list=fi_backup_list,
};
static const FiCompanionModule* companion_prepare(App* a, Screen ret) {
    /* Jamais charger overlay si worker ou autre transport possède l'état */
    if(!a->opened||a->pin_worker||a->hid||a->nfc||a->ble||a->card||a->broker_active||a->usb_keyboard.leased||a->provision_cdc){
        notify(a,"Stop active listeners",ret);return NULL;
    }
    fi_modules_close_backup();fi_modules_close_fido();fi_modules_close_cards();
    const FiCompanionModule* m=fi_modules_open_companion();
    if(!m){notify(a,"Companion unavailable\nCheck memory / module",ret);return NULL;}
    m->bind(&companion_hooks);return m;
}
static void provision_start(App* a){const FiCompanionModule* m=companion_prepare(a,Entries);if(m)m->start(a);}
static void provision_cdc_start(App* a){const FiCompanionModule* m=companion_prepare(a,Entries);if(m)m->cdc_start(a);}
static void provision_ble_start(App* a){const FiCompanionModule* m=companion_prepare(a,Entries);if(m)m->ble_start(a);}
static void export_offer_start(App* a,bool ble){
    if(!export_offer_live(a))return;
    Screen ret=a->return_to;const FiCompanionModule* m=companion_prepare(a,ret);if(m)m->offer_start(a,ble);
}
static void upload_start(App* a,uint8_t kind,bool ble){const FiCompanionModule* m=companion_prepare(a,Settings);if(m)m->upload_start(a,kind,ble);}
static void provision_read(App* a){const FiCompanionModule* m=fi_modules_companion();if(m)m->read(a);else provision_finish(a,"Companion unavailable");}
static void provision_commit(App* a){const FiCompanionModule* m=fi_modules_companion();if(m)m->commit(a);else provision_finish(a,"Companion unavailable");}
static void provision_cdc_poll(App* a){const FiCompanionModule* m=fi_modules_companion();if(m)m->poll(a);else provision_finish(a,"Companion unavailable");}
static bool export_commit(App* a,ProvisionCdc* c){const FiCompanionModule* m=fi_modules_companion();return m&&m->export_commit(a,c);}
static bool upload_commit(App* a,ProvisionCdc* c){const FiCompanionModule* m=fi_modules_companion();return m&&m->upload_commit(a,c);}
static void companion_trim(App* a){
    /* Appels dispatcher seul, après retour overlay ; module gardé tant que lease active */
    if(!a->provision_cdc&&a->screen!=ProvisionWait&&a->screen!=ProvisionApprove&&a->screen!=ProvisionSend)fi_modules_close_companion();
}
#else
#include "modules/companion_impl.inc"
static void companion_trim(App* a){(void)a;}
#endif
/* Retour d'un runtime, rouvre la liste de l'entrée, après le PIN */
static FI_CODE_SECTION(".fi_text") void resume_finish(App* a) {
    bool same=a->resume_profile[0]&&!strcmp(a->resume_profile,a->active.id);
    fi_wipe(a->resume_profile,sizeof a->resume_profile);
    if(!same||!load_entries(a)){fi_wipe(a->resume_entry,sizeof a->resume_entry);return;}
    unsigned category=a->resume_kind==FI_SSH_SK?5u:a->resume_kind==FI_FIDO?0u:8u;
    for(size_t i=0;a->resume_entry[0]&&i<a->nr;i++)if(!strcmp(a->refs[i].id,a->resume_entry))
        for(unsigned c=0;c<8;c++)if(category_match(c,a->refs[i].kind)){category=c;break;}
    if(category<8){
        a->category=category;a->selection=0;a->screen=Entries;
        for(size_t index=0;a->resume_entry[0]&&ref_at(a,index);index++)
            if(!strcmp(ref_at(a,index)->id,a->resume_entry)){a->selection=(unsigned)index+1u;break;}
    }
    fi_wipe(a->resume_entry,sizeof a->resume_entry);
}
static FI_CODE_SECTION(".fi_text") void open_profile(App* a) {
    a->opened=true;
    a->screen=Dash;
    a->selection=0;
    FiMeta m;
    if(!fi_meta_read(a->storage,a->active.id,&m)) {
        lock(a);
        notify(a,"Storage error",Home);
        return;
    }
    a->auto_lock=m.auto_lock;
    touch(a);
    resume_finish(a);
}
#include "modules/card_slots.inc"

#if defined(__arm__) || defined(FI_CARD_ROUTE_DYNAMIC)
static void card_reset(void* ctx){
    CardListener* c=ctx;
    if(c->kind==FI_CHALLENGE){fi_challenge_reset(c->slots[c->primary].challenge);c->role=c->primary;c->private_response=false;c->ssh_app_selected=c->ssh_key_selected=false;}
    else fi_modules_card_reset(c);
}
static FiCardAction card_apdu(void* ctx,const uint8_t* apdu,size_t n,uint8_t* out,size_t* size){
    CardListener* c=ctx;
    if(c->kind==FI_CHALLENGE)return fi_challenge_apdu(c->slots[c->primary].challenge,apdu,n,out,size);
    return fi_modules_card_apdu(c,apdu,n,out,size);
}
#else
#include "modules/card_route.inc"
#endif
static FI_CODE_SECTION(".fi_transport") bool external_job(const App* a) {return a->pin_worker&&(a->job->operation==PinFido||a->job->operation==PinFidoSign||a->job->operation==PinCard||a->job->operation==PinRoute||a->job->operation==PinAgreement);}
static FI_CODE_SECTION(".fi_transport") bool external_pending(const App* a) {return (a->hid&&a->hid->pending)||(a->card&&a->card->ccid.pending);}
#include "modules/fido_broker_end.inc"
static FI_CODE_SECTION(".fi_transport") void modules_trim(App* a) {
    if(a->pin_worker)return;
    if(!a->broker_active&&(a->screen==Dash||a->screen==FidoControl))refs_release(a);
    companion_trim(a);
    fi_modules_close_backup();
    if(!a->hid)fi_modules_close_fido();
    if(!a->card||a->card->kind==FI_CHALLENGE)fi_modules_close_cards();
}
#include "modules/fido_session.inc"
static void pin_begin(App* a,PinOperation op,int index);
static FI_CODE_SECTION(".fi_transport") int u2f_hint_profile(App* a,const FiFidoRequest* q) {
    if(!a->storage_ok)return -1;
    int found=-1;
    for(size_t i=0;i<a->np;i++)if(fi_u2f_hint_match(a->storage,a->profiles[i].id,q->application_hash,q->ids[0])){
        if(found>=0)return -2; /* Ambigu, choix local explicite */
        found=(int)i;
    }
    return found;
}
#include "modules/fido_transport_api.h"
#if defined(__arm__) || defined(FI_FIDO_POLL_DYNAMIC)
static const FiFidoTransportHooks fido_hooks={
    .milliseconds=milliseconds,.broker_end=broker_end,.external_job=external_job,.pin_begin=pin_begin,
    .now=now,.seconds_left=seconds_left,.u2f_hint_profile=u2f_hint_profile,.profile_index=profile_index,.hide_value=hide_value,
};
static void hid_poll(App* a){if(a->hid)fi_modules_poll_fido(a,&fido_hooks);}
#else
#include "modules/fido_transport.inc"
#endif
#include "modules/card_engine.inc"
/* Revérifier deadline transport + lease avant saisie locale ou fin worker */
#include "modules/fido_broker_live.inc"
static FI_CODE_SECTION(".fi_pin_work") void pin_progress(void* context,uint32_t done,uint32_t total) {
    PinJob* j=context;
    __atomic_store_n(&j->progress,done*100u/total,__ATOMIC_RELAXED);
}
/* Deadline immuable interdit opé privée tardive ; commit durable jamais annulé */
static FI_CODE_SECTION(".fi_pin_work") bool job_live(PinJob* j) {
    if(__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED))return false;
    if(j->transport_timeout_ms&&(!j->transport_tick_hz||
       (uint32_t)((uint32_t)((uint64_t)now()*1000u/j->transport_tick_hz)-j->transport_started_ms)>=j->transport_timeout_ms)){
        __atomic_store_n(&j->cancelled,1,__ATOMIC_RELAXED);return false;
    }
    return true;
}
/* FVT1 = intent durable ; marker FVN1 auth = point de commit ; sinon récup jette la copie */
static FI_CODE_SECTION(".fi_pin_work") bool vault_native_read(void* context,const char* p,const char* id,const uint8_t master[32],FiEntry* e,bool commitment_only){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    return secret_kind(e->kind)&&(commitment_only?fi_weave_vault_load(context,p,id,master,(FiVaultValueKind)e->kind,e->key,e->key_len):fi_weave_vault_read(context,p,id,master,(FiVaultValueKind)e->kind,e->key,e->key_len));
#else
    (void)context;(void)p;(void)id;(void)master;(void)e;(void)commitment_only;return false;
#endif
}
static FI_CODE_SECTION(".fi_pin_work") FiVaultStageResult vault_entry_stage(PinJob* j,const char* id,FiVaultStageAction action){
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    FiEntry e={0};FiVaultStageResult r=FiVaultStageFailed;
    bool pending=fi_vault_pending(j->storage,j->profile.id);
    bool ok=pending?fi_vault_escrow_read(j->storage,j->profile.id,id,j->key,&e):fi_entry_read(j->storage,j->profile.id,id,j->key,&e);
    if(ok&&secret_kind(e.kind))r=fi_weave_vault_stage(j->kdf.provider,action,j->profile.id,id,j->key,(FiVaultValueKind)e.kind,e.key,e.key_len);
    fi_wipe(&e,sizeof e);return r;
#else
    (void)j;(void)id;(void)action;return FiVaultStageUnavailable;
#endif
}
static FI_CODE_SECTION(".fi_pin_work") bool vault_recover(PinJob* j){
    const char* p=j->profile.id;
    FiVaultJournal crud=fi_vault_crud_recover(j->storage,j->kdf.provider,fi_weave_vault_stage,p,j->key);
    if(crud!=FI_VAULT_NONE)return crud==FI_VAULT_READY;
    char id[FI_ID];FiVaultJournal state=fi_vault_journal_read(j->storage,p,j->key,id);
    if(state==FI_VAULT_NONE)return true;
    bool ok=false;
    if(state==FI_VAULT_READY&&fi_vault_native_recover_marker(j->storage,p,id,j->key)){
        FiVaultJournal active=fi_vault_native_state(j->storage,p,id,j->key);
        if(active==FI_VAULT_READY)ok=fi_vault_finalize(j->storage,p,id,j->key,true);
        else if(active==FI_VAULT_NONE)ok=vault_entry_stage(j,id,FiVaultStageDiscard)==FiVaultStageOk;
        if(ok)ok=fi_vault_journal_finish(j->storage,p,id,j->key);
    }
    fi_wipe(id,sizeof id);return ok;
}
static FI_CODE_SECTION(".fi_pin_work") FiVaultStageResult vault_test(PinJob* j){
    const char* p=j->profile.id;const char* id=j->entry_id;Storage* s=j->storage;
    if(fi_vault_pending(s,p)||!fi_vault_native_index_valid(s,p,j->key))return FiVaultStageFailed;
    FiVaultJournal active=fi_vault_native_state(s,p,id,j->key);
    if(active==FI_VAULT_ERROR)return FiVaultStageFailed;
    /* Ne jamais revendiquer un slot natif hors marker auth */
    FiVaultStageResult r=vault_entry_stage(j,id,FiVaultStageVerify);
    if(active==FI_VAULT_NONE&&r!=FiVaultStageMissing)return r==FiVaultStageOk?FiVaultStageConflict:r;
    if(active==FI_VAULT_READY&&r!=FiVaultStageOk)return r;
    if(!fi_vault_journal_begin(s,p,id,j->key))return FiVaultStageFailed;
    if(active==FI_VAULT_NONE){
        r=vault_entry_stage(j,id,FiVaultStageCopy);
        if(r!=FiVaultStageOk)return r;
    }
    /* Désactiver commit escrow auth avant suppression ; bloqué tant que journal pas vidé */
    j->vault_active=active==FI_VAULT_NONE;
    if(!j->vault_active&&!fi_vault_finalize(s,p,id,j->key,false))return FiVaultStageFailed;
    if(!fi_vault_native_set(s,p,id,j->key,j->vault_active))return FiVaultStageFailed;
    return vault_recover(j)?FiVaultStageOk:FiVaultStageFailed;
}
static FI_NOINLINE FI_CODE_SECTION(".fi_pin_work") int32_t pin_work(void* context) {
    PinJob* j=context;
    FURI_LOG_I(TAG,"FIHW1 worker_begin op=%u",(unsigned)j->operation);
    uint32_t start=now();
    (void)start; /* Logs désactivables à la compilation */
    if((j->operation==PinFido||j->operation==PinFidoSign||j->operation==PinCard||j->operation==PinRoute||j->operation==PinAgreement)&&!job_live(j)){
        j->result=FI_CONFLICT;fi_wipe(j->key,sizeof j->key);fi_wipe(j->pin,sizeof j->pin);
        FURI_LOG_I(TAG,"FIHW1 worker_end op=%u ticks=%lu stack=%lu",(unsigned)j->operation,(unsigned long)(uint32_t)(now()-start),(unsigned long)furi_thread_get_stack_space(furi_thread_get_current_id()));
        return 0;
    }
    switch(j->operation) {
        case PinCreate:
            j->result=fi_create_progress(j->storage,j->name,j->pin,&j->profile,j->key,pin_progress,j,&j->kdf)?FI_OK:FI_IO;
            break;
        case PinRewrap:
            j->result=fi_rewrap_progress(j->storage,j->profile.id,j->pin,j->key,pin_progress,j,&j->kdf)?FI_OK:FI_IO;
            break;
        case PinRestore:
            {
                FiRestoreMode mode=j->restore_mode;
                if(fi_weave_vault_available(j->kdf.provider)){
                    if(mode==FI_RESTORE_MERGE)mode=FI_RESTORE_NATIVE_MERGE;
                    else if(mode==FI_RESTORE_REPLACE)mode=FI_RESTORE_NATIVE_REPLACE;
                }
                j->result=fi_backup_restore(j->storage,j->profile.id,j->key,j->backup,j->pin,mode,pin_progress,j,&j->kdf);
                if(j->result==FI_OK&&!fi_vault_import_resume(j->storage,j->kdf.provider,fi_weave_vault_stage,j->profile.id,j->key))j->result=FI_IO;
            }
            break;
#include "modules/fido_worker_cases.inc"
#include "modules/card_worker.inc"
        case PinPkiCreate:case PinPkiCsr:
            j->result=fi_unlock_progress(j->storage,j->profile.id,j->pin,j->key,&j->failed,pin_progress,j,&j->kdf);
            if(j->result==FI_OK){
                bool ok=j->operation==PinPkiCreate?((((j->key_kind==FI_PKI||j->key_kind==FI_PIV)&&j->key_algorithm)||(j->key_kind==FI_OPENPGP&&j->key_algorithm>=FI_RSA_2048))?fi_pki_rsa_create_role(j->storage,j->kdf.provider,j->profile.id,j->key,j->name,j->key_kind,j->key_role,j->key_algorithm,&j->cancelled,j->entry_id):j->key_kind==FI_OPENPGP&&j->key_algorithm==FI_PGP_ED25519?fi_pgp_ed_create(j->storage,j->kdf.provider,j->profile.id,j->key,j->name,j->key_role,j->entry_id):fi_pki_create_role(j->storage,j->kdf.provider,j->profile.id,j->key,j->name,j->key_kind,j->key_role,j->entry_id)):(j->public_export?fi_keystore_export_public(j->storage,j->kdf.provider,j->profile.id,j->entry_id,j->key,j->backup):fi_pki_export_csr(j->storage,j->kdf.provider,j->profile.id,j->key,j->entry_id,j->backup));
                if(!ok)j->result=FI_IO;
            }break;
        case PinCertImport:case PinCertExport:case PinCertDelete:
            j->result=fi_unlock_progress(j->storage,j->profile.id,j->pin,j->key,&j->failed,pin_progress,j,&j->kdf);
            if(j->result==FI_OK){
                j->cert_ok=j->operation==PinCertImport?fi_pki_import_cert(j->storage,j->kdf.provider,j->profile.id,j->key,j->entry_id):j->operation==PinCertExport?fi_pki_export_cert(j->storage,j->kdf.provider,j->profile.id,j->key,j->entry_id,j->backup):fi_cert_remove(j->storage,j->profile.id,j->entry_id);
            }break;
        case PinKeystoreCheck:
        case PinNativeDelete:
        case PinVaultTest:
        case PinVaultCrud:
        case PinExport:
        case PinUnlock:
            j->result=fi_unlock_progress(j->storage,j->profile.id,j->pin,j->key,&j->failed,pin_progress,j,&j->kdf);
            if(j->result==FI_OK&&j->operation==PinUnlock&&(fi_vault_pending(j->storage,j->profile.id)||fi_vault_import_pending(j->storage,j->profile.id))){
                if((fi_vault_pending(j->storage,j->profile.id)&&!vault_recover(j))||!fi_vault_import_resume(j->storage,j->kdf.provider,fi_weave_vault_stage,j->profile.id,j->key)){j->vault_recovery_failed=true;fi_wipe(j->key,sizeof j->key);}
            }
            /* Reprise keystore reportée au prochain déverrouillage si la RAM manque. */
            if(j->result==FI_OK&&j->operation==PinUnlock&&!j->vault_recovery_failed&&j->kdf.provider&&((FiWeave*)j->kdf.provider)->keystore&&memmgr_get_free_heap()>=FIDO_HEAP_RESERVE){
                if(!fi_keystore_recover(j->storage,j->kdf.provider,j->profile.id,j->key)){j->result=FI_IO;fi_wipe(j->key,sizeof j->key);}
            }
            if(j->result==FI_OK&&j->operation==PinVaultTest)j->vault_result=vault_test(j);
            if(j->result==FI_OK&&j->operation==PinVaultCrud)j->cert_ok=fi_vault_crud(j->storage,j->kdf.provider,fi_weave_vault_stage,j->profile.id,j->entry_id,j->key,j->vault_mutation,&j->vault_entry);
            if(j->result==FI_OK&&j->operation==PinKeystoreCheck)j->cert_ok=fi_keystore_reconcile(j->storage,j->kdf.provider,j->profile.id,j->key,&j->ks_report);
            if(j->result==FI_OK&&j->operation==PinNativeDelete)j->cert_ok=fi_keystore_delete(j->storage,j->kdf.provider,j->profile.id,j->entry_id,j->key);
            if(j->operation==PinExport&&j->result==FI_OK&&!fi_backup_export(j->storage,j->profile.id,j->key,j->backup,NULL,NULL))j->result=FI_IO;
            break;
    }
    if(j->result==FI_OK){
        if(j->operation==PinExport)export_snapshot(j,FiExportBackup);
        else if(j->operation==PinPkiCsr)export_snapshot(j,j->public_export?FiExportSpki:FiExportCsr);
        else if(j->operation==PinCertExport&&j->cert_ok)export_snapshot(j,FiExportCertificate);
    }
    fi_wipe(j->pin,sizeof j->pin);
    const FiWeave* api=j->kdf.provider;
    (void)api;
    FURI_LOG_I(TAG,"PIN KDF: %s",api&&api->kdf_mode==FiKdfWeave?"Weave v4":"Native");
    FURI_LOG_I(TAG,"FIHW1 worker_end op=%u ticks=%lu stack=%lu",(unsigned)j->operation,(unsigned long)(uint32_t)(now()-start),(unsigned long)furi_thread_get_stack_space(furi_thread_get_current_id()));
    return 0;
}
static FI_NOINLINE FI_CODE_SECTION(".fi_pin_ui") void pin_begin(App* a,PinOperation op,int index) {
    if(a->pin_worker||a->job)return;
    bool card_setup=op==PinPkiCreate||op==PinPkiCsr||op==PinCertImport||op==PinCertExport;
    if(card_setup){
        /* Brouillon/ID entrée conservé ; liste reconstruite après création */
        if(op==PinPkiCreate&&!a->card)refs_release(a);
        if(!fi_modules_open_card_setup()){
            const char* reason=card_module_error();
            fi_wipe(a->pin,sizeof a->pin);fi_wipe(a->first,sizeof a->first);
            lock(a);notify(a,reason,Home);return;
        }
    }
    /* malloc Furi fatal en OOM ; réserver place pour stockage et GUI */
    bool recovery=index>=0&&(size_t)index<a->np&&fi_restore_pending(a->storage,a->profiles[index].id);
    bool maintenance=op==PinVaultTest||op==PinKeystoreCheck||
        (op==PinUnlock&&index>=0&&(size_t)index<a->np&&(fi_vault_pending(a->storage,a->profiles[index].id)||fi_vault_import_pending(a->storage,a->profiles[index].id)));
    /* Jeter seulement la liste reconstructible ; jamais entrée pending ni PIN */
    if(op==PinVaultCrud&&!recovery){
        refs_release(a);
        fi_modules_close_backup();
        FURI_LOG_I(TAG,"FIHW1 vault_crud free=%lu largest=%lu",(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    }
    if((op==PinExport||op==PinRestore||recovery||maintenance)&&!fi_modules_open_backup()) {
        fi_wipe(a->pin,sizeof a->pin);fi_wipe(a->first,sizeof a->first);
        if(external_pending(a)){broker_end(a,FI_CTAP_OTHER);return;}
        lock(a);notify(a,"Backup module unavailable\nCheck memory / SD",Home);return;
    }
    bool keystore_unlock=op==PinUnlock&&a->weave.keystore;
    bool vault_recovery=op==PinUnlock&&index>=0&&(size_t)index<a->np&&(fi_vault_pending(a->storage,a->profiles[index].id)||fi_vault_import_pending(a->storage,a->profiles[index].id));
    uint32_t stack=(keystore_unlock||vault_recovery||op==PinFido||op==PinCard||op==PinRoute||op==PinAgreement||op==PinRestore||op==PinExport||recovery||op==PinPkiCreate||op==PinPkiCsr||op==PinCertImport||op==PinCertExport||op==PinCertDelete||op==PinVaultTest||op==PinNativeDelete||op==PinVaultCrud||op==PinKeystoreCheck)?FIDO_STACK:PIN_STACK;
    uint32_t reserve=(vault_recovery||op==PinFido||op==PinCard||op==PinRoute||op==PinAgreement||op==PinRestore||op==PinExport||recovery||op==PinPkiCreate||op==PinPkiCsr||op==PinCertImport||op==PinCertExport||op==PinCertDelete||op==PinVaultTest||op==PinNativeDelete||op==PinVaultCrud||op==PinKeystoreCheck)?FIDO_HEAP_RESERVE:PIN_HEAP_RESERVE;
    /* Pile et job réservés au lancement ; reste à trouver la marge de travail */
    bool reserved=a->worker_reserve&&a->job_reserve&&stack<=FIDO_STACK;
    if(!reserved&&(memmgr_get_free_heap()<stack+reserve+sizeof(PinJob) ||
       memmgr_heap_get_max_free_block()<(stack>sizeof(PinJob)?stack:sizeof(PinJob))+256u)) {
        FURI_LOG_W(TAG,"FIHW1 worker_low_memory op=%u requested=%lu free=%lu largest=%lu",(unsigned)op,(unsigned long)stack,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
        if(op==PinRoute){a->screen=FidoProfiles;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);return;}
        if(op==PinFido||op==PinCard||op==PinAgreement){broker_end(a,FI_CTAP_OTHER);return;}
        lock(a);
        notify(a,low_ram(a),Home);
        return;
    }
    if(reserved&&memmgr_get_free_heap()<reserve){
        FURI_LOG_W(TAG,"FIHW1 worker_low_memory op=%u reserved free=%lu",(unsigned)op,(unsigned long)memmgr_get_free_heap());
        if(op==PinRoute){a->screen=FidoProfiles;__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);return;}
        if(op==PinFido||op==PinCard||op==PinAgreement){broker_end(a,FI_CTAP_OTHER);return;}
        lock(a);notify(a,low_ram(a),Home);return;
    }
    if(reserved){a->job=a->job_reserve;memset(a->job,0,sizeof *a->job);}
    else a->job=calloc(1,sizeof *a->job);
    if(!a->job){
        if(op==PinRoute||op==PinFido||op==PinCard||op==PinAgreement)broker_end(a,FI_CTAP_OTHER);
        else {lock(a);notify(a,low_ram(a),Home);}
        return;
    }
    if(!reserved&&(memmgr_heap_get_max_free_block()<stack+256u||memmgr_get_free_heap()<stack+reserve)){
        job_release(a);
        if(external_pending(a))broker_end(a,FI_CTAP_OTHER);
        else {lock(a);notify(a,low_ram(a),Home);}
        return;
    }
    PinJob* j=a->job;
    j->storage=a->storage;
    j->kdf=(FiKdfBackend){fi_weave_kdf,&a->weave};
    j->operation=op;
    j->result=FI_IO;
    if(op==PinFido||op==PinCard||op==PinRoute||op==PinAgreement){
        j->transport_tick_hz=a->tick_hz;
        j->transport_started_ms=op==PinCard?a->card->ccid.started:a->nfc?a->nfc->started:a->hid->request_at;
        j->transport_timeout_ms=op==PinCard?FI_CCID_REQUEST_TIMEOUT_MS:a->nfc?FI_NFC_DEADLINE_MS:FI_HID_REQUEST_TIMEOUT_MS;
    }
    memcpy(j->pin,a->pin,sizeof j->pin);
    if(op==PinCreate)memcpy(j->name,a->name,sizeof j->name);
    else if(op==PinRewrap||op==PinRestore) {
        j->profile=a->active;
        memcpy(j->key,a->master,sizeof j->key);
        if(op==PinRestore){memcpy(j->backup,a->backup,sizeof j->backup);j->restore_mode=a->restore_mode;}
    } else if(op!=PinAgreement)j->profile=a->profiles[index];
    if(op==PinFido||op==PinRoute)j->request=a->hid->request;
    if(op==PinRoute)memcpy(j->key,a->master,sizeof j->key);
#include "modules/card_job.inc"
    if(op==PinPkiCsr)j->public_export=fi_keystore_ref(&a->entry)&&a->entry.kind==FI_PIV&&a->entry.alg==FI_PIV_9D;
    if(op==PinPkiCreate){memcpy(j->name,a->entry.name,sizeof j->name);j->key_kind=a->entry.kind;j->key_role=a->entry.alg;j->key_algorithm=a->entry.reserved[0];}
    if(op==PinPkiCsr||op==PinCertImport||op==PinCertExport||op==PinCertDelete||op==PinVaultTest||op==PinNativeDelete)memcpy(j->entry_id,a->entry_id,sizeof j->entry_id);
    if(op==PinVaultCrud){
        j->vault_mutation=a->purpose==VaultCreate?FI_VAULT_CREATE:a->purpose==VaultDelete?FI_VAULT_DELETE:FI_VAULT_UPDATE;
        if(j->vault_mutation!=FI_VAULT_CREATE)memcpy(j->entry_id,a->entry_id,FI_ID);
        j->vault_entry=a->entry;
        /* Garder la valeur saisie pour retry PIN raté seul ; worker wipe au join */
    }
    fi_wipe(a->pin,sizeof a->pin);
    fi_wipe(a->first,sizeof a->first);
    a->screen=Busy;
    if(op==PinFido||op==PinCard||op==PinRoute||op==PinAgreement)__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
    refresh(a);
    FURI_LOG_I(TAG,"FIHW1 worker_alloc op=%u requested=%lu free=%lu largest=%lu",(unsigned)op,(unsigned long)stack,(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    if(reserved){a->pin_worker=a->worker_reserve;furi_thread_set_context(a->pin_worker,j);}
    else a->pin_worker=furi_thread_alloc_ex("FlipIAM PIN",stack,pin_work,j);
    furi_thread_set_priority(a->pin_worker,FuriThreadPriorityNormal);
    furi_thread_start(a->pin_worker);
}
/* Poll depuis dispatcher ; jamais enqueue fin depuis worker ; join avant lecture job */
static FI_NOINLINE FI_CODE_SECTION(".fi_pin_ui") void pin_complete(App* a) {
    if(!a->pin_worker||furi_thread_get_state(a->pin_worker)!=FuriThreadStateStopped)return;
    if(external_job(a))broker_live(a);
    furi_thread_join(a->pin_worker);
    if(a->pin_worker!=a->worker_reserve)furi_thread_free(a->pin_worker);
    a->pin_worker=NULL;
    PinJob* j=a->job;
    fi_kdf_notify(j);
#include "modules/fido_completion.inc"
    if(j->operation==PinCreate) {
        if(j->result==FI_OK) {
            a->active=j->profile;
            memcpy(a->master,j->key,32);
            if(reload(a))open_profile(a);
            else {lock(a);notify(a,"Storage error",Home);}
        } else {lock(a);notify(a,"Create failed",Home);}
    } else if(j->operation==PinRewrap) {
        a->selection=0;
        if(j->result==FI_OK)notify(a,"PIN changed",Settings);
        else {lock(a);notify(a,"Change failed",Home);}
    } else if(j->operation==PinRestore) {
        a->selection=6;
        if(j->result==FI_OK&&load_entries(a))notify(a,"Backup restored",Settings);
        else if(j->result==FI_BAD_PIN)notify(a,"Incorrect backup PIN",Settings);
        else if(j->result==FI_CONFLICT)notify(a,"Credential conflict\nNothing replaced",Settings);
        else {lock(a);notify(a,"Restore incomplete\nUnlock to recover",Home);}
        backups_release(a);fi_wipe(a->backup,sizeof a->backup);
    } else {
        int i=-1;
        for(size_t k=0;k<a->np;k++)if(!strcmp(j->profile.id,a->profiles[k].id)) {i=(int)k;break;}
        if(j->vault_recovery_failed||((j->operation==PinVaultTest||j->operation==PinVaultCrud)&&j->result==FI_OK&&fi_vault_pending(a->storage,j->profile.id))){
            if(i>=0&&j->result==FI_OK)a->deadline[i]=0;
            lock(a);notify(a,"Vault recovery pending\nUnlock with Weave",Home);
        } else if(i<0||j->result==FI_IO) {lock(a);notify(a,"Security storage error",Home);}
        else if(j->result!=FI_OK) {
            uint32_t d=fi_delay(j->failed);
            a->deadline[i]=d?now()+d*a->tick_hz:0;
            if(d)a->screen=Lockout;
            else {pin_reset(a);notify(a,"Incorrect PIN",Pin);}
        } else {
            a->deadline[i]=0;
            memcpy(a->master,j->key,32);
            a->active=j->profile;
            if(a->purpose==Unlock)open_profile(a);
            else if(a->purpose==Change) {a->confirmed=true;pin_reset(a);}
            else if(a->purpose==Rename)text_start(a,TRename,"Profile name",a->active.name,FI_NAME);
            else if(a->purpose==Export){
                char note[45];snprintf(note,sizeof note,"Backup saved\n%s.fiam",j->backup);
                a->selection=5;notify(a,note,Settings);
            } else if(a->purpose==PkiCreate){
                fi_wipe(&a->entry,sizeof a->entry);a->selection=0;
                /* Worker joint ne peut plus appeler l'overlay */
                job_release(a);if(!a->card)fi_modules_close_cards();
                if(load_entries(a))notify(a,"Key generated",Entries);else {lock(a);notify(a,"Storage error",Home);}
                touch(a);return;
            } else if(a->purpose==PkiCsr){
                char note[45];snprintf(note,sizeof note,j->public_export?"Public key saved\n%.16s.der":"CSR saved\n%.16s.der",j->backup);notify(a,note,Entry);
            } else if(a->purpose==CertImport||a->purpose==CertExport||a->purpose==CertDelete){
                if(!j->cert_ok)notify(a,a->purpose==CertImport?"Invalid certificate\nor key mismatch": "Certificate unavailable",Entry);
                else if(a->purpose==CertExport){char note[45];snprintf(note,sizeof note,"Certificate saved\n%.16s.der",j->backup);notify(a,note,Entry);}
                else notify(a,a->purpose==CertImport?"Certificate imported":"Certificate deleted",Entry);
            } else if(a->purpose==CompanionReceive){
                unsigned mode=a->selection;
                if(mode>=9&&mode<=12){unsigned i=mode-9;upload_start(a,i<2?FiExportBackup:FiExportCertificate,(i&1)!=0);}
                else notify(a,"Invalid upload mode",Settings);
            } else if(a->purpose==DiscardUpload){
                char pending[112];snprintf(pending,sizeof pending,FI_CERT_PENDING_FMT,a->active.id);
                FS_Error st=storage_common_stat(a->storage,pending,NULL);
                notify(a,st==FSE_NOT_EXIST?"No staged certificate":st==FSE_OK&&storage_common_remove(a->storage,pending)==FSE_OK?"Staged certificate removed":"Staging cleanup failed",Settings);
            } else if(a->purpose==PublicInventory){
                notify(a,"Identity list ready\nConfirm transfer",Settings);
                j->export_offer.kind=FiExportInventory;
            } else if(a->purpose==KeystoreCheck){
                const uint16_t* c=j->ks_report.counts;unsigned issues=0;
                for(unsigned k=1;k<FI_KS_STATUS_COUNT;k++)issues+=c[k];
                FURI_LOG_I(TAG,"FIK audit complete=%u verified=%u pending=%u missing=%u mismatch=%u guard=%u unavailable=%u unreadable=%u orphan=%u",(unsigned)j->cert_ok,(unsigned)c[0],(unsigned)c[1],(unsigned)c[2],(unsigned)c[3],(unsigned)c[4],(unsigned)c[5],(unsigned)c[6],(unsigned)c[7]);
                char note[45];snprintf(note,sizeof note,"%s\nOK:%u Issues:%u",j->cert_ok?"Known keys checked":"Scan incomplete",(unsigned)c[0],issues);notify(a,note,Settings);
            } else if(a->purpose==NativeDelete){
                fi_wipe(&a->entry,sizeof a->entry);a->selection=0;
                if(load_entries(a))notify(a,j->cert_ok?"Weave key deleted":"Key delete incomplete\nRetry with Weave",Entries);else {lock(a);notify(a,"Storage error",Home);}
            } else if(a->purpose==VaultCreate||a->purpose==VaultEdit||a->purpose==VaultDelete){
                bool ok=j->cert_ok;
                fi_wipe(&a->entry,sizeof a->entry);a->selection=0;
                job_release(a);fi_modules_close_backup();
                if(load_entries(a))notify(a,ok?"Weave Vault updated":"Vault update refused",Entries);else {lock(a);notify(a,"Storage error",Home);}
                touch(a);return;
            } else if(a->purpose==VaultTest){
                const char* msg=j->vault_result==FiVaultStageOk?(j->vault_active?"Weave Vault enabled\nNative-only value":"Weave Vault disabled"):j->vault_result==FiVaultStageConflict?"Vault stage conflict":j->vault_result==FiVaultStageDenied?"Vault permission denied":j->vault_result==FiVaultStageUnavailable?"Weave Vault unavailable":"Vault update failed";
                notify(a,msg,Entries);
            } else if(a->purpose==OathExport){
                notify(a,"Seed export disabled",Entry);
            } else if(a->purpose==Restore){
                a->selection=6;
                if(!load_entries(a))notify(a,"Storage unavailable",Settings);
                else if(!load_backups(a))notify(a,"Backup list error / full",Settings);
                else if(!a->nb){backups_release(a);notify(a,"No backups found",Settings);}
                else {a->screen=Backups;a->selection=0;}
            } else if(a->purpose==Remove||a->purpose==RemoveEntry)a->screen=ConfirmDelete;
            else {lock(a);notify(a,"Invalid PIN operation",Home);}
        }
    }
    if(j->export_offer.kind&&a->screen==Notice&&a->opened&&j->result==FI_OK&&!strcmp(a->active.id,j->profile.id)){
        a->export_offer=j->export_offer;a->export_offered_at=now();__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
    }
    job_release(a);
    touch(a);
}
/* Refuser PIN les plus devinables ; chiffre répété ou suite droite */
static FI_CODE_SECTION(".fi_pin_ui") bool pin_weak(const char pin[6]) {
    bool same=true,up=true,down=true;
    for(unsigned i=1;i<6;i++) {
        same=same&&pin[i]==pin[0];
        up=up&&pin[i]==pin[i-1]+1;
        down=down&&pin[i]==pin[i-1]-1;
    }
    return same||up||down;
}
static FI_CODE_SECTION(".fi_pin_ui") void submit_pin(App* a) {
    if(a->purpose==Create||(a->purpose==Change&&a->confirmed)) {
        if(!a->first[0]) {
            if(pin_weak(a->pin)) {
                pin_reset(a);
                notify(a,"PIN too simple",Pin);
                return;
            }
            memcpy(a->first,a->pin,7);
            pin_reset(a);
            return;
        }
        if(!fi_equal(a->first,a->pin,6)) {
            fi_wipe(a->first,7);
            pin_reset(a);
            notify(a,"PINs do not match",Pin);
            return;
        }
        pin_begin(a,a->purpose==Create?PinCreate:PinRewrap,-1);
        return;
    }
    int i=a->opened?profile_index(a):(int)a->selection;
    if(i<0||(size_t)i>=a->np)return;
    if(seconds_left(a,i)) {a->screen=Lockout;return;}
    if(a->purpose==RestoreSource)pin_begin(a,PinRestore,i);
    else pin_begin(a,a->purpose==Export?PinExport:a->purpose==PkiCreate?PinPkiCreate:a->purpose==PkiCsr?PinPkiCsr:a->purpose==CertImport?PinCertImport:a->purpose==CertExport?PinCertExport:a->purpose==CertDelete?PinCertDelete:a->purpose==VaultTest?PinVaultTest:a->purpose==NativeDelete?PinNativeDelete:a->purpose==KeystoreCheck?PinKeystoreCheck:(a->purpose==VaultCreate||a->purpose==VaultEdit||a->purpose==VaultDelete)?PinVaultCrud:PinUnlock,i);
}
static unsigned list_count(App* a) {
    switch(a->screen) {
        case Settings:return FI_SETTINGS_COUNT;
        case FidoControl:return 2u+show_nfc(a)+show_ble(a)*(a->ble?1u:2u);
        case Backups:return a->nb;
        case RestoreMode:return 2;
        case Entries:return filtered(a)+1u;
        case AddKind:if(a->category==1)return 4u+provision_cdc_available(a)+provision_ble_available(a);if(a->category==3)return a->weave.weave_security_ecdh?4:3;return (a->category==4&&!a->weave.weave_security_ecdh)||(a->category==2&&!fi_yubico_available(&a->weave))?2:3;
        case OathSetup:return a->entry.kind==FI_TOTP?5:3;
        case Algorithm:return a->entry.kind==FI_OPENPGP?1+(a->entry.alg!=FI_PGP_DEC&&fi_pgp_ed_available(&a->weave))+2*(a->entry.alg==FI_PGP_DEC?fi_piv_rsa_decrypt_available(&a->weave):fi_pki_rsa_available(&a->weave)):3;
        case OtpAlgorithm:case OtpDigits:case Digits:return 3;
        case EntryMenu:if(fi_fido_kind(&a->entry))return 4;if(a->entry.kind==FI_PIV)return a->card?7:8;if(a->entry.kind==FI_OPENPGP)return a->card?3:a->entry.alg==FI_PGP_AUTH?5:4;if(a->entry.kind==FI_PKI)return a->card?2:piv_available(a)?7:6;if(a->entry.kind==FI_CHALLENGE&&challenge_available(a))return 4;if(oath_kind(a->entry.kind))return fi_oath_options_count(a->entry.kind,typing_available(a));return (secret_kind(a->entry.kind)?4:3)+(typing_available(a)?1:0)+(vault_test_available(a)?1:0);
        case AutoLock:return 5;
        default:return 1;
    }
}
static void grid_move(App* a,InputKey key) {
    unsigned n=a->screen==Home?a->np+1:9,s=a->selection,col=s%3,page=s/6,row=(s%6)/3;
    if(key==InputKeyLeft) {
        if(col)s--;
        else if(page)s=(page-1)*6+row*3+2;
    } else if(key==InputKeyRight) {
        if(col<2&&s+1<n)s++;
        else if(page*6+6<n) {
            s=(page+1)*6+row*3;
            if(s>=n)s=(page+1)*6;
        }
    } else if(key==InputKeyUp&&row)s-=3;
    else if(key==InputKeyDown&&!row&&s+3<n)s+=3;
    if(s<n)a->selection=s;
}
static void back(App* a) {
    switch(a->screen) {
        case ClockEdit:a->clock_frozen=false;a->clock_draft=0;a->screen=a->clock_return;break;
        case Text:a->editing=false;remote_forget(a);
        fi_wipe(a->buffer,sizeof a->buffer);
        if(a->tp==TClockCorrection){a->screen=Settings;a->selection=15;break;}
        if(a->tp==TPeriod||a->tp==TCounter||a->tp==TOffset){a->screen=OathSetup;a->selection=a->tp==TOffset?3u:a->entry.kind==FI_TOTP?2u:1u;break;}
        if(a->tp==TChallenge||a->tp==TEditName||a->tp==TEditSecret||a->tp==TOathPeriod||a->tp==TOathOffset){hide_value(a);a->screen=Entry;break;}
        fi_wipe(&a->entry,sizeof a->entry);
        a->screen=a->opened?(a->tp==TRename?Settings:Entries):Home;
        a->selection=0;
        break;
        case ProvisionWait:case ProvisionApprove:case ProvisionSend:provision_finish(a,"QR import cancelled");break;
        case KeyboardWait:case KeyboardSend:fi_keyboard_cancel(&a->usb_keyboard,milliseconds(a));a->screen=KeyboardSend;break;
        case Busy:break; /* Transaction stockage doit finir avant sortie */
        case FidoApprove:case FidoProfiles:case FidoPin:case FidoAccounts:broker_end(a,FI_CTAP_DENIED);break;
        case FidoControl:
        a->selection=0;
        if(a->opened&&load_entries(a))a->screen=Entries;
        else if(a->opened)notify(a,"Cannot list entries\nStop listener / retry",FidoControl);
        else a->screen=Home;
        break;
        case Home:if(hid_stop(a)&&card_stop(a))view_dispatcher_stop(a->dispatcher);else notify(a,"Transport release failed\nRetry Back",Home);
        break;
        case Dash:lock(a);
        break;
        case Pin:case Lockout:fi_wipe(a->pin,7);
        fi_wipe(a->resume_profile,sizeof a->resume_profile);fi_wipe(a->resume_entry,sizeof a->resume_entry);
        fi_wipe(a->first,7);
        if(a->opened) {
            if(a->purpose==PkiCreate||a->purpose==VaultCreate||a->purpose==VaultEdit||a->purpose==VaultDelete){fi_wipe(&a->entry,sizeof a->entry);if(load_entries(a)){a->screen=Entries;a->selection=0;}else notify(a,"Cannot list entries",Dash);break;}
            a->screen=a->purpose==PkiCreate?Entries:(a->purpose==PkiCsr||a->purpose==CertImport||a->purpose==CertExport||a->purpose==CertDelete||a->purpose==OathExport||a->purpose==VaultTest)?Entry:(a->purpose==RemoveEntry||a->purpose==NativeDelete)?EntryMenu:Settings;
            a->selection=0;
        } else a->screen=Home;
        break;
        case Notice:fi_wipe(&a->export_offer,sizeof a->export_offer);a->export_offered_at=0;a->screen=a->return_to;
        break;
        case Backups:backups_release(a);a->screen=Settings;a->selection=6;break;
        case RestoreMode:a->screen=Backups;a->selection=0;break;
        case RestoreConfirm:a->screen=RestoreMode;a->selection=1;break;
        case Settings:case Entries:a->screen=Dash;
        a->selection=a->category;
        fi_wipe(&a->entry,sizeof a->entry);
        break;
        case OtpAlgorithm:case OtpDigits:a->screen=EntryMenu;a->selection=0;break;
        case EntryMenu:hide_value(a);a->screen=Entry;break;
        case Algorithm:case Digits:
        if(oath_kind(a->entry.kind)){a->selection=a->screen==Algorithm?0u:a->entry.kind==FI_TOTP?1u:0u;a->screen=OathSetup;break;}
        /* fall through */
        case Entry:case AddKind:case OathSetup:fi_wipe(&a->entry,sizeof a->entry);
        hide_value(a);
        a->screen=Entries;
        a->selection=0;
        break;
        case AutoLock:a->screen=Settings;
        a->selection=2;
        break;
        case ConfirmDelete:a->screen=a->opened&&a->purpose==Remove?Settings:EntryMenu;
        a->selection=0;
        break;
    }
}
static void keyboard_confirm(App* a){
    if(a->usb_keyboard.state!=FiKeyboardReady||(uint32_t)(now()-a->keyboard_ready_at)<a->tick_hz/4u||!a->opened||!a->weave.weave_usb_connected(&a->usb_keyboard))return;
    char code[FI_YUBICO_OUTPUT]={0};const uint8_t* data=a->entry.key;size_t size=a->entry.key_len;bool ok=true;
    if(a->entry.kind==FI_TOTP||a->entry.kind==FI_HOTP){
        uint32_t value=0;uint64_t counter=a->entry.counter;
        if(a->entry.kind==FI_TOTP){uint32_t remaining;ok=fi_totp_corrected_window(&a->totp_high_water,furi_hal_rtc_get_timestamp(),a->clock_correction,&a->entry,&counter,&remaining)&&remaining>=2; if(ok)a->keyboard_totp_counter=counter;}
        else ok=fi_hotp_reserve(a->storage,a->active.id,a->entry_id,a->master,&a->entry,&counter);
        ok=ok&&fi_weave_otp(&a->weave,a->entry.alg,a->entry.key,a->entry.key_len,counter,a->entry.digits,&value);
        if(ok){format_otp(code,a->entry.digits,value);data=(const uint8_t*)code;size=strlen(code);}
    }else if(a->entry.kind==FI_YUBICO){
        ok=fi_yubico_generate(a->storage,&a->weave,a->active.id,a->entry_id,a->master,&a->entry,milliseconds(a)/125u,code);
        if(ok){data=(const uint8_t*)code;size=strlen(code);}
    }else {
        ok=secret_kind(a->entry.kind);
        if(ok&&fi_vault_native_state(a->storage,a->active.id,a->entry_id,a->master)!=FI_VAULT_NONE){ok=fi_entry_read(a->storage,a->active.id,a->entry_id,a->master,&a->entry);size=a->entry.key_len;}
    }
    if(ok)ok=fi_keyboard_begin(&a->usb_keyboard,&a->weave,data,size,milliseconds(a));
    fi_wipe(code,sizeof code);hide_value(a);if(!ok)fi_keyboard_cancel(&a->usb_keyboard,milliseconds(a));
    a->screen=KeyboardSend;
}
/* Vecteurs RFC 6238 publics seuls ; jamais de vrais secrets profil */
static bool clock_otp_selftest(const App* a){
    static const uint8_t key[]="1234567890123456789012345678901234567890123456789012345678901234567890";
    static const uint8_t lengths[]={20,32,64};
    static const uint32_t expected[]={94287082u,46119246u,90693936u};
    uint32_t code;
    for(unsigned i=0;i<3;i++)if(!fi_weave_otp(&a->weave,i+1,key,lengths[i],1,8,&code)||code!=expected[i])return false;
    return true;
}
#if defined(__arm__) || defined(FI_UI_DYNAMIC)
static const FiUiHooks ui_hooks={
    .clock_otp_selftest=clock_otp_selftest,
    .fi_clock_write=fi_clock_write,
    .fi_clock_read=fi_clock_read,
    .oath_kind=oath_kind,
    .typing_available=typing_available,
    .challenge_available=challenge_available,
    .piv_available=piv_available,

    .touch=touch,
    .notify=notify,
    .start_pin=start_pin,
    .reload=reload,
    .save_entry=save_entry,
    .save_entry_as=save_entry_as,
    .vault_active=vault_active,
    .vault_mutation_prompt=vault_mutation_prompt,
    .hide_value=hide_value,
    .text_start=text_start,
    .secret_kind=secret_kind,
    .vault_test_available=vault_test_available,
    .hardware_snapshot=hardware_snapshot,
    .load_entries=load_entries,
    .card_stop=card_stop,
    .hid_stop=hid_stop,
    .lock=lock,
    .backups_release=backups_release,
    .provision_cdc_available=provision_cdc_available,
    .provision_ble_available=provision_ble_available,
    .list_model=list_model,
    .fi_yubico_available=fi_yubico_available,
    .fi_meta_read=fi_meta_read,
    .fi_meta_write=fi_meta_write,
    .fi_wipe=fi_wipe,
    .fi_hmac=fi_hmac,
    .fi_weave_vault_available=fi_weave_vault_available,
    .fi_vault_native_any=fi_vault_native_any,
    .fi_keystore_any=fi_keystore_any,
    .fi_entry_portable=fi_entry_portable,
    .fi_piv_rsa_decrypt_available=fi_piv_rsa_decrypt_available,
    .fi_pki_rsa_available=fi_pki_rsa_available,
    .fi_pgp_ed_available=fi_pgp_ed_available,
};
static void on_text(App* a){
    if(!a->editing)return;
    const FiUiModule* m=fi_modules_open_ui();
    if(!m){/* Garder buffer d'édition ; autoriser retry ou Back */
        notify(a,"Editor unavailable\nCheck memory / module",Text);return;
    }
    m->text(a,&ui_hooks);
    fi_modules_close_ui();
}
static FiUiDeferred menu_action(App* a){
    const FiUiModule* m=fi_modules_open_ui();
    if(!m){notify(a,"Menu unavailable\nCheck memory / module",a->screen);return FiUiNone;}
    FiUiDeferred r=m->menu(a,&ui_hooks);
    fi_modules_close_ui();return r;
}
#else
#include "modules/ui_actions.inc"
#endif
static FI_NOINLINE FI_CODE_SECTION(".fi_input") void clock_editor_key(App* a,InputKey k){
    Screen origin=a->clock_return;
    if(k==InputKeyBack){a->clock_frozen=false;a->clock_draft=0;a->screen=origin;return;}
    uint32_t raw=furi_hal_rtc_get_timestamp(),base;
    if(!a->clock_frozen){
        if(k!=InputKeyOk&&k!=InputKeyUp&&k!=InputKeyDown)return;
        if(!fi_clock_editor_live(a,raw,&a->clock_draft)){notify(a,"Check device clock",ClockEdit);return;}
        a->clock_frozen=true;a->clock_frozen_at=raw;a->clock_field=0;
        if(k==InputKeyOk)return;
    }
    /* Ordre heure, minute, seconde, jour, mois, année, Default (3) */
    static const uint8_t next[]={1,2,4,0,5,6,3},prev[]={3,0,1,6,2,4,5};
    if(k==InputKeyLeft||k==InputKeyRight){if(a->clock_field>6)a->clock_field=0;a->clock_field=(k==InputKeyRight?next:prev)[a->clock_field];return;}
    if(k==InputKeyUp||k==InputKeyDown){
        if(a->clock_field==3||a->clock_field>6)return;
        static const int32_t step[]={3600,60,1};int dir=k==InputKeyUp?1:-1;
        int64_t changed=a->clock_field<3?(int64_t)a->clock_draft+dir*step[a->clock_field]:fi_clock_shift_date(a->clock_draft,a->clock_field-4u,dir);
        if(changed>=1577836800LL&&changed<=UINT32_MAX)a->clock_draft=(uint32_t)changed;
        return;
    }
    if(k!=InputKeyOk)return;
    if(!fi_clock_editor_base(a,raw,&base)||raw<a->totp_high_water){notify(a,"Check device clock",ClockEdit);return;}
    /* L'heure saisie vaut à l'enregistrement, pas au gel */
    int64_t adjustment=a->clock_field==3?0:(int64_t)a->clock_draft+(raw>a->clock_frozen_at?raw-a->clock_frozen_at:0)-base;
    int32_t old_offset=0,calibration=0;
    if(origin!=Settings&&a->clock_field!=3){
        if(!fi_clock_editor_calibration(a,&old_offset,&calibration)){notify(a,"Invalid TOTP clock",ClockEdit);return;}
        adjustment+=calibration;
    }
    if(adjustment < -FI_TOTP_OFFSET_MAX||adjustment>FI_TOTP_OFFSET_MAX){notify(a,"Time too far from RTC",ClockEdit);return;}
    if(origin==Settings){
        if(!fi_clock_write(a->storage,(int32_t)adjustment)){fi_clock_read(a->storage,&a->clock_correction);notify(a,"Clock save failed",ClockEdit);return;}
        a->clock_correction=(int32_t)adjustment;a->clock_configured=true;
    }else if(!fi_totp_set_local_offset(&a->entry,(int32_t)adjustment,calibration)){notify(a,"Invalid TOTP clock",ClockEdit);return;}
    a->clock_frozen=false;a->clock_draft=0;a->screen=origin;
    if(origin==EntryMenu)save_entry_as(a,true);
}
static FI_NOINLINE FI_CODE_SECTION(".fi_input") void event_key(App* a,InputKey k) {
    if(a->provision_cdc){
        if(a->provision_cdc->closing)return;
        if(k==InputKeyBack){provision_finish(a,a->screen==ProvisionSend?"Imported; receipt uncertain":"QR import cancelled");return;}
        Screen before=a->screen;provision_cdc_poll(a);
        if(!a->provision_cdc||a->provision_cdc->closing||a->screen!=before||a->screen!=ProvisionApprove)return;
    }
    if(a->usb_keyboard.leased){
        if(k==InputKeyBack){fi_keyboard_cancel(&a->usb_keyboard,milliseconds(a));a->screen=KeyboardSend;}
        else if(k==InputKeyOk&&a->screen==KeyboardWait){touch(a);keyboard_confirm(a);}
        else if(a->screen==KeyboardWait&&(k==InputKeyUp||k==InputKeyDown)){
            unsigned step=k==InputKeyUp?FiKeyboardLayoutCount-1u:1u;
            if(fi_keyboard_set_layout(&a->usb_keyboard,(FiKeyboardLayout)((a->usb_keyboard.layout+step)%FiKeyboardLayoutCount)))
                __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);
        }
        return;
    }
    if(a->screen==Busy){if(a->broker_active&&k==InputKeyBack)broker_end(a,FI_CTAP_CANCEL);return;}
#include "modules/fido_modal.inc"
    if(a->screen==ProvisionWait||a->screen==ProvisionApprove){
        if(!provision_live(a)){provision_finish(a,"QR session expired");return;}
        if(k==InputKeyBack){provision_finish(a,"QR import cancelled");return;}
        if(k==InputKeyOk){
            if(a->screen==ProvisionWait)provision_read(a);
            else if((uint32_t)(now()-a->provision_review)>=a->tick_hz/4u){
                if(!a->provision_cdc)a->provision_started=a->provision_review=0;
                __atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);touch(a);
                if(a->provision_cdc&&a->provision_cdc->upload_kind){if(!upload_commit(a,a->provision_cdc))provision_finish(a,"Upload unavailable");}
                else if(a->provision_cdc&&a->provision_cdc->export_offer.kind){if(!export_commit(a,a->provision_cdc))provision_finish(a,"Export file unavailable");}
                else if(a->provision_v2)provision_commit(a);else save_entry(a);
            }
        }return;
    }
    if(a->screen==Notice&&export_offer_live(a)&&((k==InputKeyRight&&provision_cdc_available(a))||(k==InputKeyLeft&&provision_ble_available(a)))){export_offer_start(a,k==InputKeyLeft);return;}
    touch(a);
    if(a->screen==ClockEdit){clock_editor_key(a,k);return;}
    if(a->screen==EntryMenu&&a->emergency_menu){
        if(k==InputKeyOk&&a->card){bool ok=card_stop(a);a->selection=0;notify(a,ok?"CCID listener stopped":"USB release failed",EntryMenu);}
        else if(k==InputKeyBack)back(a);
        return;
    }
    if(k==InputKeyBack) {
        back(a);
        return;
    }
    if(a->screen==Text) {
        unsigned q=a->key_selection;
        size_t n=strlen(a->buffer);
        if(k==InputKeyLeft) {
            if(q>0&&q!=30)q--;
        } else if(k==InputKeyRight) {
            if(q<33&&q!=29)q++;
        } else if(k==InputKeyUp) {
            if(q>=30)q=20+(q-30)*10/4;
            else if(q>=10)q-=10;
        } else if(k==InputKeyDown) {
            if(q<20)q+=10;
            else if(q<30)q=30+(q-20)*4/10;
        } else if(k==InputKeyOk) {
            if(q==30)a->keyboard=(a->keyboard+1)%KEYBOARD_PAGES;
            else if(q==32) {
                if(n)a->buffer[n-1]=0;
            } else if(q==33) {
                if(n)on_text(a);
                return;
            } else if(n+1<a->text_capacity&&n+1<sizeof a->buffer) {
                /* 1er caractère annule l'offre en attente ; prompt phone/PC ferme tout de suite */
                if(!n&&__atomic_load_n(&a->remote.state,__ATOMIC_ACQUIRE)==RemoteWaiting)remote_forget(a);
                a->buffer[n]=q==31?' ':keyboard_pages[a->keyboard][q];
                a->buffer[n+1]=0;
            }
        }
        a->key_selection=q;
        return;
    }
    if(a->screen==Home||a->screen==Dash) {
        if(k!=InputKeyOk) {
            grid_move(a,k);
            return;
        }
        if(a->screen==Home) {
            if(a->selection==a->np) {
                if(!a->storage_ok) {
                    notify(a,"Storage unavailable",Home);
                    return;
                }
                if(a->np>=FI_MAX_PROFILES)notify(a,"Profile limit reached",Home);
                else text_start(a,TProfile,"Profile name",NULL,FI_NAME);
            } else start_pin(a,Unlock);
        } else {
            a->category=a->selection;
            if(a->category==8) {
                a->screen=Settings;
                a->selection=0;
            } else if(a->category<8) {
                a->selection=0;
                if(load_entries(a))a->screen=Entries;
                else notify(a,"Vault unavailable",Dash);
            }
        }
        return;
    }
    if(a->screen==Pin) {
        if(k==InputKeyUp)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+1)%10;
        else if(k==InputKeyDown)a->pin[a->pos]='0'+(a->pin[a->pos]-'0'+9)%10;
        else if(k==InputKeyLeft)a->pos=(a->pos+5)%6;
        else if(k==InputKeyRight)a->pos=(a->pos+1)%6;
        else if(k==InputKeyOk)submit_pin(a);
        return;
    }
    if(a->screen==Notice||a->screen==Lockout) {
        if(k==InputKeyOk)back(a);
        return;
    }
    if(a->screen==Entries&&otp_family(a)&&(k==InputKeyLeft||k==InputKeyRight)){
        if(filtered(a))otp_select(a,k==InputKeyRight?1u:(unsigned)filtered(a));
        return;
    }
    if(a->screen==Entry) {
        if(otp_family(a)&&(k==InputKeyLeft||k==InputKeyRight)){
            unsigned pages=(unsigned)filtered(a)+1u,index=otp_index(a);
            otp_select(a,(index+pages+(k==InputKeyRight?1u:pages-1u))%pages);return;
        }
        if(otp_family(a)&&k==InputKeyUp&&(!a->has_code||a->entry.kind==FI_HOTP))k=InputKeyRight;
        if(otp_family(a)&&k==InputKeyDown&&a->has_code&&a->entry.kind==FI_HOTP){hide_value(a);return;}
        if(k==InputKeyOk) {
            hide_value(a);a->screen=EntryMenu;
            a->selection=0;
        } else if(k==InputKeyLeft&&(secret_kind(a->entry.kind)||a->entry.kind==FI_CHALLENGE||a->entry.kind==FI_YUBICO))hide_value(a);
        else if(a->has_code&&(secret_kind(a->entry.kind)||a->entry.kind==FI_YUBICO)&&k==InputKeyUp){if(a->value_page)a->value_page--;}
        else if(a->has_code&&(secret_kind(a->entry.kind)||a->entry.kind==FI_YUBICO)&&k==InputKeyDown){if((a->value_page+1)*48u<(a->entry.kind==FI_YUBICO?strlen(a->response):a->entry.key_len))a->value_page++;}
        else if(k==InputKeyRight) {
            if(secret_kind(a->entry.kind)){
                if(!a->has_code&&fi_vault_native_state(a->storage,a->active.id,a->entry_id,a->master)!=FI_VAULT_NONE&&!fi_entry_read(a->storage,a->active.id,a->entry_id,a->master,&a->entry)){hide_value(a);notify(a,"Weave Vault unavailable",Entries);}
                else {a->has_code=!a->has_code;a->value_page=0;}
            }
            else if(a->entry.kind==FI_CHALLENGE){hide_value(a);text_start(a,TChallenge,"Challenge (hex)",NULL,129);}
            else if(a->entry.kind==FI_YUBICO){
                hide_value(a);
                if(fi_yubico_generate(a->storage,&a->weave,a->active.id,a->entry_id,a->master,&a->entry,milliseconds(a)/125u,a->response))a->has_code=true;
                else notify(a,"OTP failed / unavailable",Entry);
            }
            else if(a->entry.kind==FI_HOTP) {
                hide_value(a);
                uint32_t code;uint64_t moving;
                if(fi_hotp_reserve(a->storage,a->active.id,a->entry_id,a->master,&a->entry,&moving)&&fi_weave_otp(&a->weave,FI_SHA1,a->entry.key,a->entry.key_len,moving,a->entry.digits,&code)){
                    a->code_value=code;a->has_code=true;
                }else {a->has_code=false;notify(a,"HOTP generation failed",Entries);}
            }
        }
        return;
    }
    if(a->screen==ConfirmDelete) {
        if(k==InputKeyOk) {
            if(!a->opened||(a->purpose!=Remove&&a->purpose!=RemoveEntry)){lock(a);return;}
            if(a->purpose==Remove) {
                if(a->hid&&!hid_stop(a)){notify(a,"FIDO release failed",ConfirmDelete);return;}
                if(a->card&&!strcmp(a->card->profile,a->active.id)&&!card_stop(a)){notify(a,"USB release failed",ConfirmDelete);return;}
                bool ok=fi_delete_profile(a->storage,a->active.id);
                lock(a);
                reload(a);
                if(!ok)notify(a,"Delete incomplete",Home);
            } else {
                if(a->hid&&!hid_stop(a)){notify(a,"FIDO release failed",ConfirmDelete);return;}
                if(a->card&&!strcmp(a->card->profile,a->active.id)&&(a->entry.kind==FI_PIV||a->entry.kind==FI_OPENPGP||a->entry.kind==FI_PKI||a->entry.kind==FI_CHALLENGE)&&!card_stop(a)){notify(a,"USB release failed",ConfirmDelete);return;}
                if(fi_keystore_ref(&a->entry)){start_pin(a,NativeDelete);return;}
                bool ok=fi_entry_delete(a->storage,a->active.id,a->entry_id)&&load_entries(a);
                fi_wipe(&a->entry,sizeof a->entry);
                a->selection=0;
                a->screen=Entries;
                if(!ok)notify(a,"Delete failed",Entries);
            }
        }
        return;
    }
    if(a->screen==OathSetup&&(k==InputKeyLeft||k==InputKeyRight)){
        bool next=k==InputKeyRight;
        if(a->entry.kind==FI_TOTP){
            switch(a->selection){
                case 0:a->entry.alg=(uint8_t)(FI_SHA1+(a->entry.alg-FI_SHA1+(next?1u:2u))%3u);break;
                case 1:a->entry.digits=(uint8_t)(6u+(a->entry.digits-6u+(next?1u:2u))%3u);break;
                case 2:if(next&&a->entry.period<86400u)a->entry.period++;else if(!next&&a->entry.period>1u)a->entry.period--;break;
                case 3:fi_clock_editor_open(a,OathSetup);break;
                default:break;
            }
        }else if(a->entry.kind==FI_HOTP){
            if(a->selection==0)a->entry.digits=(uint8_t)(6u+(a->entry.digits-6u+(next?1u:2u))%3u);
            else if(a->selection==1){if(next&&a->entry.counter<UINT64_MAX-1u)a->entry.counter++;else if(!next&&a->entry.counter)a->entry.counter--;}
        }
        return;
    }
    if(a->screen==Entries&&otp_family(a)&&(k==InputKeyUp||k==InputKeyDown))return;
    unsigned n=list_count(a);
    if(k==InputKeyUp) {
        if(a->selection)a->selection--;
        return;
    }
    if(k==InputKeyDown) {
        if(a->selection+1<n)a->selection++;
        return;
    }
    if(k!=InputKeyOk)return;
    switch(a->screen) {
        case FidoControl:
#if defined(__arm__) && !defined(FI_NATIVE_LINKED)
            {
                const char* mode=a->selection==0?"usb":a->selection==1&&show_nfc(a)?"nfc":a->selection==1u+show_nfc(a)&&show_ble(a)?"ble2":a->selection==2u+show_nfc(a)&&show_ble(a)?"ble1":NULL;
                if(!mode)back(a);
                else if(!fi_runtime_handoff(a,mode))notify(a,"FIDO runtime unavailable\nCheck SD / reinstall",FidoControl);
            }
            break;
#else
            refs_release(a);
            fido_error=NULL;
            if(a->selection==0){bool stopping=a->hid&&!a->nfc&&!a->ble;bool ok=stopping?hid_stop(a):hid_start(a);
                notify(a,ok?(stopping?"USB listener stopped":"USB listener active\nCDC unavailable"):stopping?"USB release failed":fido_error,FidoControl);}
            else if(a->selection==1&&show_nfc(a)){bool stopping=a->nfc!=NULL;bool ok=stopping?hid_stop(a):nfc_start(a);
                notify(a,ok?(stopping?"NFC listener stopped":"NFC experimental\nKeep reader close"):stopping?"NFC release failed":fido_error,FidoControl);}
            else if(a->selection==1u+show_nfc(a)&&show_ble(a)){bool stopping=a->ble!=NULL;bool ok=stopping?hid_stop(a):ble_start(a,true);
                notify(a,ok?(stopping?"BLE listener stopped":"FIDO2 BLE experimental\nPair device"):stopping?"BLE release failed":fido_error,FidoControl);}
            else if(a->selection==2u+show_nfc(a)&&show_ble(a)&&!a->ble){bool ok=ble_start(a,false);a->selection=1u+show_nfc(a);
                notify(a,ok?"U2F BLE experimental\nPair device":fido_error,FidoControl);}
            else back(a);
            break;
#endif
        case Settings:case Backups:case RestoreMode:case RestoreConfirm:case AutoLock:case AddKind:case OathSetup:case Algorithm:case Digits:case OtpAlgorithm:case OtpDigits:case EntryMenu:{
            FiUiDeferred action=menu_action(a);
            if(action==FiUiFidoUse){
#if defined(__arm__) && !defined(FI_NATIVE_LINKED)
                if(a->opened&&!a->hid&&!a->card&&a->entry_id[0]&&fi_fido_kind(&a->entry)&&(!fi_keystore_ref(&a->entry)||fi_keystore_ready(&a->entry))){a->screen=FidoControl;a->selection=0;refs_release(a);}
                else notify(a,"Key unavailable",EntryMenu);
#else
                notify(a,"Exclusive FAP required",EntryMenu);
#endif
            }
            else if(action==FiUiQr)provision_start(a);
            else if(action==FiUiCdc)provision_cdc_start(a);
            else if(action==FiUiBle)provision_ble_start(a);
            else if(action==FiUiCardStop||action==FiUiCardStart){bool stop=action==FiUiCardStop;bool ok=stop?card_stop(a):card_start(a,false);notify(a,ok?(stop?"CCID listener stopped":"CCID listener active"):(stop?"USB release failed":card_error),EntryMenu);}
            else if(action==FiUiCardMulti){bool ok=card_start(a,true);a->selection=0;notify(a,ok?"Profile CCID active":card_error,EntryMenu);}
            else if(action==FiUiCardSsh){bool ok=card_start_mode(a,true,true);a->selection=0;notify(a,ok?"SSH keys CCID active":card_error,EntryMenu);}
            else if(action==FiUiPkiStop){bool ok=card_stop(a);a->selection=0;notify(a,ok?"CCID listener stopped":"USB busy",EntryMenu);}
            else if(action==FiUiPkiStart){bool ok=card_start(a,false);a->selection=0;notify(a,ok?"PKI signing CCID active":card_error,EntryMenu);}
            else if(action==FiUiKeyboard){if(fi_keyboard_open(&a->usb_keyboard,&a->weave,milliseconds(a))){a->keyboard_uri=false;a->screen=KeyboardWait;hide_value(a);__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}else notify(a,"USB busy / unavailable",EntryMenu);}

            break;
        }
        case Entries: {
            FiEntryRef* ref=a->selection?ref_at(a,a->selection-1):NULL;
            fi_wipe(&a->entry,sizeof a->entry);
            hide_value(a);
            if(ref) {
                strcpy(a->entry_id,ref->id);
                if(fi_entry_read(a->storage,a->active.id,ref->id,a->master,&a->entry))a->screen=Entry;
                else notify(a,"Read failed",Entries);
            } else if(a->selection)break;
            else if(sk_category(a)){
                fi_wipe(a->entry_id,sizeof a->entry_id);
                if(a->hid||fido_available(a)||(a->category==0&&(nfc_available(a)||ble_available(a)))){a->screen=FidoControl;a->selection=0;refs_release(a);}
                else notify(a,weave_missing(a,"FIDO API unavailable"),Entries);
            }
            else if((a->category==7&&!pki_available(a))||((a->category==3||a->category==4)&&!piv_available(a)))notify(a,weave_missing(a,"Weave API unavailable"),Entries);
            else if(a->nr>=FI_MAX_ENTRIES)notify(a,"Entry limit reached",Entries);
            else if(a->category==3||a->category==4){a->screen=AddKind;a->selection=0;}
            else if(a->category==7){
                a->entry.kind=FI_PKI;a->entry.alg=0;a->entry.reserved[0]=0;if(fi_pki_rsa_available(&a->weave)){a->screen=Algorithm;a->selection=0;}else text_start(a,TPkiName,"Common name (CN)",NULL,FI_NAME);
            } else if(a->category==6) {
                a->entry.kind=FI_SECRET;
                text_start(a,TEntry,"Entry name",NULL,FI_NAME);
            } else {
                a->screen=AddKind;
                a->selection=0;
            }
            break;
        }
        default:break;
    }
}
static bool input(InputEvent* e,void* ctx) {
    App* a=ctx;
#ifdef INPUT_SEQUENCE_SOURCE_HARDWARE
    if(e->sequence_source!=INPUT_SEQUENCE_SOURCE_HARDWARE)return true;
#endif
    if(e->type==InputTypeLong&&e->key==InputKeyBack) {
        view_dispatcher_send_custom_event(a->dispatcher,20u|(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)<<8));
        return true;
    }
    if(e->type==InputTypeShort||(e->type==InputTypeRepeat&&e->key!=InputKeyOk&&e->key!=InputKeyBack))view_dispatcher_send_custom_event(a->dispatcher,((uint32_t)e->key+1)|(e->type==InputTypeRepeat?64u:0u)|(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)<<8));
    return true;
}
static bool custom(void* ctx,uint32_t event) {
    App* a=ctx;
    if(event>>8!=(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)&0xffffffu))return true;
    if(a->broker_active&&a->screen!=Busy){
        hid_poll(a);card_poll(a);
        if(event>>8!=(__atomic_load_n(&a->input_epoch,__ATOMIC_RELAXED)&0xffffffu)){refresh(a);return true;}
    }
    if(a->screen==Busy){if(a->broker_active&&((event&255u)==20u||(event&255u)==(uint32_t)InputKeyBack+1u))broker_end(a,FI_CTAP_CANCEL);return true;}
    event&=255u;
    /* Auto-repeat ne doit jamais consommer un compteur HOTP/Yubico persisté */
    if(event&64u) {
        event&=~64u;
        if(a->screen==Entry&&(a->entry.kind==FI_HOTP||a->entry.kind==FI_YUBICO)&&(event==(uint32_t)InputKeyUp+1u||event==(uint32_t)InputKeyRight+1u))return true;
    }
    if(event==20&&a->broker_active){broker_end(a,FI_CTAP_DENIED);refresh(a);return true;}
    if(a->usb_keyboard.leased&&event==20){a->keyboard_lock=true;fi_keyboard_cancel(&a->usb_keyboard,milliseconds(a));a->screen=KeyboardSend;refresh(a);return true;}
    if(event==20) {
        if(a->screen==Text) {
            size_t n=strlen(a->buffer);
            if(n)a->buffer[n-1]=0;
        } else if(a->opened)lock(a);
        else back(a);
    } else if(event>=1&&event<=6)event_key(a,(InputKey)(event-1));
    modules_trim(a);
    refresh(a);
    return true;
}
static void tick(void* ctx) {
    App* a=ctx;
    remote_poll(a);
    if(a->provision_cdc){
        if(a->opened&&a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz)lock(a);
        else provision_cdc_poll(a);
        companion_trim(a);refresh(a);return;
    }
    hid_poll(a);
    card_poll(a);
    modules_trim(a);
    if(a->usb_keyboard.leased){
        if(a->opened&&a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz){a->keyboard_lock=true;fi_keyboard_cancel(&a->usb_keyboard,milliseconds(a));a->screen=KeyboardSend;}
        if(a->usb_keyboard.state==FiKeyboardTyping&&!a->keyboard_uri&&a->entry.kind==FI_TOTP){
            uint64_t counter;uint32_t remaining;
            if(!fi_totp_corrected_window(&a->totp_high_water,furi_hal_rtc_get_timestamp(),a->clock_correction,&a->entry,&counter,&remaining)||counter!=a->keyboard_totp_counter)fi_keyboard_cancel(&a->usb_keyboard,milliseconds(a));
        }
        FiKeyboardState before=a->usb_keyboard.state;
        fi_keyboard_poll(&a->usb_keyboard,&a->weave,milliseconds(a));
        if(before!=FiKeyboardReady&&a->usb_keyboard.state==FiKeyboardReady){a->keyboard_ready_at=now();__atomic_add_fetch(&a->input_epoch,1,__ATOMIC_RELAXED);}
        if(!a->usb_keyboard.leased){
            a->keyboard_uri=false;a->keyboard_totp_counter=0;
            if(a->keyboard_lock){a->keyboard_lock=false;lock(a);}
            else {notify(a,a->usb_keyboard.state==FiKeyboardDone?"USB typing complete":"Typing cancelled / failed",Entry);}
        }else if(a->usb_keyboard.state==FiKeyboardClosing)a->screen=KeyboardSend;
        refresh(a);return;
    }
    if(a->screen==Busy) {
        if(a->broker_active&&a->opened&&a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz){
            if(a->job&&a->job->operation==PinRoute)broker_end(a,FI_CTAP_CANCEL);
            lock(a);a->screen=Busy;a->broker_screen=Home;a->broker_selection=0;
        }
        pin_complete(a);
        modules_trim(a);
        refresh(a);
        return;
    }
    if(a->broker_active){
        if(a->opened&&a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz){
            broker_end(a,FI_CTAP_DENIED);lock(a);
        }
        refresh(a);return;
    }
    if(a->opened&&a->auto_lock&&(uint32_t)(now()-a->last)>=a->auto_lock*a->tick_hz) {
        lock(a);
        view_dispatcher_switch_to_view(a->dispatcher,V_MAIN);
    }
    if((a->screen==ProvisionWait||a->screen==ProvisionApprove)&&!provision_live(a)){provision_finish(a,"QR session expired");companion_trim(a);refresh(a);return;}
    if((uint32_t)(now()-a->render_at)>=a->tick_hz/8u){
        a->render_at=now();
        /* Modèles cold changent seulement sur actions dispatcher, pas sur ticks horloge */
        if(!fi_ui_cold_screen(a->screen)||a->rendered_screen!=a->screen||a->rendered_selection!=a->selection)refresh(a);
    }
}
/* Sélecteurs publics d'un runtime ; PIN toujours demandé */
static void resume_start(App* a,const char* arg) {
    size_t n=arg?strlen(arg):0;
    if((n!=37&&n!=24)||strncmp(arg,"r:",2)||arg[18]!=':'||arg[20]!=':')return;
    char profile[FI_ID];memcpy(profile,arg+2,16);profile[16]=0;
    const char* entry=arg+21;bool fresh=!strcmp(entry,"new");
    uint8_t kind=arg[19]=='f'?FI_FIDO:arg[19]=='s'?FI_SSH_SK:arg[19]=='c'?FI_PIV:0;
    if(!kind||!fi_scope_id_valid(profile)||(fresh?kind==FI_PIV:!fi_scope_id_valid(entry)))return;
    for(size_t i=0;i<a->np;i++)if(!strcmp(a->profiles[i].id,profile)){
        memcpy(a->resume_profile,profile,FI_ID);
        if(!fresh)memcpy(a->resume_entry,entry,FI_ID);
        a->resume_kind=kind;a->selection=(unsigned)i;start_pin(a,Unlock);return;
    }
}
int32_t flipiam_app(void* context) {
    FURI_LOG_I(TAG,"FIHW1 start free=%lu largest=%lu app=%lu job=%lu",(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block(),(unsigned long)sizeof(App),(unsigned long)sizeof(PinJob));
    size_t app_bytes=sizeof(App);
#ifdef __arm__
    app_bytes=fi_budget[1];
#endif
    if(memmgr_get_free_heap()<app_bytes+sizeof(Model)+PIN_STACK+PIN_HEAP_RESERVE||memmgr_heap_get_max_free_block()<app_bytes+256u)return -1;
    /* Vérif digest/HMAC firmware vs vecteurs indép. avant ouverture profil/transport/stockage */
    if(!fi_crypto_selftest()){FURI_LOG_W(TAG,"Crypto known-answer test failed");return -1;}
    App* a=calloc(1,sizeof *a);
    if(!a)return -1;
    fi_weave_init(&a->weave);
    fi_vault_bind(vault_native_read,&a->weave);
    a->storage=furi_record_open(RECORD_STORAGE);
    a->gui=furi_record_open(RECORD_GUI);
    a->tick_hz=furi_kernel_get_tick_frequency();
    /* Réserve d'un bloc pile + job PIN tant que RAM compacte */
    if(memmgr_get_free_heap()>=FIDO_STACK+sizeof(PinJob)+32768u&&memmgr_heap_get_max_free_block()>=FIDO_STACK+256u){
        a->worker_reserve=furi_thread_alloc_ex("FlipIAM PIN",FIDO_STACK,pin_work,NULL);
        a->job_reserve=malloc(sizeof(PinJob));
    }
    a->dispatcher=view_dispatcher_alloc();
    a->view=view_alloc();
    view_allocate_model(a->view,ViewModelTypeLocking,sizeof(Model));
    view_set_context(a->view,a);
    view_set_draw_callback(a->view,draw);
    view_set_input_callback(a->view,input);
    view_dispatcher_set_event_callback_context(a->dispatcher,a);
    view_dispatcher_set_custom_event_callback(a->dispatcher,custom);
    view_dispatcher_set_tick_event_callback(a->dispatcher,tick,25);
    view_dispatcher_add_view(a->dispatcher,V_MAIN,a->view);
    view_dispatcher_attach_to_gui(a->dispatcher,a->gui,ViewDispatcherTypeFullscreen);
    a->screen=Home;
    if(!fi_init_storage(a->storage)||!reload(a))notify(a,"Storage unavailable",Home);
    if(!fi_clock_read(a->storage,&a->clock_correction))FURI_LOG_W(TAG,"TOTP clock configuration unreadable");
    a->clock_configured=fi_clock_configured(a->storage);
    resume_start(a,context);
    hardware_snapshot(a);
    refresh(a);
    view_dispatcher_switch_to_view(a->dispatcher,V_MAIN);
    do {view_dispatcher_run(a->dispatcher);
        if(external_job(a)){
            __atomic_store_n(&a->job->cancelled,1,__ATOMIC_RELAXED);furi_thread_join(a->pin_worker);pin_complete(a);
        }
        if(a->usb_keyboard.leased){fi_keyboard_cancel(&a->usb_keyboard,milliseconds(a));a->screen=KeyboardSend;refresh(a);}
        if(a->hid&&!hid_stop(a)){notify(a,"Transport release failed\nRetry Back",Home);refresh(a);}
        if(a->card&&!card_stop(a)){notify(a,"Transport release failed\nRetry Back",Home);refresh(a);}
        if(a->provision_cdc){lock(a);refresh(a);}
    }while(a->hid||a->card||a->usb_keyboard.leased||a->provision_cdc);
    /* Nettoyage défensif si dispatcher arrêté de l'extérieur */
    if(a->pin_worker) {
        furi_thread_join(a->pin_worker);
        if(a->pin_worker!=a->worker_reserve)furi_thread_free(a->pin_worker);
        a->pin_worker=NULL;
    }
    job_release(a);
    if(a->worker_reserve){furi_thread_free(a->worker_reserve);a->worker_reserve=NULL;}
    if(a->job_reserve){fi_wipe(a->job_reserve,sizeof *a->job_reserve);free(a->job_reserve);a->job_reserve=NULL;}
    fi_modules_close_backup();
    fi_modules_close_fido();
    fi_modules_close_cards();
    /* Jeter requête distante pending avant disparition du contexte callback */
    if(a->remote.issued&&a->weave.weave_context_release){
        Weave* weave=furi_record_open(RECORD_WEAVE);
        (void)a->weave.weave_context_release(weave,a,1500);
        furi_record_close(RECORD_WEAVE);
    }
    fi_wipe(&a->remote,sizeof a->remote);
    job_release(a);
    lock(a);
    companion_trim(a);
    refresh(a);
    view_dispatcher_remove_view(a->dispatcher,V_MAIN);
    view_free(a->view);
    view_dispatcher_free(a->dispatcher);
    furi_record_close(RECORD_GUI);
    furi_record_close(RECORD_STORAGE);
    fi_vault_bind(NULL,NULL);
    fi_wipe(a,sizeof *a);
    free(a);
    FURI_LOG_I(TAG,"FIHW1 exit free=%lu largest=%lu",(unsigned long)memmgr_get_free_heap(),(unsigned long)memmgr_heap_get_max_free_block());
    return 0;
}
