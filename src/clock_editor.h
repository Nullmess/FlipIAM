#pragma once
#include "app_state.h"
/* Ajustement signé persisté privé à l'implémentation */
static inline void fi_clock_editor_open(App* a,Screen origin){
    a->clock_return=origin;a->clock_draft=0;a->clock_field=0;a->clock_frozen=false;a->screen=ClockEdit;
}
static inline bool fi_clock_editor_base(const App* a,uint32_t raw,uint32_t* base){
    int64_t t=raw;
    if(raw<1577836800u)return false;
    /* Éditeur en heure RTC locale ; correction UTC partagée seulement pour TOTP */
    if(a->clock_correction < -FI_TOTP_OFFSET_MAX||a->clock_correction>FI_TOTP_OFFSET_MAX)return false;
    if(t<1577836800LL||t>UINT32_MAX)return false;
    *base=(uint32_t)t;return true;
}
/* Offsets legacy = calib affichage ; ne pas réécrire à la vue */
static inline bool fi_clock_editor_calibration(const App* a,int32_t* offset,int32_t* calibration){
    bool local;
    if(!fi_totp_clock_parts(&a->entry,offset,calibration,&local))return false;
    if(!local&&a->clock_correction==0)*calibration=*offset;
    return true;
}
/* Calendrier grégorien (Hinnant) 32 bits ; évite division 64 bits libgcc */
static FI_NOINLINE __attribute__((unused)) uint32_t fi_clock_days(uint32_t y,unsigned m,unsigned d){
    y-=m<=2;uint32_t era=y/400,yoe=y-era*400,doy=(153*(m>2?m-3:m+9)+2)/5+d-1;
    return era*146097+yoe*365+yoe/4-yoe/100+doy-719468;
}
static FI_NOINLINE __attribute__((unused)) void fi_clock_civil(uint32_t t,unsigned* y,unsigned* m,unsigned* d){
    uint32_t z=t/86400u+719468,era=z/146097,doe=z-era*146097,yoe=(doe-doe/1460+doe/36524-doe/146096)/365;
    uint32_t doy=doe-(365*yoe+yoe/4-yoe/100),mp=(5*doy+2)/153;
    *d=doy-(153*mp+2)/5+1;*m=mp<10?mp+3:mp-9;*y=yoe+era*400+(*m<=2);
}
/* Champ 0 jour, 1 mois, 2 année ; jour borné à la longueur du mois */
static inline int64_t fi_clock_shift_date(uint32_t t,unsigned field,int dir){
    if(field==0)return (int64_t)t+dir*86400;
    unsigned y,m,d;fi_clock_civil(t,&y,&m,&d);
    if(field==1){m+=dir;if(m<1){m=12;y--;}else if(m>12){m=1;y++;}}else y+=dir;
    uint32_t first=fi_clock_days(y,m,1),length=fi_clock_days(m==12?y+1:y,m==12?1:m+1,1)-first;
    if(d>length)d=length;
    return (int64_t)(first+d-1)*86400+t%86400u;
}
static inline bool fi_clock_editor_live(const App* a,uint32_t raw,uint32_t* time){
    uint32_t base;int32_t adjustment=0,calibration=0;
    if(!fi_clock_editor_base(a,raw,&base))return false;
    if(a->clock_return==Settings)adjustment=a->clock_correction;
    else if(!fi_clock_editor_calibration(a,&adjustment,&calibration))return false;
    int64_t t=(int64_t)base+adjustment-calibration;
    if(t<1577836800LL||t>UINT32_MAX)return false;
    *time=(uint32_t)t;return true;
}
