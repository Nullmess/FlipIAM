#pragma once
/* Layout partagé in-process ; FAL Companion build depuis les mêmes sources */
#include "compact.h"
#include <furi.h>
#include <furi_hal.h>
#include <core/memmgr_heap.h>
#include <gui/gui.h>
#include <gui/view.h>
#include <gui/view_dispatcher.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "store.h"
#include "modules.h"
#include "oath_uri.h"
#include "ctaphid.h"
#include "ctapnfc.h"
#include "ctapble.h"
#include "keyboard.h"
#include "pki.h"
#include "piv.h"
#include "openpgp.h"
#include "yubico.h"
#include "challenge.h"
#include "backends/weave/backend.h"
enum {
    V_MAIN=0
};
typedef enum {
    Home,Dash,Pin,Lockout,Notice,Settings,Entries,AddKind,Algorithm,Digits,Entry,EntryMenu,AutoLock,ConfirmDelete,Text,Busy,Backups,RestoreMode,RestoreConfirm,KeyboardWait,KeyboardSend,FidoControl,FidoApprove,FidoProfiles,FidoPin,FidoAccounts,ProvisionWait,ProvisionApprove,ProvisionSend,OtpAlgorithm,OtpDigits,OathSetup,ClockEdit
}
Screen;
typedef enum {
    Create,Unlock,Change,Remove,RemoveEntry,Rename,Export,Restore,RestoreSource,PkiCreate,PkiCsr,CertImport,CertExport,CertDelete,OathExport,VaultTest,NativeDelete,VaultCreate,VaultEdit,VaultDelete,KeystoreCheck,PublicInventory,DiscardUpload,CompanionReceive
}
Purpose;
typedef enum {
    TProfile,TRename,TEntry,TSecret,TPeriod,TCounter,TUri,TEditName,TEditSecret,TChallenge,TPkiName,TYubiPrivate,TYubiPublic,TYubiCounter,TOathPeriod,TOffset,TOathOffset,TClockCorrection
}
TextPurpose;
enum {RemoteIdle,RemoteWaiting,RemoteDone,RemoteDenied,RemoteFailed,RemoteAbandoned,RemoteOffline,RemoteTimeout};
typedef struct {
    Screen screen;
    char title[FI_NAME],edit[25],labels[6][FI_NAME],line[4][35],right[4][10],page[24],pin[7],code[20],note[45];
    uint8_t sel,pos,count,keyboard;
    bool grid,carousel,barred[6],long_value;
    uint8_t icon[6];
    uint32_t remain,period;
    uint8_t animation,progress;
}
Model;
/* Worker possède seulement ce job ; dispatcher possède UI et état profil */
typedef enum {PinCreate, PinUnlock, PinRewrap, PinExport, PinRestore, PinFido, PinPkiCreate, PinPkiCsr, PinCard, PinCertImport, PinCertExport, PinCertDelete, PinRoute, PinFidoSign, PinAgreement, PinVaultTest, PinNativeDelete, PinVaultCrud, PinKeystoreCheck} PinOperation;
/* Exports FIX limités à un fichier fraîchement produit, autorisé PIN */
typedef enum {FiExportNone,FiExportBackup,FiExportCertificate,FiExportCsr,FiExportSpki,FiExportInventory} FiExportKind;
typedef struct {char id[FI_ID];uint8_t hash[32];uint16_t size;uint8_t kind;} FiExportOffer;
typedef struct {
    Storage* storage;
    FiKdfBackend kdf;
    PinOperation operation;
    FiProfile profile;
    char name[FI_NAME],pin[7],backup[FI_ID],entry_id[FI_ID];
    _Alignas(4) uint8_t key[32];
    uint32_t failed;
    uint32_t progress; /* Atomique ; seul champ lu par GUI avant join */
    FiResult result;
    FiRestoreMode restore_mode;
    /* Leases FIDO et CCID exclusifs ; capacité pleine chacun ; job effacé au handoff */
    union {FiFidoRequest request; uint8_t card_digest[FI_PGP_MESSAGE_MAX];FiEntry vault_entry;FiKsReport ks_report;};
    FiCmCursor cm_cursor;
    uint8_t key_kind,key_role,key_algorithm,card_hash,card_le,uv_token[32];
    size_t card_size;
    uint32_t cancelled, transport_started_ms, transport_timeout_ms, transport_tick_hz;
    /* Sélection compte GET et réponse transport exclusifs ; effacer l'union avant changement */
    union {uint8_t reply[FI_FIDO_REPLY];FiFidoCandidate candidates[FI_FIDO_CANDIDATE_MAX];};
    size_t reply_size;
    bool cert_ok, route_match, pin_attempted, public_export, reuse_profile_pin;
    FiVaultStageResult vault_result;
    FiVaultMutation vault_mutation;
    bool vault_recovery_failed, vault_active;
    size_t candidate_count;
    FiExportOffer export_offer;
} PinJob;
_Static_assert(sizeof(((PinJob*)0)->reply)>=sizeof(((PinJob*)0)->candidates),"reply covers entire candidate union");
#ifdef __arm__
#include <notification/notification_messages.h>
#endif
/* Fin KDF = vibration (double si échec), utile si écran pas regardé */
static inline void fi_kdf_notify(PinJob* j){
#ifdef __arm__
    if(!__atomic_load_n(&j->progress,__ATOMIC_RELAXED)||__atomic_load_n(&j->cancelled,__ATOMIC_RELAXED))return;
    NotificationApp* n=furi_record_open(RECORD_NOTIFICATION);
    notification_message(n,j->result==FI_OK?&sequence_single_vibro:&sequence_double_vibro);
    furi_record_close(RECORD_NOTIFICATION);
#else
    (void)j;
#endif
}
#define PIN_STACK 5120u
#define FIDO_STACK 7168u
#define FIDO_HEAP_RESERVE 8192u
#define PIN_HEAP_RESERVE 4096u
typedef struct {
    union {FiPiv* piv;FiOpenPgp* pgp;FiChallenge* challenge;};
    char entry[FI_ID],name[FI_NAME];
} CardSlot;
typedef struct {
    FiCcid ccid;
    CardSlot slots[4];
    uint8_t kind,primary,role;
    char profile[FI_ID];
    bool connected,notified,private_response,pki_only,ssh_only,ssh_app_selected,ssh_key_selected;
    uint32_t chain_started,response_started;
} CardListener;
/* 1 requête CDC bornée ; alloué seulement en session locale explicite */
typedef struct {
    uint8_t frame[2+32+FI_OATH_URI_INPUT_MAX];
    size_t used,expected,ack_used,tx_used;
    uint32_t generation;
    bool connected,closing,sent,ble;
    FiExportOffer export_offer;
    File* export_file;
    uint8_t export_header[71],export_ack[32];
    _Alignas(4) uint8_t export_key[32];
    size_t export_left,export_seq,export_frame;
    uint8_t upload_kind,upload_phase,upload_header[55],upload_ready[32];
    char upload_path[112],upload_target[112];
    bool upload_owned,upload_published;
    uint8_t* inventory;
} ProvisionCdc;
typedef struct {
    FiWeave weave;
    /* Texte tapé sur phone/PC ; callback worker Weave remplit puis publie, UI consomme */
    struct {uint8_t state,size,issued;bool attempted;uint32_t retry_at;uint8_t data[128];} remote;
    FiHid* hid;
    FiNfc* nfc;
    FiBle* ble;
    uint32_t ble_blocked;
    bool ble_ready,ble_closing,ble_fido2,ble_metadata_dirty;
    CardListener* card;
    FiKeyboard usb_keyboard;
    bool keyboard_lock,keyboard_uri;
    uint32_t keyboard_ready_at;
    bool broker_active;
    Screen broker_screen;
    unsigned broker_selection,broker_profile,broker_account;
    uint32_t broker_started, input_epoch, render_at, broker_finished;
    bool broker_cooldown;
    FuriThread* pin_worker;
    PinJob* job; /* Alloué seulement pendant qu'un worker ou sélection de compte le possède */
    FuriThread* worker_reserve; PinJob* job_reserve; /* réservés au lancement */
    Gui* gui;
    Storage* storage;
    ViewDispatcher* dispatcher;
    View* view;
    Screen screen,return_to,rendered_screen;
    unsigned rendered_selection;
    Purpose purpose;
    TextPurpose tp;
    FiProfile profiles[FI_MAX_PROFILES],active;
    uint32_t deadline[FI_MAX_PROFILES];
    size_t np;
    FiEntryRef* refs; /* Alloué au 1er accès liste ; effacé au lock */
    size_t nr;
    char (*backups)[FI_ID];
    char backup[FI_ID];
    size_t nb;
    FiRestoreMode restore_mode;
    FiEntry entry;
    char entry_id[FI_ID];
    _Alignas(4) uint8_t master[32];
    bool opened,confirmed,has_code,editing,storage_ok,emergency_menu;
    char pin[7],first[7],name[FI_NAME],buffer[384],message[45];
    char response[FI_YUBICO_OUTPUT];
    unsigned value_page;
    unsigned pos,selection,category,keyboard,key_selection;
    size_t text_capacity;
    char text_header[FI_NAME];
    uint32_t last,auto_lock,code_value,totp_high_water;
    int32_t clock_correction;
    Screen clock_return;
    uint32_t clock_draft;
    uint32_t clock_frozen_at; /* RTC au gel, le temps d'édition ne décale pas */
    uint8_t clock_field;
    bool clock_frozen;
    bool clock_configured;
    char resume_profile[FI_ID], resume_entry[FI_ID]; /* retour d'un runtime */
    uint8_t resume_kind;
    uint64_t keyboard_totp_counter;
    uint32_t tick_hz;
    uint8_t provision_key[16],provision_receipt[32];
    bool provision_v2;
    ProvisionCdc* provision_cdc;
    uint32_t provision_started,provision_review;
    FiExportOffer export_offer;
    uint32_t export_offered_at;
}
App;
