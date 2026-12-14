/** API USB Weave v2 ; lease explicite HID/CCID/CDC, consent 1 fois par boot */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WEAVE_USB_API_VERSION 3U
#define WEAVE_USB_HID_REPORT_SIZE 64U
#define WEAVE_USB_CCID_FRAME_MAX 271U
#define WEAVE_USB_CDC_PACKET_SIZE 64U
#define WEAVE_USB_CCID_PIN_VERIFY 1U
#define WEAVE_USB_CCID_PIN_MODIFY 2U

typedef enum {
    WeaveUsbModeHid = 1,
    WeaveUsbModeCcid = 2,
    WeaveUsbModeHidCcid = 3,
    WeaveUsbModeCdc = 4, /* Flux CDC ACM exclusif ; pas le port RPC */
} WeaveUsbMode;

typedef enum {
    WeaveUsbChannelHid = 0,
    WeaveUsbChannelCcid = 1,
    WeaveUsbChannelCdc = 2,
} WeaveUsbChannel;

typedef enum {
    WeaveUsbOk = 0,
    WeaveUsbBusy,
    WeaveUsbInvalid,
    WeaveUsbNotOwner,
    WeaveUsbDisconnected,
    WeaveUsbNoData,
    WeaveUsbDenied,
} WeaveUsbResult;

/* Config HID optionnelle, report_size 1..64 ; NULL = descripteur CTAP 64 o */
WeaveUsbResult weave_usb_acquire_ex(
    void* owner, WeaveUsbMode mode, const uint8_t* hid_report_descriptor,
    size_t hid_descriptor_size, uint8_t report_size);

/* bPINSupport avant énumération ; FAP gère PC_to_RDR_Secure (0x69), flags=0 legacy */
WeaveUsbResult weave_usb_acquire_config(void* owner, WeaveUsbMode mode,
    const uint8_t* hid_report_descriptor, size_t hid_descriptor_size,
    uint8_t report_size, uint8_t pin_support);

/* Mode exclusif ; owner pointeur stable non NULL ; WeaveUsbBusy si RPC actif */
WeaveUsbResult weave_usb_acquire(void* owner, WeaveUsbMode mode);
WeaveUsbResult weave_usb_release(void* owner);
/* Trames bufferisées firmware, buffer 64 o HID / 271 o CCID, NoData si vide */
WeaveUsbResult weave_usb_receive(
    void* owner, WeaveUsbChannel channel, uint8_t* buffer, size_t capacity, size_t* size);
/* Non bloquant ; Busy = TX en cours ; CDC 1..64 o par appel, retry Busy */
WeaveUsbResult weave_usb_transmit(
    void* owner, WeaveUsbChannel channel, const uint8_t* buffer, size_t size);
/* Notifie présence/absence du slot CCID ; FAP gère le reste, émet NotifySlotChange */
WeaveUsbResult weave_usb_ccid_notify(void* owner, bool present);
/* Host USB configuré et port actif ; indép. du Bluetooth */
bool weave_usb_connected(void* owner);
/* Vrai seulement si mode CDC actif et aucun lease USB Weave */
bool weave_usb_cdc_available(void);

#ifdef __cplusplus
}
#endif
