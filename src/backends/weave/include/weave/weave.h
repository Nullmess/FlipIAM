/* API réseau Weave via Storage RPC ; callbacks sur worker réseau ; `data` emprunté */
#ifndef WEAVE_H
#define WEAVE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RECORD_WEAVE "weave"
#define WEAVE_API_VERSION 4
#define WEAVE_URL_MAX 384
#define WEAVE_RESPONSE_MAX 512  /* Par callback / chunk de requête inline, pas le total */
#define WEAVE_STREAM_MAX (16UL * 1024UL * 1024UL)
#define WEAVE_QUEUE_MAX 4
#define WEAVE_HTTP_HEADERS_MAX 8
#define WEAVE_INPUT_MAX 128U        /* Octets de texte renvoyés par weave_input_request */
#define WEAVE_INPUT_PROMPT_MAX 48U  /* Prompt ASCII imprimable affiché sur le companion */

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Weave Weave;
typedef enum {
    WeaveTransportNone, WeaveTransportBle, WeaveTransportUsb
} WeaveTransport;
typedef enum {
    WeaveStatusOk, WeaveStatusOffline, WeaveStatusBusy, WeaveStatusInvalid,
    WeaveStatusTooLarge, WeaveStatusTimeout, WeaveStatusRemoteError,
    WeaveStatusDenied
} WeaveStatus;
typedef enum {
    WeaveSocketTcp, WeaveSocketUdp, WeaveSocketWebSocket
} WeaveSocketType;
typedef enum { WeaveInputText = 0, WeaveInputSecret = 1 } WeaveInputKind;

typedef struct {
    uint32_t id;
    WeaveStatus status;
    uint16_t http_status; /* Status HTTP, ou ID de session socket sur OPEN */
    const uint8_t* data;
    size_t size;
    uint32_t offset; /* Offset en octets ds le flux de réponse */
    uint32_t total;  /* Nb d'octets de la réponse complète */
    bool more;       /* Vrai si d'autres callbacks suivent pour cette requête */
} WeaveResponse;
typedef void (*WeaveCallback)(const WeaveResponse* response, void* context);
typedef struct {
    const char* name; /* Nom de champ HTTP ASCII ; champs hop-by-hop interdits rejetés */
    const char* value; /* ASCII imprimable, sans CR ni LF */
} WeaveHttpHeader;
/* Notifs dispo transport, limitées à l'ID appli ; (un)subscribe depuis son thread */
typedef void (*WeaveTransportCallback)(WeaveTransport transport, void* context);
/* Push TCP/UDP/WebSocket surveillé, chunks 512 o ; `data` emprunté */
typedef struct {
    WeaveSocketType type;
    uint16_t session;
    const uint8_t* data;
    size_t size;
    uint32_t offset;
    uint32_t total;
    bool more;
} WeaveSocketEvent;
typedef void (*WeaveSocketEventCallback)(const WeaveSocketEvent* event, void* context);

WeaveTransport weave_get_transport(Weave* weave);
/* FIFO async bornée (WEAVE_QUEUE_MAX), 1 requête à la fois via mailbox WN2 */
bool weave_transport_subscribe(Weave* weave, WeaveTransportCallback cb, void* context);
void weave_transport_unsubscribe(Weave* weave, WeaveTransportCallback cb, void* context);
WeaveStatus weave_http_get(Weave* weave, const char* url, WeaveCallback cb, void* ctx);
WeaveStatus weave_http_request(Weave* weave, const char* method, const char* url,
    const uint8_t* body, size_t length, WeaveCallback cb, void* ctx);
/* HTTPX v3, headers + corps inline en trame 512 o ; HTTPS exigé ; pas de secrets ds mailbox */
WeaveStatus weave_http_request_ex(Weave* weave, const char* method, const char* url,
    const WeaveHttpHeader* headers, size_t header_count,
    const uint8_t* body, size_t length, WeaveCallback cb, void* ctx);
WeaveStatus weave_http_upload_file_ex(Weave* weave, const char* method, const char* url,
    const WeaveHttpHeader* headers, size_t header_count,
    const char* sd_path, WeaveCallback cb, void* ctx);
/* Stream l'upload depuis un fichier SD ; jamais tout en RAM */
WeaveStatus weave_http_upload_file(Weave* weave, const char* method,
    const char* url, const char* sd_path, WeaveCallback cb, void* ctx);
/* Callbacks OPEN renvoient l'ID de session dans http_status ; sockets sortantes seules */
WeaveStatus weave_socket_open(Weave* weave, WeaveSocketType type,
    const char* host_or_wss_url, uint16_t port, WeaveCallback cb, void* ctx);
WeaveStatus weave_socket_send(Weave* weave, WeaveSocketType type,
    uint16_t session, const uint8_t* body, size_t length, WeaveCallback cb, void* ctx);
WeaveStatus weave_socket_receive(Weave* weave, WeaveSocketType type,
    uint16_t session, WeaveCallback cb, void* ctx);
WeaveStatus weave_socket_close(Weave* weave, WeaveSocketType type,
    uint16_t session, WeaveCallback cb, void* ctx);
/* WATCH active données socket non sollicitées ; subscribe avant, unwatch avant libération */
WeaveStatus weave_socket_watch(Weave* weave, WeaveSocketType type,
    uint16_t session, bool enabled, WeaveCallback cb, void* ctx);
bool weave_socket_subscribe_events(Weave* weave, WeaveSocketEventCallback cb, void* ctx);
void weave_socket_unsubscribe_events(Weave* weave, WeaveSocketEventCallback cb, void* ctx);
/* Vider et détacher le contexte callback avant unload ; false = timeout, garder le code */
bool weave_context_release(Weave* weave, void* context, uint32_t timeout_ms);

/* Saisie texte distante via companion, chiffrée bout en bout ; clavier local en secours */
WeaveStatus weave_input_request(Weave* weave, const char* prompt, WeaveInputKind kind,
    size_t max_length, WeaveCallback cb, void* ctx);

#ifdef __cplusplus
}
#endif
#endif
