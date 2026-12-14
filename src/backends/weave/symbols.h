#pragma once
/* Exports de base + interfaces Weave 1.0.4 optionnelles */
#define FI_WEAVE_NETWORK_SYMBOLS(X) \
    X(weave_context_release) \
    X(weave_get_transport) \
    X(weave_http_get) \
    X(weave_http_request) \
    X(weave_http_request_ex) \
    X(weave_http_upload_file) \
    X(weave_http_upload_file_ex) \
    X(weave_socket_close) \
    X(weave_socket_open) \
    X(weave_socket_receive) \
    X(weave_socket_send) \
    X(weave_socket_subscribe_events) \
    X(weave_socket_unsubscribe_events) \
    X(weave_socket_watch) \
    X(weave_transport_subscribe) \
    X(weave_transport_unsubscribe)
#define FI_WEAVE_INPUT_SYMBOLS(X) \
    X(weave_input_request)
#define FI_WEAVE_USB_SYMBOLS(X) \
    X(weave_usb_acquire) \
    X(weave_usb_acquire_ex) \
    X(weave_usb_ccid_notify) \
    X(weave_usb_cdc_available) \
    X(weave_usb_connected) \
    X(weave_usb_receive) \
    X(weave_usb_release) \
    X(weave_usb_transmit)
#define FI_WEAVE_SECURITY_SYMBOLS(X) \
    X(weave_secret_delete) \
    X(weave_secret_load) \
    X(weave_secret_store) \
    X(weave_security_aead_decrypt) \
    X(weave_security_aead_encrypt) \
    X(weave_security_aes_cbc) \
    X(weave_security_aes_ecb) \
    X(weave_security_digest) \
    X(weave_security_digest_size) \
    X(weave_security_ec_generate) \
    X(weave_security_ec_public) \
    X(weave_security_ecdh) \
    X(weave_security_ecdsa_sign) \
    X(weave_security_ecdsa_verify) \
    X(weave_security_ed25519_generate) \
    X(weave_security_ed25519_public) \
    X(weave_security_ed25519_sign) \
    X(weave_security_ed25519_verify) \
    X(weave_security_ed25519ph_sign) \
    X(weave_security_ed25519ph_verify) \
    X(weave_security_equal) \
    X(weave_security_hkdf_sha256) \
    X(weave_security_hmac) \
    X(weave_security_hmac_sha256) \
    X(weave_security_pbkdf2_sha256) \
    X(weave_security_random) \
    X(weave_security_rsa_generate) \
    X(weave_security_rsa_oaep_decrypt) \
    X(weave_security_rsa_oaep_encrypt) \
    X(weave_security_rsa_private_block) \
    X(weave_security_rsa_public) \
    X(weave_security_rsa_sign) \
    X(weave_security_rsa_verify) \
    X(weave_security_sha256) \
    X(weave_security_wipe)
#define FI_WEAVE_PERMISSIONS_SYMBOLS(X) \
    X(weave_permission_check) \
    X(weave_permission_has) \
    X(weave_permission_revoke_self)
#define FI_WEAVE_SECURITY_V4_SYMBOLS(X) \
    X(weave_security_api_version) \
    X(weave_security_hmac_sha256_init) \
    X(weave_security_hmac_sha256_compute) \
    X(weave_security_hmac_sha256_clear) \
    X(weave_security_job_begin_pbkdf2) \
    X(weave_security_job_begin_sha256) \
    X(weave_security_job_begin_hmac_sha256) \
    X(weave_security_job_step) \
    X(weave_security_job_progress) \
    X(weave_security_job_result) \
    X(weave_security_job_cancel) \
    X(weave_security_aead_hw_selftest) \
    X(weave_security_aead_encrypt_hw) \
    X(weave_security_aead_decrypt_hw)

#define FI_WEAVE_PLATFORM_SYMBOLS(X) \
    X(weave_platform_capabilities) \
    X(weave_platform_state)
#define FI_WEAVE_BLE_SYMBOLS(X) \
    X(weave_ble_acquire_ex) \
    X(weave_ble_release) \
    X(weave_ble_state) \
    X(weave_ble_receive) \
    X(weave_ble_update)
#define FI_WEAVE_NFC_SYMBOLS(X) \
    X(weave_nfc_acquire) \
    X(weave_nfc_release) \
    X(weave_nfc_session) \
    X(weave_nfc_receive_ex) \
    X(weave_nfc_respond)
#define FI_WEAVE_KEYSTORE_SYMBOLS(X) \
    X(weave_keystore_generate) \
    X(weave_keystore_public) \
    X(weave_keystore_sign) \
    X(weave_keystore_derive) \
    X(weave_keystore_decrypt_oaep) \
    X(weave_keystore_delete)

/* Même hash GNU que resolver ELF firmware ; pas de strings nécessaires ds FAP ARM */
#define FI_HASH_weave_context_release 0x216f2701u
#define FI_HASH_weave_get_transport 0x639019a8u
#define FI_HASH_weave_http_get 0xb1e3a27bu
#define FI_HASH_weave_input_request 0x7ced49d4u
#define FI_HASH_weave_http_request 0xb662a004u
#define FI_HASH_weave_http_request_ex 0x0ae27320u
#define FI_HASH_weave_http_upload_file 0xfb63907fu
#define FI_HASH_weave_http_upload_file_ex 0xb3c0d5bbu
#define FI_HASH_weave_socket_close 0xbf64a7bau
#define FI_HASH_weave_socket_open 0x1d1934f6u
#define FI_HASH_weave_socket_receive 0x9ca23e67u
#define FI_HASH_weave_socket_send 0x1d1b38ceu
#define FI_HASH_weave_socket_subscribe_events 0xa68c523au
#define FI_HASH_weave_socket_unsubscribe_events 0x3119d8bdu
#define FI_HASH_weave_socket_watch 0xc0c89cdbu
#define FI_HASH_weave_transport_subscribe 0x2960488au
#define FI_HASH_weave_transport_unsubscribe 0x3ac26d6du
#define FI_HASH_weave_usb_acquire 0x5622b9efu
#define FI_HASH_weave_usb_acquire_ex 0xa0d8c92bu
#define FI_HASH_weave_usb_ccid_notify 0x680e3430u
#define FI_HASH_weave_usb_cdc_available 0x9ce0f80fu
#define FI_HASH_weave_usb_connected 0x6e34ad18u
#define FI_HASH_weave_usb_receive 0x7664f768u
#define FI_HASH_weave_usb_release 0x7707b186u
#define FI_HASH_weave_usb_transmit 0x003a85b7u
#define FI_HASH_weave_secret_delete 0xe0968fd4u
#define FI_HASH_weave_secret_load 0x6a7ab1e1u
#define FI_HASH_weave_secret_store 0xba52952eu
#define FI_HASH_weave_security_aead_decrypt 0x04007d18u
#define FI_HASH_weave_security_aead_encrypt 0x65f92782u
#define FI_HASH_weave_security_aes_cbc 0x29e56293u
#define FI_HASH_weave_security_aes_ecb 0x29e56b35u
#define FI_HASH_weave_security_digest 0x9beb3f33u
#define FI_HASH_weave_security_digest_size 0x39b9ad4du
#define FI_HASH_weave_security_ec_generate 0x9834bb05u
#define FI_HASH_weave_security_ec_public 0x57974e79u
#define FI_HASH_weave_security_ecdh 0x3146b767u
#define FI_HASH_weave_security_ecdsa_sign 0x9fdf5dc3u
#define FI_HASH_weave_security_ecdsa_verify 0x1beaf2e7u
#define FI_HASH_weave_security_ed25519_generate 0xa8f685acu
#define FI_HASH_weave_security_ed25519_public 0x78484360u
#define FI_HASH_weave_security_ed25519_sign 0xa215bb32u
#define FI_HASH_weave_security_ed25519_verify 0x852e6816u
#define FI_HASH_weave_security_ed25519ph_sign 0x80b8318au
#define FI_HASH_weave_security_ed25519ph_verify 0x9647d46eu
#define FI_HASH_weave_security_equal 0x5a25996bu
#define FI_HASH_weave_security_hkdf_sha256 0xe0c44968u
#define FI_HASH_weave_security_hmac 0x314886acu
#define FI_HASH_weave_security_hmac_sha256 0xc69e9a04u
#define FI_HASH_weave_security_pbkdf2_sha256 0x2ea41de4u
#define FI_HASH_weave_security_random 0xbc0685d4u
#define FI_HASH_weave_security_rsa_generate 0x0cf881e3u
#define FI_HASH_weave_security_rsa_oaep_decrypt 0x81a97e37u
#define FI_HASH_weave_security_rsa_oaep_encrypt 0xe3a228a1u
#define FI_HASH_weave_security_rsa_private_block 0x16ac9c5du
#define FI_HASH_weave_security_rsa_public 0x785fc5d7u
#define FI_HASH_weave_security_rsa_sign 0x22ac33e9u
#define FI_HASH_weave_security_rsa_verify 0x8545ea8du
#define FI_HASH_weave_security_sha256 0xbed25cacu
#define FI_HASH_weave_security_wipe 0x3150b148u
#define FI_HASH_weave_permission_check 0xd2071062u
#define FI_HASH_weave_permission_has 0x2e44baa0u
#define FI_HASH_weave_permission_revoke_self 0x9d17a3d9u
#define FI_HASH_weave_security_api_version 0xeaa48f32u
#define FI_HASH_weave_security_hmac_sha256_init 0xe4160a17u
#define FI_HASH_weave_security_hmac_sha256_compute 0xae9e5460u
#define FI_HASH_weave_security_hmac_sha256_clear 0x66698e2au
#define FI_HASH_weave_security_job_begin_pbkdf2 0xb072b26au
#define FI_HASH_weave_security_job_begin_sha256 0xb7d8688au
#define FI_HASH_weave_security_job_begin_hmac_sha256 0x01fcc0a2u
#define FI_HASH_weave_security_job_step 0x8f09f109u
#define FI_HASH_weave_security_job_progress 0xad744f42u
#define FI_HASH_weave_security_job_result 0x75ed900cu
#define FI_HASH_weave_security_job_cancel 0x52a4c133u
#define FI_HASH_weave_security_aead_hw_selftest 0x468d0385u
#define FI_HASH_weave_security_aead_encrypt_hw 0xe504b240u
#define FI_HASH_weave_security_aead_decrypt_hw 0xc89a2816u
#define FI_HASH_weave_platform_capabilities 0x319ee48au
#define FI_HASH_weave_platform_state 0x03e6be41u
#define FI_HASH_weave_ble_release 0xd25198cfu
#define FI_HASH_weave_ble_state 0x287e5d2fu
#define FI_HASH_weave_ble_receive 0xd1aedeb1u
#define FI_HASH_weave_ble_update 0x3cad48f1u
#define FI_HASH_weave_nfc_acquire 0xf08cd77cu
#define FI_HASH_weave_nfc_release 0x1171cf13u
#define FI_HASH_weave_nfc_respond 0x11f6bdadu
#define FI_HASH_weave_keystore_generate 0x48a11f9cu
#define FI_HASH_weave_keystore_public 0xd3a3a150u
#define FI_HASH_weave_keystore_sign 0xce20dd22u
#define FI_HASH_weave_keystore_derive 0xb68cecb0u
#define FI_HASH_weave_keystore_decrypt_oaep 0x106b4cb0u
#define FI_HASH_weave_keystore_delete 0xb6899124u
#define FI_HASH_weave_ble_acquire_ex 0xa25557d4u
#define FI_HASH_weave_nfc_session 0x5ef28636u
#define FI_HASH_weave_nfc_receive_ex 0x9dee8e71u
