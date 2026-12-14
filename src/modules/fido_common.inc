bool fi_fido_hmac_available(const FiWeave* api){
    return api&&api->security&&api->weave_security_ec_generate&&api->weave_security_ecdh&&api->weave_security_sha256&&api->weave_security_aes_cbc&&api->weave_security_random;
}
