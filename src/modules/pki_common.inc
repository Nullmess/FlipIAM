bool fi_pki_available(const FiWeave* api){return api&&api->security&&api->weave_security_ec_generate&&api->weave_security_ec_public&&api->weave_security_sha256&&api->weave_security_ecdsa_sign;}
bool fi_pgp_ed_available(const FiWeave* api){return api&&api->security&&api->weave_security_sha256&&api->weave_security_ed25519_generate&&api->weave_security_ed25519_public&&api->weave_security_ed25519_sign;}
bool fi_pki_rsa_available(const FiWeave* api){
    return api&&api->security&&api->weave_security_rsa_generate&&api->weave_security_rsa_public&&api->weave_security_rsa_sign&&api->weave_security_rsa_verify&&api->weave_security_random;
}
bool fi_piv_rsa_decrypt_available(const FiWeave* api){
    return fi_pki_rsa_available(api)&&api->weave_security_rsa_private_block;
}
