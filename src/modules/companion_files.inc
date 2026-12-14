/* Helpers metadata fichiers bornés partagés, sans état de session */
#define FI_PROVISION_PATH FI_EXT "/provision.fip"
#define FI_PROVISION_RECEIPT FI_EXT "/provision.fir"
#define FI_PROVISION_OVERHEAD 32u
#define FI_PROVISION_SECONDS 120u
#define FI_EXPORT_CHUNK 256u
#define FI_EXPORT_REQUEST 53u
#define FI_EXPORT_BACKUP_MAX (152u+FI_MAX_ENTRIES*176u)
static FI_CODE_SECTION(".fi_comp_setup") bool export_path(const FiExportOffer* o,char path[112]){
    if(o->id[16])return false;
    for(unsigned i=0;i<16;i++)if(!((o->id[i]>='0'&&o->id[i]<='9')||(o->id[i]>='a'&&o->id[i]<='f')))return false;
    if(o->kind==FiExportBackup)snprintf(path,112,FI_BACKUPS "/%.16s.fiam",o->id);
    else if(o->kind==FiExportCertificate)snprintf(path,112,FI_CERT_EXPORT "/%.16s.der",o->id);
    else if(o->kind==FiExportCsr||o->kind==FiExportSpki)snprintf(path,112,FI_CSR_DIR "/%.16s.der",o->id);
    else return false;
    return true;
}
static FI_CODE_SECTION(".fi_comp_setup") size_t export_hash_read(void* f,uint8_t* out,size_t n){
    size_t got=storage_file_read(f,out,n);return storage_file_get_error(f)==FSE_OK?got:0;
}
static FI_CODE_SECTION(".fi_comp_setup") bool export_size_ok(uint8_t kind,uint64_t n){
    if(kind==FiExportInventory)return n>=5&&n<=5+42u*FI_MAX_ENTRIES&&(n-5)%42==0;
    if(kind==FiExportBackup)return n>=152&&n<=FI_EXPORT_BACKUP_MAX&&(n-152)%176==0;
    return kind>=FiExportCertificate&&kind<=FiExportSpki&&n>0&&n<=(kind==FiExportCertificate?FI_CERT_MAX:FI_PKI_CSR_MAX);
}
