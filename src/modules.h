#pragma once
#include "call.h"
#include <stdbool.h>
/* Appelé seulement par dispatcher, avant start ou après join workers */
FI_SHORT_CALL bool fi_modules_open_fido(void);
FI_SHORT_CALL bool fi_modules_open_cards(void);
FI_SHORT_CALL bool fi_modules_open_card_setup(void);
FI_SHORT_CALL void fi_modules_close_fido(void);
FI_SHORT_CALL void fi_modules_close_cards(void);
FI_SHORT_CALL bool fi_modules_open_backup(void);
FI_SHORT_CALL void fi_modules_close_backup(void);

/* Dernier échec ouverture module côté dispatcher, avant tout autre appel */
typedef enum {FiModuleNone,FiModuleMemory,FiModuleIntegrity,FiModuleLoad,FiModuleAbi} FiModuleFailure;
FI_SHORT_CALL FiModuleFailure fi_modules_last_failure(void);
