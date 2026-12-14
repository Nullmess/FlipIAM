#pragma once
#include "call.h"
/* FAP exécuté ds SRAM ; taille > vitesse sur STM32 ; GCC 12.3/13.2 supportés */
#if defined(__arm__) && defined(__GNUC__) && !defined(__clang__) && __GNUC__ >= 12
#pragma GCC optimize ("Oz")
#endif

/* Sortir plus gros routines UI de .text ; loader alloue sections SHF_ALLOC à part */
#if defined(__arm__) && defined(__GNUC__)
#define FI_UI_SECTION __attribute__((section(".fi_ui")))
#else
#define FI_UI_SECTION
#endif

/* Loader alloue chaque section exé à part ; code sous le plus gros bloc SRAM */
#if defined(__arm__) && defined(__GNUC__)
#define FI_CODE_SECTION(name) __attribute__((section(name))) FI_SHORT_CALL
#else
#define FI_CODE_SECTION(name)
#endif

/* Gros workers/transport ds leur section ELF dédiée */
#if defined(__arm__) && defined(__GNUC__)
#define FI_NOINLINE __attribute__((noinline))
#else
#define FI_NOINLINE
#endif
