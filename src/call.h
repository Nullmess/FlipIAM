#pragma once
/* Fct FlipIAM ds même fenêtre SRAM CPU1 ; firmware/libc en long range */
#if defined(__arm__) && defined(__GNUC__) && !defined(__clang__)
#define FI_SHORT_CALL __attribute__((short_call))
#else
#define FI_SHORT_CALL
#endif
