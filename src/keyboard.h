#pragma once
#include "call.h"
#include "backends/weave/backend.h"
/* Session clavier USB exclusive ; pas Enter ni raccourcis ; confirm après enum USB */
typedef enum {FiKeyboardIdle,FiKeyboardWaiting,FiKeyboardReady,FiKeyboardTyping,FiKeyboardClosing,FiKeyboardDone,FiKeyboardFailed} FiKeyboardState;
typedef enum {FiKeyboardUS,FiKeyboardFR,FiKeyboardDE,FiKeyboardLayoutCount} FiKeyboardLayout;
typedef struct {
    FiKeyboardState state;
    FiKeyboardLayout layout;
    bool leased,pressed,success,zero_sent;
    uint32_t since,last;
    uint8_t data[320];
    uint16_t size,index;
} FiKeyboard;
FI_SHORT_CALL bool fi_keyboard_key(uint8_t ch,uint8_t report[8]);
FI_SHORT_CALL bool fi_keyboard_key_layout(FiKeyboardLayout layout,uint8_t ch,uint8_t report[8]);
FI_SHORT_CALL bool fi_keyboard_set_layout(FiKeyboard* k,FiKeyboardLayout layout);
FI_SHORT_CALL const char* fi_keyboard_layout_name(FiKeyboardLayout layout);
FI_SHORT_CALL bool fi_keyboard_open(FiKeyboard* k,const FiWeave* api,uint32_t now);
FI_SHORT_CALL bool fi_keyboard_begin(FiKeyboard* k,const FiWeave* api,const uint8_t* data,size_t size,uint32_t now);
FI_SHORT_CALL void fi_keyboard_cancel(FiKeyboard* k,uint32_t now);
FI_SHORT_CALL void fi_keyboard_poll(FiKeyboard* k,const FiWeave* api,uint32_t now);
