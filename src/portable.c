/* Note ELF lue par loader Weave ; FAP compatible toute API majeure */
__asm__(".section .note.weaveportable,\"\",%note\n.balign 4\n.long 6\n.long 0\n.long 1\n.asciz \"Weave\"\n.balign 4\n.previous");
