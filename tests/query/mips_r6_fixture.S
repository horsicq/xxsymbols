/* Real compact calls: the preceding FDE and the pre-save row differ. */
.set noreorder
.text
.hidden mips_r6_leaf
.cfi_sections .debug_frame
.macro begin name
.globl \name
.type \name,@function
.ent \name
\name:
.cfi_startproc
.cfi_def_cfa $sp,0
.endm
.macro end name
.cfi_endproc
.end \name
.size \name,.-\name
.endm
begin mips_r6_previous
.cfi_def_cfa_offset 64
nop
end mips_r6_previous
begin mips_r6_entry
balc mips_r6_leaf
nop
end mips_r6_entry
begin mips_r6_saved
#ifdef __mips64
daddiu $sp,$sp,-16
.cfi_def_cfa_offset 16
sd $ra,8($sp)
.cfi_offset $ra,-8
#else
addiu $sp,$sp,-16
.cfi_def_cfa_offset 16
sw $ra,12($sp)
.cfi_offset $ra,-4
#endif
balc mips_r6_leaf
nop
end mips_r6_saved
begin mips_r6_leaf
nop
jrc $ra
end mips_r6_leaf
