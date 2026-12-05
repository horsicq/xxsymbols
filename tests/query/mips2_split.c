/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Second compilation unit of the split-DWARF (-gsplit-dwarf) fixture. */
__attribute__((noinline)) int mips2_split_second(int value)
{
    __asm__ volatile("" : "+r"(value));
    return value * 3;
}
