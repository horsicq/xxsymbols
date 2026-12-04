/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
int unwind_elf_fixture(int input)
{
    volatile int local = input + 7;
    return local * 3;
}
