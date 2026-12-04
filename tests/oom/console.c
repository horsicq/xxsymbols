/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#undef main
#include <windows.h>
#include "plain.h"
int oom_original_main(int argc, char **argv);
int main(int argc, char **argv)
{
    int status;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    status = oom_original_main(argc, argv);
    oom_finish(status);
    return status;
}
