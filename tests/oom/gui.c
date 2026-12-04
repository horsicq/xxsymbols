/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * The real GUI worker and document lifecycle, without widgets or windows. */
#define OOM_WRAPPER
#include "plain.h"
#include "gui.h"
#include <windows.h>
int main(int argc, char **argv)
{
    gui_document document = {0};
    gui_job *job;
    xxsym_pdb_options options;
    char message[1024];
    int status = 1;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 3) {
        return 2;
    }
    job = gui_job_start_open(argv[1], NULL, GUI_CANCEL_NONE);
    if (job && gui_job_finish(job, &document, message, sizeof(message), NULL) == GUI_JOB_OK) {
        xxsym_pdb_default_options(&options);
        options.result_file_name = argv[2];
        job = gui_job_start_export(&document, &options, GUI_CANCEL_NONE);
        if (job && gui_job_finish(job, NULL, message, sizeof(message), NULL) == GUI_JOB_OK) {
            status = 0;
        }
    }
    gui_document_close(&document);
    oom_finish(status);
    return status;
}
