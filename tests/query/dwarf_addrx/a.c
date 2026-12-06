/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
typedef struct Record { long value; char tail[7]; } Record;
volatile int c_global = 7;
static volatile long c_static = 9;
volatile char c_array[17] = {1, 2};
volatile Record c_record = {11, {3}};
volatile int *c_pointer = &c_global;
__thread int c_tls = 13;
long c_use(void)
{
    return c_global + c_static + c_array[3] + c_record.value + *c_pointer + c_tls;
}
