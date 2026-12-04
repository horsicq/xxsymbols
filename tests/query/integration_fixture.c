/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
volatile int integration_value = 7;

__declspec(noinline) int integration_frame(int value)
{
    volatile int local[32];
    local[0] = value;
    local[31] = integration_value;
    return local[0] + local[31];
}

void entry(void)
{
    integration_value = integration_frame(integration_value);
}
