/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
namespace sample {
struct Pair { long first; int second; };
volatile int value = 17;
static volatile Pair hidden = {19, 23};
volatile long matrix[2][3] = {{1, 2, 3}, {4, 5, 6}};
typedef unsigned short Small;
volatile Small small = 29;
struct Holder { static volatile int member; };
volatile int Holder::member = 31;
struct Virtual { int payload; virtual long read() const; };
long Virtual::read() const { return payload; }
Virtual object;
}
extern "C" long cpp_use(void)
{
    return sample::value + sample::hidden.first + sample::hidden.second + sample::matrix[1][2] +
           sample::small + sample::Holder::member + sample::object.read();
}
