/* SPDX-License-Identifier: MIT */
struct SessionBase { int value; };
struct SessionDerived : SessionBase { int other; int method(int x) { return x + other; } };
SessionDerived session_cpp_fixture;
