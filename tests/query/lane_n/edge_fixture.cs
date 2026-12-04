// Copyright (c) 2026 hors<horsicq@gmail.com>
// SPDX-License-Identifier: MIT
using System.Collections.Generic;

public static class EdgeFixture
{
    public static object Constants()
    {
        const int[] a = null;
        const List<int> b = null;
        const nint n = 0;
        const nuint u = 0;
        const int[,] matrix = null;
        const object obj = null;
        const string text = null;
        return new object[] { a, b, n, u, matrix, obj, text };
    }

#line hidden
    public static int LocalsWithoutPoints(int input)
    {
        int local = input + 1;
        return local;
    }
#line default
}
