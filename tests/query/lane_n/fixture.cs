// Copyright (c) 2026 hors<horsicq@gmail.com>
// SPDX-License-Identifier: MIT
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Alias = System.Collections.Generic.Dictionary<string, int>;
public static class PortableFixture
{
    public static int Nested(int a)
    {
        const int Answer = 42;
        const string Text = "portable Ω";
        const decimal Money = 12.5m;
        int result = a + Answer;
        if (result > 0)
        {
            int inner = Text.Length;
            result += inner + (int)Money;
        }
#line hidden
        result++;
#line 200 "virtual-file.cs"
        result += 2;
#line default
        return result;
    }
    public static async Task<int> Async(int input)
    {
        int kept = input + 1;
        await Task.Yield();
        kept += input;
        await Task.Delay(1);
        return kept;
    }
    public static IEnumerable<int> Iterator(int value)
    {
        int held = value + 1;
        yield return held;
        yield return held + 1;
    }
    public static int Imports()
    {
        Alias map = new Alias();
        map["x"] = 3;
        return map["x"];
    }
}
