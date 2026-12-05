#include "types.h"
Shared global_a;
extern "C" int func_a(Shared arg, OnlyTU only, Color shade) {
    Shared local = arg;
    Shared::Nested nested = arg.nested;
    return local.value + nested.number + only.first + shade;
}
