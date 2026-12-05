#include "types.h"
Shared global_b;
extern "C" int func_b(Shared arg, OnlyTU only, Color shade) {
    Shared local = arg;
    Shared::Nested nested = arg.nested;
    return local.value + nested.number + only.first + shade;
}
