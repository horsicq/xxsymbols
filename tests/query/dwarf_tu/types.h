enum Color { Red = 3, Blue = 7 };
struct Shared {
    int value;
    long long wide;
    struct Nested { short small; int number; } nested;
    Color color;
};
class OnlyTU { public: int first; double second; };
