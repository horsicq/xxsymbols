struct Point { int x; int y; int sum() const { return x + y; } };
struct Box { Point lo, hi; int area() const { return (hi.x - lo.x) * (hi.y - lo.y); } };
#ifdef VARIANT
int variant_marker = VARIANT;
#endif
int box_area(int a, int b) { Box box = {{0, 0}, {a, b}}; return box.area() + box.lo.sum(); }
int point_sum(int a) { Point p = {a, a + 1}; return p.sum(); }
