int g_value = 7;
int add(int a, int b) {
    static int counter;
    int c = a + b;
    counter += c;
    return c * g_value + counter;
}
int start(void) {
    return add(1, 2);
}
