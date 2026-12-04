/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: the pieces of Qt behaviour the output depends on. The
 * generic helpers (arena, buffers, sets, checked allocation) are xxfclib's.
 */
#include "xxsym_pdb_int.h"

#include <limits.h>
#include <string.h>

#include "xxfclib/memory/xx_memory.h"

#ifdef _WIN32
#include <windows.h>
#endif

/* ---- Qt behaviour ------------------------------------------------------------- */

bool xxsym_int_pdb_is_ascii(const char *text)
{
    const unsigned char *cursor = (const unsigned char *)text;

    while (*cursor) {
        if (*cursor & 0x80) {
            return false;
        }

        cursor++;
    }

    return true;
}

/* Decodes one code point the way Qt 5's QUtf8Functions::fromUtf8 does.
 * Returns the number of bytes consumed; *code_point is 0xFFFD and the result
 * is 1 for anything invalid (overlong, surrogate, out of range, truncated). */
static size_t qt_utf8_decode(const unsigned char *text, size_t available, uint32_t *code_point)
{
    unsigned char lead = text[0];
    size_t need;
    uint32_t value;
    uint32_t minimum;
    size_t index;

    if (lead < 0x80) {
        *code_point = lead;
        return 1;
    }

    *code_point = 0xFFFD;

    if (lead < 0xC2) {
        return 1; /* continuation byte or overlong two byte form */
    } else if (lead < 0xE0) {
        need = 2;
        value = lead & 0x1F;
        minimum = 0x80;
    } else if (lead < 0xF0) {
        need = 3;
        value = lead & 0x0F;
        minimum = 0x800;
    } else if (lead < 0xF5) {
        need = 4;
        value = lead & 0x07;
        minimum = 0x10000;
    } else {
        return 1;
    }

    if (available < need) {
        return 1;
    }

    for (index = 1; index < need; index++) {
        if ((text[index] & 0xC0) != 0x80) {
            return 1;
        }

        value = (value << 6) | (text[index] & 0x3F);
    }

    if ((value < minimum) || ((value >= 0xD800) && (value <= 0xDFFF)) || (value > 0x10FFFF)) {
        return 1;
    }

    *code_point = value;

    return need;
}

size_t xxsym_int_pdb_qt_utf8_to_utf16(const char *text, uint16_t *out)
{
    const unsigned char *source = (const unsigned char *)text;
    size_t length = strlen(text);
    size_t position = 0;
    size_t count = 0;

    while (position < length) {
        uint32_t code_point;

        position += qt_utf8_decode(source + position, length - position, &code_point);

        if (code_point >= 0x10000) {
            code_point -= 0x10000;

            if (out) {
                out[count] = (uint16_t)(0xD800 + (code_point >> 10));
                out[count + 1] = (uint16_t)(0xDC00 + (code_point & 0x3FF));
            }

            count += 2;
        } else {
            if (out) {
                out[count] = (uint16_t)code_point;
            }

            count++;
        }
    }

    return count;
}

size_t xxsym_int_pdb_qt_utf16_length(const char *text)
{
    return xxsym_int_pdb_qt_utf8_to_utf16(text, NULL);
}

uint32_t xxsym_int_pdb_string_hash(const char *text)
{
    /* The loop of the original runs over QString::size() (UTF-16 units) but
     * reads the UTF-8 bytes, so a name with non ASCII characters is hashed
     * only up to that many bytes. `text` is already what toUtf8() gives. */
    uint32_t result = 0;
    size_t size = xxsym_int_pdb_qt_utf16_length(text);
    size_t index;

    for (index = 0; index < size; index++) {
        int bit;

        result ^= (unsigned char)text[index];

        for (bit = 0; bit < 8; bit++) {
            result = (result & 1) ? ((result >> 1) ^ 0x82f63b78u) : (result >> 1);
        }
    }

    return ~result;
}

/* ---- QString::toUpper ------------------------------------------------------------ */

typedef struct qt_upper_entry {
    uint32_t code_point;
    uint32_t upper[3];
} qt_upper_entry;

static const qt_upper_entry g_qt_upper[] = {
#include "xxsym_pdb_upper_qt.inc"
};

static void append_code_point(xx_buf_t *out, uint32_t code_point)
{
    char bytes[4];
    size_t length;

    if (code_point < 0x80) {
        bytes[0] = (char)code_point;
        length = 1;
    } else if (code_point < 0x800) {
        bytes[0] = (char)(0xC0 | (code_point >> 6));
        bytes[1] = (char)(0x80 | (code_point & 0x3F));
        length = 2;
    } else if (code_point < 0x10000) {
        bytes[0] = (char)(0xE0 | (code_point >> 12));
        bytes[1] = (char)(0x80 | ((code_point >> 6) & 0x3F));
        bytes[2] = (char)(0x80 | (code_point & 0x3F));
        length = 3;
    } else {
        bytes[0] = (char)(0xF0 | (code_point >> 18));
        bytes[1] = (char)(0x80 | ((code_point >> 12) & 0x3F));
        bytes[2] = (char)(0x80 | ((code_point >> 6) & 0x3F));
        bytes[3] = (char)(0x80 | (code_point & 0x3F));
        length = 4;
    }

    xx_buf_append(out, bytes, length);
}

void xxsym_int_pdb_qt_to_upper(xx_buf_t *out, const char *text)
{
    const unsigned char *source = (const unsigned char *)text;
    size_t length = strlen(text);
    size_t position = 0;

    while (position < length) {
        uint32_t code_point;
        size_t used = qt_utf8_decode(source + position, length - position, &code_point);
        size_t low = 0;
        size_t high = sizeof(g_qt_upper) / sizeof(g_qt_upper[0]);

        if ((used == 1) && (source[position] >= 0x80)) {
            /* not UTF-8: keep the byte */
            xx_buf_append(out, (const char *)source + position, 1);
            position++;
            continue;
        }

        while (low < high) {
            size_t middle = low + (high - low) / 2;

            if (g_qt_upper[middle].code_point < code_point) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }

        if ((low < sizeof(g_qt_upper) / sizeof(g_qt_upper[0])) && (g_qt_upper[low].code_point == code_point)) {
            int index;

            for (index = 0; (index < 3) && g_qt_upper[low].upper[index]; index++) {
                append_code_point(out, g_qt_upper[low].upper[index]);
            }
        } else {
            xx_buf_append(out, (const char *)source + position, used);
        }

        position += used;
    }
}

/* Parses a place marker at text (which points at '%'). Returns its length and
 * number, or 0 when it is not one. QString accepts %N, %NN and %LN. */
static size_t qt_arg_marker(const char *text, int *number)
{
    size_t length = 1;
    int value;

    if (text[length] == 'L') {
        length++;
    }

    if ((text[length] < '0') || (text[length] > '9')) {
        return 0;
    }

    value = text[length] - '0';
    length++;

    if ((text[length] >= '0') && (text[length] <= '9')) {
        value = value * 10 + (text[length] - '0');
        length++;
    }

    *number = value;

    return length;
}

void xxsym_int_pdb_qt_arg(xx_buf_t *out, const char *format, const char *argument)
{
    int lowest = INT_MAX;
    const char *cursor;

    for (cursor = format; *cursor; cursor++) {
        if (*cursor == '%') {
            int number = 0;
            size_t length = qt_arg_marker(cursor, &number);

            if (length) {
                if (number < lowest) {
                    lowest = number;
                }

                cursor += length - 1;
            }
        }
    }

    if (lowest == INT_MAX) {
        /* QString::arg: "Argument missing", the string is returned as it is */
        xx_buf_append_str(out, format);
        return;
    }

    cursor = format;

    while (*cursor) {
        if (*cursor == '%') {
            int number = 0;
            size_t length = qt_arg_marker(cursor, &number);

            if (length) {
                if (number == lowest) {
                    xx_buf_append_str(out, argument);
                } else {
                    xx_buf_append(out, cursor, length);
                }

                cursor += length;
                continue;
            }
        }

        xx_buf_append_char(out, *cursor);
        cursor++;
    }
}

/* QChar::isSpace for the code point that starts at text (length bytes left).
 * Returns the byte length of the space, 0 when it is not one. */
static size_t qt_space_at(const unsigned char *text, size_t length)
{
    uint32_t code_point;
    size_t used;

    if (!length) {
        return 0;
    }

    if (text[0] < 0x80) {
        return (((text[0] >= 9) && (text[0] <= 13)) || (text[0] == 32)) ? 1 : 0;
    }

    used = qt_utf8_decode(text, length, &code_point);

    if ((code_point == 0x85) || (code_point == 0xA0) || (code_point == 0x1680) || ((code_point >= 0x2000) && (code_point <= 0x200A)) || (code_point == 0x2028) ||
        (code_point == 0x2029) || (code_point == 0x202F) || (code_point == 0x205F) || (code_point == 0x3000)) {
        return used;
    }

    return 0;
}

const char *xxsym_int_pdb_qt_trim(const char *text, size_t *length)
{
    const unsigned char *start = (const unsigned char *)text;
    size_t size = *length;

    for (;;) {
        size_t used = qt_space_at(start, size);

        if (!used) {
            break;
        }

        start += used;
        size -= used;
    }

    while (size) {
        /* step back to the start of the last code point */
        size_t back = 1;
        size_t used;

        while ((back < size) && (back < 4) && ((start[size - back] & 0xC0) == 0x80)) {
            back++;
        }

        used = qt_space_at(start + size - back, back);

        if ((!used) || (used != back)) {
            break;
        }

        size -= back;
    }

    *length = size;

    return (const char *)start;
}

char *xxsym_int_pdb_qt_complete_base_name(const char *path)
{
    const char *name = path;
    const char *cursor;
    const char *dot = NULL;
    size_t length;
    char *result;

    for (cursor = path; *cursor; cursor++) {
#ifdef _WIN32
        if ((*cursor == '/') || (*cursor == '\\')) {
#else
        if (*cursor == '/') {
#endif
            name = cursor + 1;
        }
    }

#ifdef _WIN32
    /* "C:name": the drive is not part of the file name */
    if ((name == path) && path[0] && (path[1] == ':')) {
        name = path + 2;
    }
#endif

    for (cursor = name; *cursor; cursor++) {
        if (*cursor == '.') {
            dot = cursor;
        }
    }

    length = dot ? (size_t)(dot - name) : strlen(name);
    result = (char *)xx_mem_alloc(length + 1);

    if (result) {
        memcpy(result, name, length);
        result[length] = 0;
    }

    return result;
}

int xxsym_int_pdb_collator_compare_utf16(const uint16_t *left, size_t left_length, const uint16_t *right, size_t right_length)
{
    size_t index;

    /* QCollator::compare(QStringView, QStringView) of Qt 5.15 */
    if (!left_length) {
        return right_length ? -1 : 0;
    }

    if (!right_length) {
        return 1;
    }

#ifdef _WIN32
    /* A default constructed QCollator follows the default QLocale, which is
     * the locale of the user; Qt calls CompareStringEx with no flags. */
    if ((left_length <= (size_t)INT_MAX) && (right_length <= (size_t)INT_MAX)) {
        int result = CompareStringEx(LOCALE_NAME_USER_DEFAULT, 0, (LPCWCH)left, (int)left_length, (LPCWCH)right, (int)right_length, NULL, NULL, 0);

        if (result) {
            return result - 2;
        }
    }
#endif

    /* Portable fallback, and what Qt does for the "C" locale: code units */
    for (index = 0; (index < left_length) && (index < right_length); index++) {
        if (left[index] != right[index]) {
            return (left[index] < right[index]) ? -1 : 1;
        }
    }

    if (left_length == right_length) {
        return 0;
    }

    return (left_length < right_length) ? -1 : 1;
}
