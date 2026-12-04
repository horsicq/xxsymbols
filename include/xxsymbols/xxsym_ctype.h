/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * A format-neutral model of C/C++ types, as the xxsym_ctype_header writer (and
 * CDWARFRipper later) needs them: a database of type records addressed by a
 * 32-bit id, filled by an adapter (CPDBRipper turns a Microsoft PDB into it,
 * CDWARFRipper will turn DWARF into it) and owned by a database.
 *
 * What a record can express:
 *  - primitives: the C spelling (xxsym_ctype_primitive), the size, the
 *    explicit signedness / category and types
 *    without a C spelling (XXSYM_CTYPE_PRIM_NONE: a byte array of size bytes);
 *    a primitive may also be a pointer (pointer_size, for formats that keep
 *    pointer types as primitive indexes);
 *  - pointers: size bytes, plain / lvalue reference / rvalue
 *    reference / member data pointer / member function pointer;
 *  - const / volatile / unaligned modifiers;
 *  - arrays: the element type, total size, optional count and byte stride;
 *  - functions: the return type, the parameter type ids, a variadic flag,
 *    the calling convention, and for member
 *    functions the type of the this parameter (a pointer whose pointee
 *    modifier carries the cv of the method);
 *  - bit fields: the underlying type, the position and the width;
 *  - enums: name, underlying type (element), scoped flag, the values with
 *    the numeric leaf they were stored in (xxsym_ctype_num_leaf: the signedness
 *    the value was written with);
 *  - UDTs (struct / class / union / interface): name, tag (the name an
 *    identifier is made from, when the adapter renamed anonymous tags),
 *    size, defined or forward reference only, and for a forward reference
 *    the definition it resolves to (definition);
 *  - the field list of a UDT / enum, in order:
 *      data members (name, type, offset in bytes, access; a bit field's
 *        position is the bit offset of its record),
 *      static members (name, type, access),
 *      base classes (offset in bytes, or virtual / indirect virtual with
 *        the vbptr type and its offset),
 *      the vfptr (LF_VFUNCTAB of a PDB, a vtable pointer elsewhere),
 *      methods (name, the function type with its this type and cv, access,
 *        the property: vanilla / virtual / static / friend / introducing /
 *        pure, the vtable offset, the pseudo / compiler-generated
 *        attributes), as single methods or an overload list,
 *      nested types (name, target).
 *
 * Offsets are in bytes; a data member that is a bit field additionally has
 * the bit position in its bit field record. A DWARF adapter fills the same
 * records (DW_AT_data_member_location in bits converts to bytes plus the
 * bit position). A plain MEMBER's bit_offset is ignored unless its type is
 * BITFIELD; the bit field's bit_position and the field's bit_offset add.
 *
 * Adapter / writer contract:
 *  - Reserve id 0 for void / no type. Optional references (this_type,
 *    vbptr_type, definition) use 0 for none; never give a real type id 0.
 *    If a void record is needed, insert a PRIMITIVE / PRIM_VOID at id 0.
 *  - Insert ids in ascending order. A DWARF adapter assigns all ids first,
 *    then inserts records in that order and fills their references. Growing
 *    the table invalidates record pointers, so reserve first or reacquire
 *    pointers by id. Payloads copied into the arena remain stable.
 *  - The writer reads common id/kind/is_valid and, for UDT / ENUM, name,
 *    tag, fields, is_forward_ref and definition. UDT size is authoritative;
 *    ENUM size is always the underlying type's size (0 if unknown), ignoring
 *    the enum record's size. A DWARF adapter must supply an underlying type,
 *    synthesised from DW_AT_byte_size when DW_AT_type is absent.
 *  - PRIMITIVE uses primitive, size, category, is_signed, pointer_size and
 *    optional c_spelling/cpp_spelling. Built-in spellings follow MSVC sizes
 *    (notably wchar_t/char16_t/char32_t in C); use the spelling overrides for
 *    other targets, e.g. a 4-byte wchar_t. cpp_spelling falls back to
 *    c_spelling, which falls back to primitive.
 *  - MODIFIER uses element/is_const/is_volatile; POINTER and references use
 *    element/size and pointer cv; member pointers are opaque size bytes.
 *    ARRAY uses element/size/element_count/stride. FUNCTION and
 *    MEMBER_FUNCTION use element (return), args/arg_count, variadic,
 *    args_unspecified and calling_convention; methods also use this_type.
 *    BITFIELD uses element/bit_position/bit_size. ENUM uses is_scoped and
 *    its ENUMERATE fields' name/value/value_leaf.
 *  - MEMBER uses name/type/offset/access and bit_offset only for BITFIELD;
 *    BASE uses type/offset/access; VBASE/IVBASE use type/access/vbptr_type/
 *    vbptr_offset; VFUNCTAB uses type/offset. STATIC uses name/type/access
 *    and optional has_value/value/value_is_signed. METHOD and METHODS use
 *    name, function type, access/property, pseudo/compiler-generated flags,
 *    vtable_offset/has_vtable_offset and optional param_names/param_name_count
 *    (on each overload entry for METHODS). param_name_count must equal
 *    arg_count; a supplied array with another count leaves names unset.
 *    NESTED uses name/type.
 *  - containing_type, is_unaligned and vbtable_index are optional metadata
 *    currently unused by the writer; FRIEND/OTHER fields are not emitted.
 *    Zero initialisation supplies defaults for all optional fields.
 *  - Model strings and arrays must outlive xxsym_ctype_write_header; the copy
 *    helpers put them in the database arena. Symbol callback results are
 *    borrowed: parameter-name arrays and strings, and type_source strings,
 *    must remain valid until xxsym_ctype_write_header returns. Model parameter
 *    names and static values take precedence over the symbol callbacks.
 */
#ifndef XXSYM_CTYPE_H
#define XXSYM_CTYPE_H

#include "xxsymbols/xxsym_defs.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xxfclib/memory/xx_arena.h"
#include "xxfclib/xxfc_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The kind of a type record. UDT kinds keep the order struct, class, union,
 * interface so an adapter with the same numbering can compute the kind. */
typedef enum xxsym_ctype_kind {
    XXSYM_CTYPE_INVALID = 0,
    XXSYM_CTYPE_PRIMITIVE,               /* primitive (xxsym_ctype_primitive) */
    XXSYM_CTYPE_MODIFIER,                /* const / volatile / unaligned */
    XXSYM_CTYPE_POINTER,                 /* a plain pointer */
    XXSYM_CTYPE_LVALUE_REFERENCE,        /* a pointer that spells "T &" */
    XXSYM_CTYPE_RVALUE_REFERENCE,        /* a pointer that spells "T &&" */
    XXSYM_CTYPE_MEMBER_POINTER_DATA,     /* a pointer to a data member */
    XXSYM_CTYPE_MEMBER_POINTER_FUNCTION, /* a pointer to a member function */
    XXSYM_CTYPE_ARRAY,
    XXSYM_CTYPE_FUNCTION,        /* a function type */
    XXSYM_CTYPE_MEMBER_FUNCTION, /* a function type with a this parameter */
    XXSYM_CTYPE_BITFIELD,
    XXSYM_CTYPE_ENUM,
    XXSYM_CTYPE_STRUCT,
    XXSYM_CTYPE_CLASS,
    XXSYM_CTYPE_UNION,
    XXSYM_CTYPE_INTERFACE,
    XXSYM_CTYPE_OTHER                    /* a record the model does not model */
} xxsym_ctype_kind;

/* The C spelling of a primitive. XXSYM_CTYPE_PRIM_NONE: no C spelling, the
 * record's size bytes (a __int128, an 80 bit long double, ...). */
typedef enum xxsym_ctype_primitive {
    XXSYM_CTYPE_PRIM_NONE = 0,
    XXSYM_CTYPE_PRIM_VOID,
    XXSYM_CTYPE_PRIM_BOOL1,     /* "bool" in C++, "_Bool" in C */
    XXSYM_CTYPE_PRIM_CHAR,      /* "char" */
    XXSYM_CTYPE_PRIM_SCHAR,     /* "signed char" */
    XXSYM_CTYPE_PRIM_UCHAR,     /* "unsigned char" */
    XXSYM_CTYPE_PRIM_SHORT,
    XXSYM_CTYPE_PRIM_USHORT,
    XXSYM_CTYPE_PRIM_LONG,
    XXSYM_CTYPE_PRIM_ULONG,
    XXSYM_CTYPE_PRIM_INT,
    XXSYM_CTYPE_PRIM_UINT,
    XXSYM_CTYPE_PRIM_LONGLONG,
    XXSYM_CTYPE_PRIM_ULONGLONG,
    XXSYM_CTYPE_PRIM_FLOAT,
    XXSYM_CTYPE_PRIM_DOUBLE,
    XXSYM_CTYPE_PRIM_WCHAR,     /* "wchar_t" in C++, "unsigned short" in C */
    XXSYM_CTYPE_PRIM_CHAR16,    /* "char16_t" in C++, "unsigned short" in C */
    XXSYM_CTYPE_PRIM_CHAR32     /* "char32_t" in C++, "unsigned int" in C */
} xxsym_ctype_primitive;

/* Independent of the spelling: e.g. an unsigned integer with no C spelling. */
typedef enum xxsym_ctype_category {
    XXSYM_CTYPE_CATEGORY_UNKNOWN = 0,
    XXSYM_CTYPE_CATEGORY_VOID,
    XXSYM_CTYPE_CATEGORY_INTEGER,
    XXSYM_CTYPE_CATEGORY_BOOLEAN,
    XXSYM_CTYPE_CATEGORY_FLOAT,
    XXSYM_CTYPE_CATEGORY_COMPLEX
} xxsym_ctype_category;

typedef enum xxsym_ctype_calling_convention {
    XXSYM_CTYPE_CALL_DEFAULT = 0,
    XXSYM_CTYPE_CALL_CDECL,
    XXSYM_CTYPE_CALL_STDCALL,
    XXSYM_CTYPE_CALL_FASTCALL,
    XXSYM_CTYPE_CALL_THISCALL,
    XXSYM_CTYPE_CALL_VECTORCALL,
    XXSYM_CTYPE_CALL_CLRCALL,
    XXSYM_CTYPE_CALL_OTHER
} xxsym_ctype_calling_convention;

/* The access of a member / base / method. */
typedef enum xxsym_ctype_access {
    XXSYM_CTYPE_ACCESS_NONE = 0,
    XXSYM_CTYPE_ACCESS_PRIVATE,
    XXSYM_CTYPE_ACCESS_PROTECTED,
    XXSYM_CTYPE_ACCESS_PUBLIC
} xxsym_ctype_access;

/* The property of a method. */
typedef enum xxsym_ctype_method_property {
    XXSYM_CTYPE_MPROP_VANILLA = 0,
    XXSYM_CTYPE_MPROP_VIRTUAL,
    XXSYM_CTYPE_MPROP_STATIC,
    XXSYM_CTYPE_MPROP_FRIEND,
    XXSYM_CTYPE_MPROP_INTRO,     /* introduces a vtable slot */
    XXSYM_CTYPE_MPROP_PUREVIRT,
    XXSYM_CTYPE_MPROP_PUREINTRO
} xxsym_ctype_method_property;

/* How an enumerator (or a static constant) value was stored: the leaf it
 * came from, which carries the signedness. XXSYM_CTYPE_NUM_SMALL: a value that
 * fit its format's small inline form (|v| < 0x8000 in a PDB). */
typedef enum xxsym_ctype_num_leaf {
    XXSYM_CTYPE_NUM_SMALL = 0,
    XXSYM_CTYPE_NUM_U16,
    XXSYM_CTYPE_NUM_S16,
    XXSYM_CTYPE_NUM_U32,
    XXSYM_CTYPE_NUM_S32,
    XXSYM_CTYPE_NUM_U64,
    XXSYM_CTYPE_NUM_S64,
    XXSYM_CTYPE_NUM_OTHER,
    XXSYM_CTYPE_NUM_S8,
    XXSYM_CTYPE_NUM_U8
} xxsym_ctype_num_leaf;

/* The kind of one field list entry. */
typedef enum xxsym_ctype_field_kind {
    XXSYM_CTYPE_FIELD_MEMBER = 0, /* a data member (offset in bytes) */
    XXSYM_CTYPE_FIELD_STATIC,     /* a static data member */
    XXSYM_CTYPE_FIELD_BASE,       /* a base class (offset in bytes) */
    XXSYM_CTYPE_FIELD_VBASE,      /* a virtual base (vbptr type / offset) */
    XXSYM_CTYPE_FIELD_IVBASE,     /* an indirect virtual base */
    XXSYM_CTYPE_FIELD_VFUNCTAB,   /* the vfptr */
    XXSYM_CTYPE_FIELD_METHOD,     /* one method */
    XXSYM_CTYPE_FIELD_METHODS,    /* an overload list (methods / method_count) */
    XXSYM_CTYPE_FIELD_NESTED,     /* a nested type */
    XXSYM_CTYPE_FIELD_ENUMERATE,  /* an enumerator */
    XXSYM_CTYPE_FIELD_FRIEND,     /* a friend (not written) */
    XXSYM_CTYPE_FIELD_OTHER
} xxsym_ctype_field_kind;

/* One entry of a method overload list (LF_METHOD of a PDB). */
typedef struct xxsym_ctype_method {
    uint32_t type; /* the function type (FUNCTION record with its this type) */
    bool is_pseudo;
    bool is_compiler_generated;
    uint8_t access;
    uint8_t property; /* xxsym_ctype_method_property */
    int64_t vtable_offset;
    bool has_vtable_offset;
    const char *const *param_names; /* optional, one name per function argument */
    size_t param_name_count;
} xxsym_ctype_method;

/* One entry of a field list. Only the fields of the entry's kind are set. */
typedef struct xxsym_ctype_field {
    xxsym_ctype_field_kind kind;
    const char *name;  /* owned by the database arena; NULL when none */
    uint32_t type;     /* MEMBER / STATIC / BASE / VBASE / IVBASE / VFUNCTAB /
                          NESTED: the type id; METHOD: the function type id */
    int64_t offset;    /* MEMBER / BASE / VFUNCTAB: byte offset, -1 if none */
    uint8_t access;    /* xxsym_ctype_access */
    /* METHOD */
    bool is_pseudo;
    bool is_compiler_generated;
    uint8_t property; /* xxsym_ctype_method_property */
    int64_t vtable_offset;
    bool has_vtable_offset;
    const char *const *param_names; /* METHOD: optional parameter names */
    size_t param_name_count;
    /* VBASE / IVBASE */
    uint32_t vbptr_type; /* the vbptr's type id */
    int64_t vbptr_offset;
    int64_t vbtable_index;
    /* ENUMERATE / optional STATIC constant (value holds all 64 value bits) */
    int64_t value;
    xxsym_ctype_num_leaf value_leaf;
    bool has_value;       /* STATIC: value is available, prefer to callback */
    bool value_is_signed; /* STATIC: false interprets value as uint64_t */
    /* METHODS */
    const xxsym_ctype_method *methods;
    size_t method_count;
    uint32_t bit_offset; /* additional bit offset, ignored for plain MEMBER */
    /* Optional DWARF metadata used by native Itanium layout. Dynamic base/member
     * locations have offset / vbptr_offset -1, never a fabricated address. */
    const uint8_t *location_expression;
    size_t location_expression_size;
    bool location_is_dynamic;
    uint64_t alignment; /* optional member/base alignment metadata */
} xxsym_ctype_field;

typedef struct xxsym_ctype_field_list {
    const xxsym_ctype_field *items;
    size_t count;
} xxsym_ctype_field_list;

typedef struct xxsym_ctype_u32_list {
    const uint32_t *items;
    size_t count;
} xxsym_ctype_u32_list;

/* One type record. Filled by the adapter through xxsym_ctype_add_type() and
 * the copy helpers; read by the writer. */
typedef struct xxsym_ctype_type {
    bool is_valid; /* false: a lookup that found nothing (see xxsym_ctype_get) */
    uint32_t id;   /* the id the adapter gave the record */
    xxsym_ctype_kind kind;
    const char *name; /* the name as in the debug info (may be NULL / "") */
    const char *tag;  /* the name an identifier is made from (== name unless
                         the adapter renamed an anonymous tag) */
    uint64_t size;    /* PRIMITIVE: the base type's size (a pointer
                         primitive's own size is pointer_size); POINTER /
                         ARRAY: bytes; UDT: the size; ENUM: metadata only */
    uint64_t element_count; /* ARRAY: 0 = derive from size / stride */
    uint64_t stride;        /* ARRAY: bytes, 0 = element size; padded = bytes */
    uint32_t element; /* MODIFIER / POINTER / *REFERENCE / MEMBER_POINTER /
                         ARRAY / BITFIELD / ENUM: the element / pointee /
                         underlying type id; FUNCTION: the return type id */
    uint32_t this_type;    /* FUNCTION: the this parameter's type id */
    uint32_t definition;   /* a forward reference: the definition's id */
    const uint32_t *args;  /* FUNCTION: the parameter type ids */
    size_t arg_count;
    xxsym_ctype_field_list fields; /* UDT / ENUM: the field list */
    xxsym_ctype_primitive primitive; /* PRIMITIVE */
    const char *c_spelling;       /* optional spelling overriding primitive */
    const char *cpp_spelling;     /* optional C++ spelling (else c_spelling) */
    xxsym_ctype_category category;
    bool is_signed;
    uint32_t pointer_size;        /* PRIMITIVE that is a pointer: bytes, 0 = none */
    xxsym_ctype_calling_convention calling_convention;
    uint32_t bit_position;        /* BITFIELD, bits within the storage unit */
    uint32_t bit_size;            /* BITFIELD */
    uint32_t containing_type;     /* member pointer / member function's class */
    bool variadic;               /* FUNCTION: args excludes the ellipsis */
    bool args_unspecified;       /* FUNCTION / MEMBER_FUNCTION: C spells () */
    bool is_const;                /* MODIFIER / POINTER */
    bool is_volatile;             /* MODIFIER / POINTER */
    bool is_unaligned;            /* MODIFIER */
    bool is_forward_ref;          /* UDT / ENUM */
    bool is_scoped;               /* ENUM */
    /* Optional format-neutral metadata. Native Itanium classes use alignment
     * and a bit field's declared_type; explicit layouts retain their storage
     * type in element. Bit positions count in target allocation order (from
     * the MSB on big-endian targets), not host integer bit significance. */
    uint64_t alignment;
    bool is_restrict;
    bool is_atomic;
    uint32_t declared_type; /* BITFIELD: original type when its storage is narrowed */
    /* Native DWARF metadata; zero means unavailable. Producer rules are kept
     * per type because one database can contain units from different compilers.
     * 1 = clang C++11+, 2 = GCC C++03 with defaulted-member refinements,
     * 3 = C++03. Apple targets retain their historical C++03 layout rule. */
    uint8_t pod_rule;
    uint8_t defaulted; /* FUNCTION: DW_DEFAULTED_{no,in_class,out_of_class} = 0,1,2 */
    bool record_pass_by_value; /* DW_CC_pass_by_value: trivial copy/destruction */
} xxsym_ctype_type;

/* The database owns a reallocatable record table and an arena of payloads. */
typedef struct xxsym_ctype_db {
    xx_arena_t arena;
    xxsym_ctype_type *items;
    size_t count;
    size_t capacity;
    uint32_t min_id;
    uint32_t max_id;
    bool dense; /* ids are contiguous: get() is array indexing */
} xxsym_ctype_db;

XXSYM_API void xxsym_ctype_db_init(xxsym_ctype_db *db);
XXSYM_API void xxsym_ctype_db_free(xxsym_ctype_db *db);

/* Optional reservation; repeated growth reallocates the table without
 * stranding old tables in the arena. Growth invalidates record pointers;
 * ids and arena payloads remain stable. Failure is sticky in arena.failed. */
XXSYM_API bool xxsym_ctype_db_reserve(xxsym_ctype_db *db, size_t capacity);

/* Adds a zeroed record for id (is_valid true, kind XXSYM_CTYPE_INVALID); NULL
 * when the id is taken or on failure. Ids must be added in ascending order
 * (the writer and the fast path assume records sorted by id). */
XXSYM_API xxsym_ctype_type *xxsym_ctype_add_type(xxsym_ctype_db *db, uint32_t id);

/* The record of id: is_valid false when the id is unknown. */
XXSYM_API xxsym_ctype_type xxsym_ctype_get(const xxsym_ctype_db *db, uint32_t id);

/* Borrowed pointer, invalidated by add_type. NULL when the id is unknown. */
XXSYM_API const xxsym_ctype_type *xxsym_ctype_find(const xxsym_ctype_db *db, uint32_t id);

/* The number of records and the record at index (sorted by id). */
XXSYM_API size_t xxsym_ctype_db_count(const xxsym_ctype_db *db);
XXSYM_API const xxsym_ctype_type *xxsym_ctype_db_at(const xxsym_ctype_db *db, size_t index);

/* Arena copies for the record fields; all return NULL on failure. Field and
 * method array copies are shallow: copy strings, overloads and parameter-name
 * arrays separately (the latter with xx_arena_alloc_array).
 * A failed allocation is sticky in db->arena.failed; the writer rejects it. */
XXSYM_API char *xxsym_ctype_strdup(xxsym_ctype_db *db, const char *text);
XXSYM_API uint32_t *xxsym_ctype_copy_args(xxsym_ctype_db *db, const uint32_t *args, size_t count);
XXSYM_API xxsym_ctype_field *xxsym_ctype_copy_fields(xxsym_ctype_db *db, const xxsym_ctype_field *fields, size_t count);
XXSYM_API xxsym_ctype_method *xxsym_ctype_copy_methods(xxsym_ctype_db *db, const xxsym_ctype_method *methods, size_t count);

/* True when id is a primitive record. */
XXSYM_API bool xxsym_ctype_is_primitive(const xxsym_ctype_db *db, uint32_t id);

/* The field list / the parameter list of a record (empty when it has none). */
XXSYM_API xxsym_ctype_field_list xxsym_ctype_get_fields(const xxsym_ctype_type *type);
XXSYM_API xxsym_ctype_u32_list xxsym_ctype_get_args(const xxsym_ctype_type *type);

#ifdef __cplusplus
}
#endif

#endif
