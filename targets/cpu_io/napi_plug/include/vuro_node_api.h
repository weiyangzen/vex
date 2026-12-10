/*
 * VURO Minimal Self-Contained Node-API v8 C11 ABI Header
 *
 * Declares the stable Node-API v8 C ABI types, enums, and extern symbols
 * directly from the Node-API v8 specification so native `.node` hot-plug
 * addons build with zero external headers, zero node-gyp, and zero npm deps.
 * Compatible with Node.js (v22+) and Bun (v1.3+).
 */

#ifndef VURO_NODE_API_H
#define VURO_NODE_API_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef NAPI_VERSION
#define NAPI_VERSION 8
#endif

#define NAPI_MODULE_VERSION 1
#define NAPI_AUTO_LENGTH SIZE_MAX

#ifdef _WIN32
#define NAPI_CDECL __cdecl
#define NAPI_EXTERN __declspec(dllimport)
#define NAPI_MODULE_EXPORT __declspec(dllexport)
#else
#define NAPI_CDECL
#define NAPI_EXTERN __attribute__((visibility("default")))
#define NAPI_MODULE_EXPORT __attribute__((visibility("default")))
#endif

/* =========================================================================
 * Opaque Node-API v8 Handle Types
 * ========================================================================= */

typedef struct napi_env__* napi_env;
typedef struct napi_env__* node_api_basic_env;
typedef struct napi_value__* napi_value;
typedef struct napi_ref__* napi_ref;
typedef struct napi_handle_scope__* napi_handle_scope;
typedef struct napi_escapable_handle_scope__* napi_escapable_handle_scope;
typedef struct napi_callback_info__* napi_callback_info;
typedef struct napi_deferred__* napi_deferred;

/* =========================================================================
 * Node-API v8 Enumerations (ABI-stable ordinals)
 * ========================================================================= */

typedef enum {
    napi_default = 0,
    napi_writable = 1 << 0,
    napi_enumerable = 1 << 1,
    napi_configurable = 1 << 2,
    napi_static = 1 << 10,
    napi_default_method = napi_writable | napi_configurable,
    napi_default_jsproperty = napi_writable | napi_enumerable | napi_configurable
} napi_property_attributes;

typedef enum {
    napi_undefined = 0,
    napi_null = 1,
    napi_boolean = 2,
    napi_number = 3,
    napi_string = 4,
    napi_symbol = 5,
    napi_object = 6,
    napi_function = 7,
    napi_external = 8,
    napi_bigint = 9
} napi_valuetype;

typedef enum {
    napi_int8_array = 0,
    napi_uint8_array = 1,
    napi_uint8_clamped_array = 2,
    napi_int16_array = 3,
    napi_uint16_array = 4,
    napi_int32_array = 5,
    napi_uint32_array = 6,
    napi_float32_array = 7,
    napi_float64_array = 8,
    napi_bigint64_array = 9,
    napi_biguint64_array = 10
} napi_typedarray_type;

typedef enum {
    napi_ok = 0,
    napi_invalid_arg = 1,
    napi_object_expected = 2,
    napi_string_expected = 3,
    napi_name_expected = 4,
    napi_function_expected = 5,
    napi_number_expected = 6,
    napi_boolean_expected = 7,
    napi_array_expected = 8,
    napi_generic_failure = 9,
    napi_pending_exception = 10,
    napi_cancelled = 11,
    napi_escape_called_twice = 12,
    napi_handle_scope_mismatch = 13,
    napi_callback_scope_mismatch = 14,
    napi_queue_full = 15,
    napi_closing = 16,
    napi_bigint_expected = 17,
    napi_date_expected = 18,
    napi_arraybuffer_expected = 19,
    napi_detachable_arraybuffer_expected = 20,
    napi_would_deadlock = 21,
    napi_no_external_buffers_allowed = 22,
    napi_cannot_run_js = 23
} napi_status;

/* =========================================================================
 * Callback, Module, and Descriptor Structs
 * ========================================================================= */

typedef napi_value(NAPI_CDECL* napi_callback)(napi_env env, napi_callback_info info);
typedef void(NAPI_CDECL* napi_finalize)(napi_env env, void* finalize_data, void* finalize_hint);
typedef napi_value(NAPI_CDECL* napi_addon_register_func)(napi_env env, napi_value exports);

typedef struct {
    const char* utf8name;
    napi_value name;
    napi_callback method;
    napi_callback getter;
    napi_callback setter;
    napi_value value;
    napi_property_attributes attributes;
    void* data;
} napi_property_descriptor;

typedef struct {
    const char* error_message;
    void* engine_reserved;
    uint32_t engine_error_code;
    napi_status error_code;
} napi_extended_error_info;

typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t patch;
    const char* release;
} napi_node_version;

typedef struct {
    uint64_t lower;
    uint64_t upper;
} napi_type_tag;

typedef struct napi_module {
    int nm_version;
    unsigned int nm_flags;
    const char* nm_filename;
    napi_addon_register_func nm_register_func;
    const char* nm_modname;
    void* nm_priv;
    void* reserved[4];
} napi_module;

/* =========================================================================
 * Node-API v8 Extern Host Functions (dynamically resolved from Node / Bun)
 * ========================================================================= */

NAPI_EXTERN void NAPI_CDECL napi_module_register(napi_module* mod);

NAPI_EXTERN napi_status NAPI_CDECL napi_get_last_error_info(
    node_api_basic_env env, const napi_extended_error_info** result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_version(
    node_api_basic_env env, uint32_t* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_node_version(
    node_api_basic_env env, const napi_node_version** version);

/* Singletons & primitives */
NAPI_EXTERN napi_status NAPI_CDECL napi_get_undefined(napi_env env, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_null(napi_env env, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_global(napi_env env, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_boolean(napi_env env, bool value, napi_value* result);

NAPI_EXTERN napi_status NAPI_CDECL napi_create_object(napi_env env, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_array_with_length(
    napi_env env, size_t length, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_double(napi_env env, double value, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_int32(napi_env env, int32_t value, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_uint32(napi_env env, uint32_t value, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_int64(napi_env env, int64_t value, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_bigint_int64(
    napi_env env, int64_t value, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_bigint_uint64(
    napi_env env, uint64_t value, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_string_utf8(
    napi_env env, const char* str, size_t length, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_create_function(
    napi_env env, const char* utf8name, size_t length,
    napi_callback cb, void* data, napi_value* result);

/* Value inspection & extraction */
NAPI_EXTERN napi_status NAPI_CDECL napi_typeof(
    napi_env env, napi_value value, napi_valuetype* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_double(
    napi_env env, napi_value value, double* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_int32(
    napi_env env, napi_value value, int32_t* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_uint32(
    napi_env env, napi_value value, uint32_t* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_int64(
    napi_env env, napi_value value, int64_t* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_bool(
    napi_env env, napi_value value, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_bigint_int64(
    napi_env env, napi_value value, int64_t* result, bool* lossless);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_bigint_uint64(
    napi_env env, napi_value value, uint64_t* result, bool* lossless);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_value_string_utf8(
    napi_env env, napi_value value, char* buf, size_t bufsize, size_t* result);

/* Object, property, array & callback info */
NAPI_EXTERN napi_status NAPI_CDECL napi_set_named_property(
    napi_env env, napi_value object, const char* utf8name, napi_value value);
NAPI_EXTERN napi_status NAPI_CDECL napi_has_named_property(
    napi_env env, napi_value object, const char* utf8name, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_named_property(
    napi_env env, napi_value object, const char* utf8name, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_is_array(napi_env env, napi_value value, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_array_length(
    napi_env env, napi_value value, uint32_t* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_set_element(
    napi_env env, napi_value object, uint32_t index, napi_value value);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_element(
    napi_env env, napi_value object, uint32_t index, napi_value* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_instanceof(
    napi_env env, napi_value object, napi_value constructor, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_cb_info(
    napi_env env, napi_callback_info cbinfo, size_t* argc,
    napi_value* argv, napi_value* this_arg, void** data);

/* TypedArray, ArrayBuffer & Buffer zero-copy inspection */
NAPI_EXTERN napi_status NAPI_CDECL napi_is_arraybuffer(
    napi_env env, napi_value value, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_arraybuffer_info(
    napi_env env, napi_value arraybuffer, void** data, size_t* byte_length);
NAPI_EXTERN napi_status NAPI_CDECL napi_is_detached_arraybuffer(
    napi_env env, napi_value value, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_is_typedarray(
    napi_env env, napi_value value, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_typedarray_info(
    napi_env env, napi_value typedarray, napi_typedarray_type* type,
    size_t* length, void** data, napi_value* arraybuffer, size_t* byte_offset);
NAPI_EXTERN napi_status NAPI_CDECL napi_is_buffer(napi_env env, napi_value value, bool* result);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_buffer_info(
    napi_env env, napi_value value, void** data, size_t* length);

/* Error & exception handling */
NAPI_EXTERN napi_status NAPI_CDECL napi_throw_error(
    napi_env env, const char* code, const char* msg);
NAPI_EXTERN napi_status NAPI_CDECL napi_throw_type_error(
    napi_env env, const char* code, const char* msg);
NAPI_EXTERN napi_status NAPI_CDECL napi_throw_range_error(
    napi_env env, const char* code, const char* msg);
NAPI_EXTERN napi_status NAPI_CDECL napi_is_exception_pending(
    napi_env env, bool* result);

/* Instance data */
NAPI_EXTERN napi_status NAPI_CDECL napi_set_instance_data(
    node_api_basic_env env, void* data, napi_finalize finalize_cb, void* finalize_hint);
NAPI_EXTERN napi_status NAPI_CDECL napi_get_instance_data(
    node_api_basic_env env, void** data);

/* Symbol-based Node-API v8 module entry point (worker-thread & Bun safe) */
#define VURO_NAPI_MODULE_INIT()                                                   \
    NAPI_MODULE_EXPORT int32_t node_api_module_get_api_version_v1(void) {        \
        return NAPI_VERSION;                                                     \
    }                                                                            \
    NAPI_MODULE_EXPORT napi_value napi_register_module_v1(                       \
        napi_env env, napi_value exports);                                       \
    napi_value napi_register_module_v1(napi_env env, napi_value exports)

#ifdef __cplusplus
}
#endif

#endif /* VURO_NODE_API_H */
