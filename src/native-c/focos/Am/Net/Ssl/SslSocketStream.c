// focOS: Am.Net.Ssl.SslSocketStream over tls.library (focos_tls.c). The
// constructor attaches a session to the connected socket and completes the
// handshake; reads and writes block by polling the network a tick at a time.
#include <libc/core.h>
#include <Am/Net/Ssl/SslSocketStream.h>
#include <Am/Lang/Exception.h>
#include <focos/focos_tls.h>
#include <stdlib.h>
#include <libc/core_inline_functions.h>

enum { HANDSHAKE_SECONDS = 60 };

typedef struct {
    FocosTLS id;
    uint32_t timeout_ticks;  // the socket's receive timeout
} Session;

static Session *session_of(aobject *this)
{
    return (Session *)__unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
}

static void end(aobject *this)
{
    Session *s = session_of(this);
    if (!s) return;
    const char *why;
    const FocosTLSLibrary *tls = focos_tls(&why);
    if (tls) tls->Close(s->id);
    __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = NULL;
    free(s);
}

function_result Am_Net_Ssl_SslSocketStream__native_init_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    const char *where = "Am_Net_Ssl_SslSocketStream__native_init_0";
    aobject *self = __unwrap(this);
    aobject *socket = __unwrap(self->object_properties.class_object_properties.properties[Am_Net_Ssl_SslSocketStream_P_socket].nullable_value.value.object_value);
    aobject *host = __unwrap(self->object_properties.class_object_properties.properties[Am_Net_Ssl_SslSocketStream_P_hostName].nullable_value.value.object_value);
    string_holder *name = host->object_properties.class_object_properties.object_data.value.custom_value;
    FocosConnection *raw = focos_socket(socket);
    Session *s = calloc(1, sizeof *s);
    if (!s) {
        __throw_simple_exception("Out of memory", where, &__result);
        return __result;
    }
    s->timeout_ticks = raw ? raw->timeout_ticks : 0;
    const char *why = "TLS failed";
    int rc = focos_tls_attach(socket, name->string_value, true, &s->id, &why);
    if (rc) {
        free(s);
        __throw_simple_exception(why, where, &__result);
        return __result;
    }
    self->object_properties.class_object_properties.object_data.value.custom_value = s;
    const FocosTLSLibrary *tls = focos_tls(&why);
    uint32_t start = exec_ticks();
    while ((rc = tls->Handshake(s->id)) == EXEC_AGAIN) {
        if (exec_ticks() - start > HANDSHAKE_SECONDS * 100u) break;
        focos_net_wait();
    }
    if (rc) {
        end(this);
        __throw_simple_exception(rc == EXEC_AGAIN ? "TLS handshake timed out" : focos_tls_message(rc), where, &__result);
    }
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_release_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    end(this);
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_mark_children_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

static char *range(aobject *buffer, long long offset, unsigned length)
{
    array_holder *a = get_array_holder(__unwrap(buffer));
    if (offset < 0 || (unsigned long long)offset + length > a->size) return NULL;
    return get_array_data(a) + offset;
}

// Returns 0 at the end of the stream, a peer closing without close_notify
// included, as a plain Socket does.
function_result Am_Net_Ssl_SslSocketStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = true };
    __result.return_value.flags = PRIMITIVE_UINT;
    const char *where = "Am_Net_Ssl_SslSocketStream_read_0";
    Session *s = session_of(this);
    char *data = range(buffer, offset, length);
    const char *why = "TLS stream is closed";
    const FocosTLSLibrary *tls = s ? focos_tls(&why) : NULL;
    if (!tls || !data) {
        __throw_simple_exception(tls ? "Read length is bigger than array" : why, where, &__result);
        return __result;
    }
    if (!length) return __result;
    uint32_t start = exec_ticks();
    for (;;) {
        int n = tls->Read(s->id, data, length);
        if (n >= 0 || n == TLS_TRUNCATED) {
            __result.return_value.value.uint_value = n > 0 ? (unsigned)n : 0;
            return __result;
        }
        if (n != EXEC_AGAIN) {
            __throw_simple_exception(focos_tls_message(n), where, &__result);
            return __result;
        }
        if (s->timeout_ticks && exec_ticks() - start > s->timeout_ticks) {
            __throw_simple_exception("Receive timed out", where, &__result);
            return __result;
        }
        focos_net_wait();
    }
}

function_result Am_Net_Ssl_SslSocketStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false };
    const char *where = "Am_Net_Ssl_SslSocketStream_write_0";
    Session *s = session_of(this);
    char *data = range(buffer, offset, length);
    const char *why = "TLS stream is closed";
    const FocosTLSLibrary *tls = s ? focos_tls(&why) : NULL;
    if (!tls || !data) {
        __throw_simple_exception(tls ? "Write length is bigger than array" : why, where, &__result);
        return __result;
    }
    unsigned sent = 0;
    while (sent < length) {
        // A retry after EXEC_AGAIN must pass the same bytes, which it does.
        int n = tls->Write(s->id, data + sent, length - sent);
        if (n == EXEC_AGAIN) { focos_net_wait(); continue; }
        if (n <= 0) {
            __throw_simple_exception(focos_tls_message(n), where, &__result);
            return __result;
        }
        sent += (unsigned)n;
    }
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream_closeAmiSSLForThread_0(void)
{
    function_result __result = { .has_return_value = false };
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream_warmCurrentTask_0(void)
{
    function_result __result = { .has_return_value = false };
    return __result;
}
