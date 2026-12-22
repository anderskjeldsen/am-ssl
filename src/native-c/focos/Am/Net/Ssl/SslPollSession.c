// focOS: Am.Net.Ssl.SslPollSession over tls.library (focos_tls.c). Never
// blocks. tls.library says only "again", so the socket's status decides
// whether that is WANT_WRITE (nothing can be written yet) or WANT_READ.
// While another program's or thread's session holds tls.library, handshake
// keeps answering WANT_WRITE, which a writable socket satisfies at once:
// the reactor retries until the session frees up.
#include <libc/core.h>
#include <Am/Net/Ssl/SslPollSession.h>
#include <Am/Lang/Exception.h>
#include <focos/focos_tls.h>
#include <stdlib.h>
#include <libc/core_inline_functions.h>

enum { OK = 0, WANT_READ = -1, WANT_WRITE = -2, FAILED = -3, CLOSED = -4 };

typedef struct {
    RetroTLS id;           // 0 until the session is attached
    RetroSocket socket;    // for status after the hand-over
    bool open;
} Session;

static Session *session_of(aobject *this)
{
    return (Session *)__unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
}

static function_result int_result(int n)
{
    function_result r = { .has_return_value = true };
    r.return_value = (nullable_value){ .flags = PRIMITIVE_INT, .value = (value){ .int_value = n } };
    return r;
}

static int waiting_for(const Session *s)
{
    const char *why;
    const RetroNetworkLibrary *net = focos_net(&why);
    int status = net ? net->Status(s->socket) : -1;
    return status >= 0 && !(status & NETWORK_WRITABLE) ? WANT_WRITE : WANT_READ;
}

function_result Am_Net_Ssl_SslPollSession__native_init_0(aobject *const this)
{
    function_result __result = { .has_return_value = false };
    Session *s = calloc(1, sizeof *s);
    if (!s) {
        __throw_simple_exception("Out of memory", "Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = s;
    return __result;
}

static void end(Session *s)
{
    const char *why;
    const RetroTLSLibrary *tls = s->id ? focos_tls(&why) : NULL;
    if (tls) tls->Close(s->id);
    s->id = 0;
    s->open = false;
}

function_result Am_Net_Ssl_SslPollSession__native_release_0(aobject *const this)
{
    function_result __result = { .has_return_value = false };
    Session *s = session_of(this);
    if (s) {
        end(s);
        free(s);
        __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = NULL;
    }
    return __result;
}

function_result Am_Net_Ssl_SslPollSession__native_mark_children_0(aobject *const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_handshake_0(aobject *const this)
{
    Session *s = session_of(this);
    if (!s) return int_result(FAILED);
    if (s->open) return int_result(OK);
    const char *why;
    if (!s->id) {
        aobject *self = __unwrap(this);
        aobject *socket = __unwrap(self->object_properties.class_object_properties.properties[Am_Net_Ssl_SslPollSession_P_socket].nullable_value.value.object_value);
        aobject *host = __unwrap(self->object_properties.class_object_properties.properties[Am_Net_Ssl_SslPollSession_P_hostName].nullable_value.value.object_value);
        string_holder *name = host->object_properties.class_object_properties.object_data.value.custom_value;
        RetroSocket raw = focos_socket_id(socket);
        int rc = focos_tls_attach(socket, name->string_value, false, &s->id, &why);
        if (rc == EXEC_AGAIN) return int_result(WANT_WRITE);
        if (rc) return int_result(FAILED);
        s->socket = raw;
    }
    const RetroTLSLibrary *tls = focos_tls(&why);
    int rc = tls->Handshake(s->id);
    if (rc == EXEC_AGAIN) return int_result(waiting_for(s));
    if (rc) return int_result(FAILED);
    s->open = true;
    return int_result(OK);
}

static char *range(aobject *buffer, long long offset, unsigned length)
{
    array_holder *a = get_array_holder(__unwrap(buffer));
    if (offset < 0 || (unsigned long long)offset + length > a->size) return NULL;
    return get_array_data(a) + offset;
}

function_result Am_Net_Ssl_SslPollSession_send_0(aobject *const this, aobject *buffer, long long offset, unsigned int length)
{
    Session *s = session_of(this);
    char *data = range(buffer, offset, length);
    const char *why;
    if (!s || !s->open || !data) return int_result(FAILED);
    if (!length) return int_result(0);
    int n = focos_tls(&why)->Write(s->id, data, length);
    if (n > 0) return int_result(n);
    return int_result(n == EXEC_AGAIN ? waiting_for(s) : FAILED);
}

function_result Am_Net_Ssl_SslPollSession_receive_0(aobject *const this, aobject *buffer, long long offset, unsigned int length)
{
    Session *s = session_of(this);
    char *data = range(buffer, offset, length);
    const char *why;
    if (!s || !s->open || !data || !length) return int_result(FAILED);
    int n = focos_tls(&why)->Read(s->id, data, length);
    if (n > 0) return int_result(n);
    // A peer that closes without close_notify ends the stream too.
    if (n == 0 || n == TLS_TRUNCATED) return int_result(CLOSED);
    return int_result(n == EXEC_AGAIN ? WANT_READ : FAILED);
}

function_result Am_Net_Ssl_SslPollSession_close_0(aobject *const this)
{
    function_result __result = { .has_return_value = false };
    Session *s = session_of(this);
    if (s) end(s);
    return __result;
}
