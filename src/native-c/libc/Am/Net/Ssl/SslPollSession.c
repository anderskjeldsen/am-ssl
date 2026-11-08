/* Non-blocking TLS. See Am/Net/Ssl/SslPollSession.aml.
 *
 * The whole point is that nothing here waits. Every OpenSSL call runs against
 * a non-blocking fd and SSL_get_error turns "not yet" into WANT_READ or
 * WANT_WRITE, which the caller feeds to Am.Net.SocketPoll alongside its other
 * connections. */
#include <libc/core.h>
#include <Am/Net/Ssl/SslPollSession.h>
#include <libc/Am/Net/Ssl/SslPollSession.h>
#include <Am/Lang/Object.h>
#include <Am/Lang/String.h>
#include <Am/Net/Socket.h>
#include <libc/core_inline_functions.h>
#include <string.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>

/* A write to a closed connection raises SIGPIPE, which kills the process
   before the failure can be reported. OpenSSL writes with plain write(), so
   where the socket has no opt-out (Linux; macOS gets SO_NOSIGPIPE from
   am-net), the signal is held back around each call and discarded. Ignoring it
   process-wide isn't a library's decision. The same guard as SslSocketStream.c.
   SIGPIPE from a write goes to the writing thread, so blocking it for this
   thread is enough. */
#ifdef SO_NOSIGPIPE
typedef char amssl_sigpipe_guard;
static void amssl_sigpipe_enter(amssl_sigpipe_guard *guard) { (void) guard; }
static void amssl_sigpipe_leave(amssl_sigpipe_guard *guard) { (void) guard; }
#else
typedef struct {
    sigset_t previous;
    bool already_pending;
} amssl_sigpipe_guard;

static void amssl_sigpipe_enter(amssl_sigpipe_guard *guard) {
    sigset_t pipe_only, pending;
    sigemptyset(&pipe_only);
    sigaddset(&pipe_only, SIGPIPE);
    sigpending(&pending);
    /* One already waiting is someone else's; leave it be. */
    guard->already_pending = sigismember(&pending, SIGPIPE) == 1;
    if (!guard->already_pending) {
        pthread_sigmask(SIG_BLOCK, &pipe_only, &guard->previous);
    }
}

static void amssl_sigpipe_leave(amssl_sigpipe_guard *guard) {
    if (guard->already_pending) { return; }
    sigset_t pipe_only, pending;
    sigemptyset(&pipe_only);
    sigaddset(&pipe_only, SIGPIPE);
    sigpending(&pending);
    if (sigismember(&pending, SIGPIPE) == 1) {
        struct timespec no_wait = { 0, 0 };
        sigtimedwait(&pipe_only, NULL, &no_wait);
    }
    pthread_sigmask(SIG_SETMASK, &guard->previous, NULL);
}
#endif

/* Mirrors the AmLang constants. */
#define AMSSL_OK         0
#define AMSSL_WANT_READ  (-1)
#define AMSSL_WANT_WRITE (-2)
#define AMSSL_FAILED     (-3)
#define AMSSL_CLOSED     (-4)

#define AMSSL_P_socket   Am_Net_Ssl_SslPollSession_P_socket
#define AMSSL_P_hostName Am_Net_Ssl_SslPollSession_P_hostName

static ssl_poll_session_holder *amssl_holder(aobject *const this) {
    return __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
}

/* `value` is the union's type name, so the parameter cannot be called that. */
static int amssl_int(function_result *r, int n) {
    r->return_value = (nullable_value) { .flags = PRIMITIVE_INT, .value = (value) { .int_value = n } };
    return n;
}

/* OpenSSL's "try again" verdicts are the only non-fatal ones; everything else
   is a real failure, including a peer that vanished mid-handshake. */
static int amssl_classify(SSL *ssl, int rc) {
    int e = SSL_get_error(ssl, rc);
    if (e == SSL_ERROR_WANT_READ)  { return AMSSL_WANT_READ; }
    if (e == SSL_ERROR_WANT_WRITE) { return AMSSL_WANT_WRITE; }
    if (e == SSL_ERROR_ZERO_RETURN) { return AMSSL_CLOSED; }
    return AMSSL_FAILED;
}

function_result Am_Net_Ssl_SslPollSession__native_init_0(aobject *const this) {
    function_result __result = { .has_return_value = false };

    aobject *const socket = __unwrap(
        __get_property_nv(this, AMSSL_P_socket).value.object_value);
    aobject *const host_name = __unwrap(
        __get_property_nv(this, AMSSL_P_hostName).value.object_value);
    if (socket == NULL || host_name == NULL) {
        __throw_simple_exception("SslPollSession needs a socket and a host name",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    int fd = socket->object_properties.class_object_properties.object_data.value.int_value;
    if (fd < 0) {
        __throw_simple_exception("SslPollSession: socket is not open",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    string_holder *const host =
        host_name->object_properties.class_object_properties.object_data.value.custom_value;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        __throw_simple_exception("SslPollSession: SSL_CTX_new failed",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (!SSL_CTX_set_default_verify_paths(ctx)) {
        SSL_CTX_free(ctx);
        __throw_simple_exception("SslPollSession: no default verify paths",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }

    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        SSL_CTX_free(ctx);
        __throw_simple_exception("SslPollSession: SSL_new failed",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    if (!SSL_set_fd(ssl, fd)) {
        SSL_free(ssl); SSL_CTX_free(ctx);
        __throw_simple_exception("SslPollSession: SSL_set_fd failed",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    SSL_set_tlsext_host_name(ssl, host->string_value);

    /* Verify the server's IDENTITY, not just that its chain is signed -- the
       same rule the blocking path now follows. The IP parser returns 0 for DNS
       names, which use hostname matching. */
    if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host->string_value) != 1 &&
        SSL_set1_host(ssl, host->string_value) != 1) {
        SSL_free(ssl); SSL_CTX_free(ctx);
        __throw_simple_exception("SslPollSession: cannot configure identity verification",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    SSL_set_connect_state(ssl);

    ssl_poll_session_holder *holder = malloc(sizeof(ssl_poll_session_holder));
    if (holder == NULL) {
        SSL_free(ssl); SSL_CTX_free(ctx);
        __throw_out_of_memory_exception(&__result, "in Am_Net_Ssl_SslPollSession__native_init_0");
        return __result;
    }
    holder->ssl_ctx = ctx;
    holder->ssl = ssl;
    __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = holder;
    return __result;
}

function_result Am_Net_Ssl_SslPollSession__native_release_0(aobject *const this) {
    function_result __result = { .has_return_value = false };
    ssl_poll_session_holder *holder = amssl_holder(this);
    if (holder != NULL) {
        if (holder->ssl != NULL) { SSL_free(holder->ssl); }
        if (holder->ssl_ctx != NULL) { SSL_CTX_free(holder->ssl_ctx); }
        free(holder);
        __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = NULL;
    }
    return __result;
}

/* The socket and host name are ordinary properties, so ARC marks them; the
   holder owns only OpenSSL structs, which are not AmLang objects. */
function_result Am_Net_Ssl_SslPollSession__native_mark_children_0(aobject *const this) {
    function_result __result = { .has_return_value = false };
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_handshake_0(aobject *const this) {
    function_result __result = { .has_return_value = true };
    ssl_poll_session_holder *holder = amssl_holder(this);
    if (holder == NULL || holder->ssl == NULL) { amssl_int(&__result, AMSSL_FAILED); return __result; }

    ERR_clear_error();
    amssl_sigpipe_guard guard;
    amssl_sigpipe_enter(&guard);
    int rc = SSL_do_handshake(holder->ssl);
    amssl_sigpipe_leave(&guard);
    if (rc == 1) { amssl_int(&__result, AMSSL_OK); return __result; }
    amssl_int(&__result, amssl_classify(holder->ssl, rc));
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_send_0(aobject *const this, aobject *buffer, long long offset, unsigned int length) {
    function_result __result = { .has_return_value = true };
    ssl_poll_session_holder *holder = amssl_holder(this);
    if (holder == NULL || holder->ssl == NULL || buffer == NULL) {
        amssl_int(&__result, AMSSL_FAILED); return __result;
    }
    array_holder *array = (array_holder *) ((char *) __unwrap(buffer) + sizeof(aobject));
    if ((unsigned long long) offset + length > array->size) {
        __throw_simple_exception("SslPollSession.send: length exceeds the buffer",
                                 "in Am_Net_Ssl_SslPollSession_send_0", &__result);
        return __result;
    }
    if (length == 0) { amssl_int(&__result, 0); return __result; }

    ERR_clear_error();
    amssl_sigpipe_guard guard;
    amssl_sigpipe_enter(&guard);
    int rc = SSL_write(holder->ssl, array->array_data + offset, (int) length);
    amssl_sigpipe_leave(&guard);
    if (rc > 0) { amssl_int(&__result, rc); return __result; }
    amssl_int(&__result, amssl_classify(holder->ssl, rc));
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_receive_0(aobject *const this, aobject *buffer, long long offset, unsigned int length) {
    function_result __result = { .has_return_value = true };
    ssl_poll_session_holder *holder = amssl_holder(this);
    if (holder == NULL || holder->ssl == NULL || buffer == NULL) {
        amssl_int(&__result, AMSSL_FAILED); return __result;
    }
    array_holder *array = (array_holder *) ((char *) __unwrap(buffer) + sizeof(aobject));
    if ((unsigned long long) offset + length > array->size) {
        __throw_simple_exception("SslPollSession.receive: length exceeds the buffer",
                                 "in Am_Net_Ssl_SslPollSession_receive_0", &__result);
        return __result;
    }
    if (length == 0) { amssl_int(&__result, 0); return __result; }

    ERR_clear_error();
    /* A read can write too: TLS 1.3 key updates and alerts. */
    amssl_sigpipe_guard guard;
    amssl_sigpipe_enter(&guard);
    int rc = SSL_read(holder->ssl, array->array_data + offset, (int) length);
    amssl_sigpipe_leave(&guard);
    if (rc > 0) { amssl_int(&__result, rc); return __result; }
    amssl_int(&__result, amssl_classify(holder->ssl, rc));
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_close_0(aobject *const this) {
    function_result __result = { .has_return_value = false };
    ssl_poll_session_holder *holder = amssl_holder(this);
    if (holder != NULL && holder->ssl != NULL) {
        /* One attempt only: a non-blocking shutdown may want more I/O, and
           waiting for it would be exactly the blocking this class avoids. */
        amssl_sigpipe_guard guard;
        amssl_sigpipe_enter(&guard);
        SSL_shutdown(holder->ssl);
        amssl_sigpipe_leave(&guard);
    }
    return __result;
}
