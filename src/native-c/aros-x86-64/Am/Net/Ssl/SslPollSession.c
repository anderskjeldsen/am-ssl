/* Non-blocking TLS on AROS x86_64 (ABIv11) — the libc OpenSSL backend with
 * the AROS adjustments described in SslSocketStream.c (a socket BIO on the
 * calling task's SocketBase, no-op SIGPIPE guard, explicit PRNG seeding, PROGDIR:cacert.pem
 * trust store). See Am/Net/Ssl/SslPollSession.aml.
 *
 * The whole point is that nothing here waits. Every OpenSSL call runs against
 * a non-blocking bsdsocket fd and SSL_get_error turns "not yet" into
 * WANT_READ or WANT_WRITE, which the caller feeds to Am.Net.SocketPoll
 * alongside its other connections. */
#include <aros/am_net_aros.h>   /* first: per-task SocketBase */
#include <libc/core.h>
#include <Am/Net/Ssl/SslPollSession.h>
#include <aros-x86-64/Am/Net/Ssl/SslPollSession.h>
#include <Am/Lang/Object.h>
#include <Am/Net/Socket.h>
#include <Am/Lang/Int.h>
#include <Am/Lang/Long.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/String.h>
#include <libc/core_inline_functions.h>
#include <string.h>
#include <openssl/x509v3.h>
#include <aros-x86-64/am_ssl_aros_bio.h>
#include <openssl/rand.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* bsdsocket send()/recv() are LVO calls and never raise SIGPIPE, and the
   SDK libc has no pthread_sigmask/sigtimedwait — the guard is a no-op. */
#ifdef __AROS__
typedef char amssl_sigpipe_guard;
static void amssl_sigpipe_enter(amssl_sigpipe_guard *guard) { (void) guard; }
static void amssl_sigpipe_leave(amssl_sigpipe_guard *guard) { (void) guard; }
#else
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

/* AROS has no /dev/urandom; the SDK's rand_unix.c seeds from libc rand(),
 * deterministic until srand(). Seed from the clocks we do have, add a
 * buffer with an explicit entropy estimate, then require RAND_status. */
static void amssl_aros_seed_prng(void) {
    struct timeval tv;
    unsigned char seed[32];
    unsigned int s;

    gettimeofday(&tv, NULL);
    s = (unsigned int) time(NULL) ^ ((unsigned int) getpid() << 8) ^ (unsigned int) clock()
        ^ (unsigned int) tv.tv_usec ^ (unsigned int) (uintptr_t) &seed;
    srand(s);

    for (unsigned int i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char) (rand() & 0xff);
    }
    seed[0] ^= (unsigned char) (tv.tv_sec & 0xff);
    seed[1] ^= (unsigned char) (tv.tv_usec & 0xff);
    RAND_add(seed, (int) sizeof(seed), (double) sizeof(seed));
    RAND_poll();
}

/* Trust store: SSL_CERT_FILE/SSL_CERT_DIR env via the default paths, then
   PROGDIR:cacert.pem, SYS:cacert.pem, cwd. Returns 1 when one loaded. */
static int amssl_aros_load_verify_paths(SSL_CTX *ctx) {
    if (getenv("SSL_CERT_FILE") != NULL || getenv("SSL_CERT_DIR") != NULL) {
        if (SSL_CTX_set_default_verify_paths(ctx)) { return 1; }
    }
    if (SSL_CTX_load_verify_locations(ctx, "PROGDIR:cacert.pem", NULL) == 1) { return 1; }
    if (SSL_CTX_load_verify_locations(ctx, "SYS:cacert.pem", NULL) == 1) { return 1; }
    if (SSL_CTX_load_verify_locations(ctx, "cacert.pem", NULL) == 1) { return 1; }
    return SSL_CTX_set_default_verify_paths(ctx) ? 1 : 0;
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

    SSL_library_init();
    SSL_load_error_strings();
    amssl_aros_seed_prng();
    if (!RAND_status()) {
        __throw_simple_exception("SslPollSession: TLS PRNG is not seeded",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        __throw_simple_exception("SslPollSession: SSL_CTX_new failed",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (!amssl_aros_load_verify_paths(ctx)) {
        SSL_CTX_free(ctx);
        __throw_simple_exception("SslPollSession: no CA bundle (ship cacert.pem next to the binary or set SSL_CERT_FILE)",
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
    BIO *socket_bio = am_ssl_aros_bio_new(fd);
    if (socket_bio == NULL) {
        SSL_free(ssl); SSL_CTX_free(ctx);
        __throw_simple_exception("SslPollSession: no socket BIO",
                                 "in Am_Net_Ssl_SslPollSession__native_init_0", &__result);
        return __result;
    }
    SSL_set_bio(ssl, socket_bio, socket_bio);   /* SSL_free frees the BIO */
    /* SNI: required by GitHub, Aminet and most modern servers. */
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
