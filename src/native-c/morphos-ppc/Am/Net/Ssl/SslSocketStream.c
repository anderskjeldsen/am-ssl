#include <libc/core.h>
#include <Am/Net/Ssl/SslSocketStream.h>
#include <morphos-ppc/Am/Net/Ssl/SslSocketStream.h>
#include <Am/IO/Stream.h>
#include <Am/Lang/Object.h>
#include <Am/Net/Socket.h>
#include <Am/Lang/String.h>
#include <Am/Lang/Int.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/Byte.h>
#include <Am/Lang/Long.h>
#include <Am/Lang/Exception.h>
#include <libc/core_inline_functions.h>

#include <stdio.h>
#include <errno.h>

#include <openssl/err.h>

// Whether a failed SSL_read is just the end of the stream. A peer that closes
// TCP without close_notify counts: many servers do, and a plain Socket reports
// the same close as 0. Framing such as Content-Length is what detects truncation.
static bool read_failure_is_end_of_stream(int error, int result)
{
    if (error == SSL_ERROR_ZERO_RETURN) {
        return true;
    }
    if (error == SSL_ERROR_SYSCALL) {
        return result == 0 && ERR_peek_error() == 0;
    }
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
    if (error == SSL_ERROR_SSL) {
        return ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING;
    }
#endif
    return false;
}

static const char *read_failure_message(int error)
{
    // The socket is blocking, so "try again" only ever means SO_RCVTIMEO expired.
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
        return "Timed out reading from the TLS connection";
    }
    return "Error reading from the TLS connection";
}

function_result Am_Net_Ssl_SslSocketStream__native_init_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    bool __returning = false;
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    X509 *cert;
    long verify_result;
    aobject *socket_obj;
    aobject *host_name;
    string_holder *host_name_string_holder;
    int s;
    ssl_socket_stream_holder *holder;

    if (this != NULL) {
        __increase_reference_count(this);
    }

    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (ssl_ctx == NULL) {
        __throw_simple_exception("Failed to create SSL context", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __exit;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);

    if (!SSL_CTX_set_default_verify_paths(ssl_ctx)) {
        __throw_simple_exception("Failed to set default verify paths", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail2;
    }

    ssl = SSL_new(ssl_ctx);
    if (ssl == NULL) {
        __throw_simple_exception("Failed to create SSL", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail2;
    }

    // __unwrap all aobject data derefs — cross-thread wrappers alias
    // properties[] with an unrelated union variant. See
    // feedback_amlang_native_unwrap_cross_thread.
    socket_obj = __unwrap(__unwrap(this)->object_properties.class_object_properties.properties[Am_Net_Ssl_SslSocketStream_P_socket].nullable_value.value.object_value);
    s = __unwrap(socket_obj)->object_properties.class_object_properties.object_data.value.int_value;

    if (!SSL_set_fd(ssl, s)) {
        __throw_simple_exception("Failed to set SSL file descriptor", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail3;
    }
    // printf("Ssl: SSL_set_fd(fd=%d) ok; SSL_get_fd reports %d\n",
    //        s, SSL_get_fd(ssl)); fflush(stdout);

    host_name = __unwrap(__unwrap(this)->object_properties.class_object_properties.properties[Am_Net_Ssl_SslSocketStream_P_hostName].nullable_value.value.object_value);
    host_name_string_holder = __unwrap(host_name)->object_properties.class_object_properties.object_data.value.custom_value;

    if (!SSL_set_tlsext_host_name(ssl, host_name_string_holder->string_value)) {
        __throw_simple_exception("Failed to set SSL host name", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail4;
    }
    // printf("Ssl: SNI set to %s\n", host_name_string_holder->string_value); fflush(stdout);

    /* Validate the configured server identity as well as its CA chain.
       The IP parser returns 0 for DNS names, which use hostname matching. */
    if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host_name_string_holder->string_value) != 1 &&
        SSL_set1_host(ssl, host_name_string_holder->string_value) != 1) {
        __throw_simple_exception("Failed to configure TLS server identity verification", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail4;
    }

    {
        // printf("Ssl: calling SSL_connect (fd=%d)\n", s); fflush(stdout);
        int connect_rc = SSL_connect(ssl);
        // printf("Ssl: SSL_connect returned %d\n", connect_rc); fflush(stdout);
        if (connect_rc != 1) {
            // Pull the most recent error off OpenSSL's per-thread error
            // queue so the exception message tells us *why* the handshake
            // failed (cert verification, protocol mismatch, peer reset,
            // etc.). ERR_error_string_n writes a fixed-format diagnostic
            // like "error:0A000086:SSL routines::certificate verify failed"
            // — printable ASCII, safe to embed in the exception text.
            unsigned long err_code = ERR_peek_last_error();
            int ssl_err = SSL_get_error(ssl, connect_rc);
            int libc_errno = errno;
            char err_msg[256];
            char details[320];
            if (err_code != 0) {
                ERR_error_string_n(err_code, err_msg, sizeof(err_msg));
            } else {
                snprintf(err_msg, sizeof(err_msg), "no OpenSSL error queued");
            }
            snprintf(details, sizeof(details),
                     "SSL handshake failed: SSL_get_error=%d, libc_errno=%d, %s",
                     ssl_err, libc_errno, err_msg);
            // printf("Ssl: %s\n", details); fflush(stdout);
            __throw_simple_exception_copy(details, "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
            goto __fail4;
        }
    }

    cert = SSL_get_peer_certificate(ssl);
    if (cert == NULL) {
        __throw_simple_exception("Failed to retrieve server certificate", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail4;
    }

    verify_result = SSL_get_verify_result(ssl);
    if (verify_result != X509_V_OK) {
        __throw_simple_exception("Certificate verification failed", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail5;
    }

    holder = calloc(1, sizeof(ssl_socket_stream_holder));
    holder->ssl_ctx = ssl_ctx;
    holder->ssl = ssl;
    holder->cert = cert;
    __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = holder;

    goto __exit;
__fail5: ;
    X509_free(cert);
__fail4: ;
    SSL_shutdown(ssl);
__fail3: ;
    SSL_free(ssl);
__fail2: ;
    SSL_CTX_free(ssl_ctx);
__exit: ;
    if (this != NULL) {
        __decrease_reference_count(this);
    }
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_release_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
    ssl_socket_stream_holder *holder;

    holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;

    if (holder != NULL) {
        X509_free(holder->cert);
        SSL_shutdown(holder->ssl);
        SSL_free(holder->ssl);
        SSL_CTX_free(holder->ssl_ctx);
    }

__exit: ;
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_mark_children_0(aobject * const this)
{
    function_result __result = { .has_return_value = false };
__exit: ;
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = true };
    bool __returning = false;
    ssl_socket_stream_holder *holder;
    array_holder *a_holder;
    int received;

    if (this != NULL) {
        __increase_reference_count(this);
    }
    if (buffer != NULL) {
        __increase_reference_count(buffer);
    }
    holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;

    if (holder != NULL) {
        a_holder = __unwrap(buffer)->object_properties.class_object_properties.object_data.value.custom_value;

        if ((unsigned long long) offset + length > a_holder->size) {
            __throw_simple_exception("Receive length is bigger than array", "in Am_Net_Ssl_SslSocketStream_read_0", &__result);
            goto __exit;
        }

        received = 0;
        if (length > 0) {
            ERR_clear_error();
            received = SSL_read(holder->ssl, ((unsigned char *) a_holder->array_data) + offset, length);
            if (received <= 0) {
                int error = SSL_get_error(holder->ssl, received);
                if (!read_failure_is_end_of_stream(error, received)) {
                    __throw_simple_exception(read_failure_message(error), "in Am_Net_Ssl_SslSocketStream_read_0", &__result);
                    goto __exit;
                }
                received = 0;
            }
        }
        __result.return_value.value.uint_value = received;
        __result.return_value.flags = PRIMITIVE_UINT;
        __returning = true;
    }

__exit: ;
    if (this != NULL) {
        __decrease_reference_count(this);
    }
    if (buffer != NULL) {
        __decrease_reference_count(buffer);
    }
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false };
    bool __returning = false;
    ssl_socket_stream_holder *holder;
    array_holder *a_holder;
    int sent;

    if (this != NULL) {
        __increase_reference_count(this);
    }
    if (buffer != NULL) {
        __increase_reference_count(buffer);
    }
    holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;

    if (holder != NULL) {
        a_holder = __unwrap(buffer)->object_properties.class_object_properties.object_data.value.custom_value;

        if ((unsigned long long) offset + length > a_holder->size) {
            __throw_simple_exception("Send length is bigger than array", "in Am_Net_Ssl_SslSocketStream_write_0", &__result);
            __returning = true;
            goto __exit;
        }

        if (length > 0) {
            ERR_clear_error();
            sent = SSL_write(holder->ssl, ((unsigned char *) a_holder->array_data) + offset, length);
            if (sent <= 0) {
                __throw_simple_exception("Error writing to the TLS connection", "in Am_Net_Ssl_SslSocketStream_write_0", &__result);
                __returning = true;
                goto __exit;
            }
        }
    }
__exit: ;
    if (this != NULL) {
        __decrease_reference_count(this);
    }
    if (buffer != NULL) {
        __decrease_reference_count(buffer);
    }
    return __result;
}

// MorphOS port: no AmiSSL — the build links openssl.library directly,
// so there's no per-task bring-up the way m68k+AmiSSL needs. The
// SslSocketStream.aml class still declares these natives (called from
// the Thread finalizer / main pre-warm), so stub them out to satisfy
// the linker.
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
