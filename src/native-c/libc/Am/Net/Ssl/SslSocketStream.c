#include <libc/core.h>
#include <Am/Net/Ssl/SslSocketStream.h>
#include <libc/Am/Net/Ssl/SslSocketStream.h>
#include <Am/IO/Stream.h>
#include <Am/Lang/Object.h>
#include <Am/Net/Socket.h>
#include <Am/Lang/Int.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/Byte.h>
#include <Am/Lang/Long.h>
#include <Am/Lang/Exception.h>
#include <Am/Lang/String.h>
#include <libc/Am/Net/Ssl/SslSocketStream.h>
#include <libc/core_inline_functions.h>

#include <openssl/err.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <time.h>

// A write to a closed connection raises SIGPIPE, which would kill the process
// before the failure could be thrown. OpenSSL writes with plain write(), so
// where there's no per-socket opt-out, the signal is held back and discarded
// around each call. Ignoring it process-wide isn't a library's decision.
#ifdef SO_NOSIGPIPE
typedef char sigpipe_guard;
static void sigpipe_guard_enter(sigpipe_guard *guard) { (void) guard; }
static void sigpipe_guard_leave(sigpipe_guard *guard) { (void) guard; }
#else
typedef struct {
	sigset_t previous;
	bool already_pending;
} sigpipe_guard;

static void sigpipe_guard_enter(sigpipe_guard *guard)
{
	sigset_t pipe_only, pending;
	sigemptyset(&pipe_only);
	sigaddset(&pipe_only, SIGPIPE);
	sigpending(&pending);
	guard->already_pending = sigismember(&pending, SIGPIPE) == 1;
	if (!guard->already_pending) {
		pthread_sigmask(SIG_BLOCK, &pipe_only, &guard->previous);
	}
}

static void sigpipe_guard_leave(sigpipe_guard *guard)
{
	if (guard->already_pending) {
		return;
	}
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
	// Add reference count for this in SslSocketStream._native_init
	if (this != NULL) {
		__increase_reference_count(this);
	}

	SSL_library_init();
    SSL_load_error_strings();

	SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (ssl_ctx == NULL) {
		__throw_simple_exception("Failed to create SSL context", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __exit;
    }

/*
	// get cert object
	aobject * const cert_object = this->object_properties.class_object_properties.properties[Am_Net_Ssl_SslSocketStream_P_cert].nullable_value.value.object_value;
	// get host name string_holder
	string_holder * const cert_object_string_holder = cert_object->object_properties.class_object_properties.object_data.value.custom_value;

	if (SSL_CTX_load_verify_mem(ssl_ctx, cert_object_string_holder->string_value, cert_object_string_holder->length) != 1) {
		__throw_simple_exception("Failed to load cacert.pem", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail2;
	}
	*/

	SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER, NULL);

	// Load default trusted CA certificates
	if (!SSL_CTX_set_default_verify_paths(ssl_ctx)) {
		__throw_simple_exception("Failed to set default verify paths", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail2;
	}


    SSL *ssl = SSL_new(ssl_ctx);
    if (ssl == NULL) {
		__throw_simple_exception("Failed to create SSL", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail2;
    }

	// __unwrap for every aobject data deref: `this`, `socket`, and
	// `host_name` may all be cross-thread wrappers (class_ptr == NULL,
	// properties[] aliased with an unrelated union variant). Raw
	// derefs would read the wrapper's slot, not the real object's, and
	// SSL_CTX_new/SSL_set_fd would get a zero fd + NULL host name.
	// See feedback_amlang_native_unwrap_cross_thread.
	aobject * const this_r = __unwrap(this);
	// get socket object
	aobject * const socket = __unwrap(this_r->object_properties.class_object_properties.properties[Am_Net_Ssl_SslSocketStream_P_socket].nullable_value.value.object_value);
	// get socket fd
	int s = __unwrap(socket)->object_properties.class_object_properties.object_data.value.int_value;

    if (!SSL_set_fd(ssl, s)) {
		__throw_simple_exception("Failed to set SSL file descriptor", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail3;
    }	

#ifdef SO_NOSIGPIPE
	int no_sigpipe = 1;
	setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
#endif

	// get host name
	aobject * const host_name = __unwrap(this_r->object_properties.class_object_properties.properties[Am_Net_Ssl_SslSocketStream_P_hostName].nullable_value.value.object_value);
	// get host name string_holder
	string_holder * const host_name_string_holder = __unwrap(host_name)->object_properties.class_object_properties.object_data.value.custom_value;

	if (!SSL_set_tlsext_host_name(ssl, host_name_string_holder->string_value)) {
		__throw_simple_exception("Failed to set SSL host name", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail4;
	}

    /* Validate the configured server identity as well as its CA chain.
       The IP parser returns 0 for DNS names, which use hostname matching. */
    if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host_name_string_holder->string_value) != 1 &&
        SSL_set1_host(ssl, host_name_string_holder->string_value) != 1) {
        __throw_simple_exception("Failed to configure TLS server identity verification", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
        goto __fail4;
    }

	sigpipe_guard guard;
	sigpipe_guard_enter(&guard);
	int connected = SSL_connect(ssl);
	sigpipe_guard_leave(&guard);
    if (connected != 1) {
		__throw_simple_exception("Failed to do SSL handshake", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail4;
    }

    X509 *cert = SSL_get_peer_certificate(ssl);
    if (cert == NULL) {
		__throw_simple_exception("Failed to retrieve server certificate", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail4;
    }

    long verify_result = SSL_get_verify_result(ssl);
    if (verify_result != X509_V_OK) {
		__throw_simple_exception("Certificate verification failed", "in Am_Net_Ssl_SslSocketStream__native_init_0", &__result);
		goto __fail5;
    }

	ssl_socket_stream_holder * holder = calloc(1, sizeof(ssl_socket_stream_holder));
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
};

function_result Am_Net_Ssl_SslSocketStream__native_release_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
	bool __returning = false;

	ssl_socket_stream_holder *holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;

	if (holder != NULL) {
		X509_free(holder->cert);
		sigpipe_guard guard;
		sigpipe_guard_enter(&guard);
		SSL_shutdown(holder->ssl);
		sigpipe_guard_leave(&guard);
		SSL_free(holder->ssl);
		SSL_CTX_free(holder->ssl_ctx);
	}

__exit: ;
	return __result;
};

function_result Am_Net_Ssl_SslSocketStream__native_mark_children_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
__exit: ;
	return __result;
};


function_result Am_Net_Ssl_SslSocketStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = true };
	bool __returning = false;
	if (this != NULL) {
		__increase_reference_count(this);
	}
	if (buffer != NULL) {
		__increase_reference_count(buffer);
	}
	ssl_socket_stream_holder *holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;

	if (holder != NULL) {
				array_holder *array_holder = __unwrap(buffer)->object_properties.class_object_properties.object_data.value.custom_value;

		if ((unsigned long long) offset + length > array_holder->size) {
			__throw_simple_exception("Receive length is bigger than array", "in Am_IO_Networking_Socket_send_0", &__result);
			goto __exit;
		}

		int received = 0;
		if (length > 0) {
			sigpipe_guard guard;
			ERR_clear_error();
			sigpipe_guard_enter(&guard);
			received = SSL_read(holder->ssl, ((unsigned char *) array_holder->array_data) + offset, length);
			sigpipe_guard_leave(&guard);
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
};

function_result Am_Net_Ssl_SslSocketStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = false };
	bool __returning = false;
	if (this != NULL) {
		__increase_reference_count(this);
	}
	if (buffer != NULL) {
		__increase_reference_count(buffer);
	}
	ssl_socket_stream_holder *holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;

	if (holder != NULL) {
		array_holder *array_holder = __unwrap(buffer)->object_properties.class_object_properties.object_data.value.custom_value;

		if ((unsigned long long) offset + length > array_holder->size) {
			__throw_simple_exception("Send length is bigger than array", "in Am_IO_Networking_Socket_send_0", &__result);
			__returning = true;
			goto __exit;
		}
		if (length > 0) {
			sigpipe_guard guard;
			ERR_clear_error();
			sigpipe_guard_enter(&guard);
			int sent = SSL_write(holder->ssl, ((unsigned char *) array_holder->array_data) + offset, length);
			sigpipe_guard_leave(&guard);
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
};

// No-op on libc backends — per-task AmiSSL cleanup is amigaos / morphos-ppc
// only. The AmLang lambda that targets this symbol compiles for every
// platform but only the amigaos / morphos-ppc native init paths actually
// register a finalizer that fires it.
function_result Am_Net_Ssl_SslSocketStream_closeAmiSSLForThread_0(void)
{
	function_result __result = { .has_return_value = false };
	return __result;
}

// No-op on libc. OpenSSL global init from any thread works fine there.
function_result Am_Net_Ssl_SslSocketStream_warmCurrentTask_0(void)
{
	function_result __result = { .has_return_value = false };
	return __result;
}
