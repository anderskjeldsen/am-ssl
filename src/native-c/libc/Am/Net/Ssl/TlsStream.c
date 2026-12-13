#if defined(PLATFORM_AROS_X86_64)
// First: makes SocketBase the calling task's own bsdsocket base (am-net).
#include <aros/am_net_aros.h>
#endif
#include <libc/core.h>
#include <Am/Net/Ssl/TlsStream.h>
#include <Am/IO/Stream.h>
#include <Am/Lang/Object.h>
#include <Am/Net/Socket.h>
#include <Am/Lang/Int.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/Byte.h>
#include <Am/Lang/Long.h>
#include <Am/Lang/Exception.h>
#include <Am/Lang/String.h>
#include <libc/core_inline_functions.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#if defined(PLATFORM_AROS_X86_64)
#include <aros-x86-64/am_ssl_aros_bio.h>
#endif

// TlsStream: TLS with a pinned, self-signed server certificate. One file for
// every OpenSSL-compatible backend: OpenSSL on Linux and macOS, AmiSSL on
// AmigaOS (API-compatible with OpenSSL 3), OpenSSL on MorphOS. The AmigaOS
// differences are the AmiSSL bring-up and the extra entropy below.

#if defined(PLATFORM_AMIGAOS)
#include <amigaos/am_ssl_amissl_init.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/graphics.h>
#include <hardware/custom.h>
#endif

#if !defined(PLATFORM_AMIGAOS) && !defined(PLATFORM_MORPHOS_PPC) && !defined(PLATFORM_AROS)
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
// Where the socket can opt out of SIGPIPE (macOS: SO_NOSIGPIPE, set in the
// constructor), no guard is needed; elsewhere (Linux) hold the signal back.
#ifndef SO_NOSIGPIPE
#define TLS_STREAM_SIGPIPE_GUARD 1
#endif
#endif

typedef struct {
	SSL_CTX *ssl_ctx;
	SSL *ssl;
	char fingerprint[3 * EVP_MAX_MD_SIZE + 1];
} tls_stream_holder;

#ifdef TLS_STREAM_SIGPIPE_GUARD
// A write to a closed connection raises SIGPIPE; hold it back and discard it
// around each OpenSSL call, as SslSocketStream does.
typedef struct {
	sigset_t previous;
	int already_pending;
} tls_sigpipe_guard;

static void tls_sigpipe_enter(tls_sigpipe_guard *guard)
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

static void tls_sigpipe_leave(tls_sigpipe_guard *guard)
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
#define TLS_GUARD_DECL tls_sigpipe_guard tls_guard
#define TLS_GUARD_ENTER tls_sigpipe_enter(&tls_guard)
#define TLS_GUARD_LEAVE tls_sigpipe_leave(&tls_guard)
#else
#define TLS_GUARD_DECL
#define TLS_GUARD_ENTER
#define TLS_GUARD_LEAVE
#endif

#if defined(PLATFORM_AMIGAOS)
// m68k has no /dev/urandom, and am_ssl_amissl_ensure_initialised() seeds
// from rand() alone. A key or a token needs more than that: mix in the
// clocks, the beam position and the timing jitter of the machine itself.
// Better than nothing, not a hardware source; TlsStream.addEntropy() lets a
// peer with a real source contribute.
static void tls_amiga_stir_entropy(void)
{
	static int stirred = 0;
	unsigned long samples[96];
	struct DateStamp ds;
	int i;
	if (stirred) {
		return;
	}
	stirred = 1;
	DateStamp(&ds);
	samples[0] = (unsigned long) ds.ds_Days;
	samples[1] = (unsigned long) ds.ds_Minute;
	samples[2] = (unsigned long) ds.ds_Tick;
	samples[3] = (unsigned long) FindTask(NULL);
	samples[4] = (unsigned long) AvailMem(0);
	samples[5] = (unsigned long) time(NULL);
	for (i = 6; i < 96; i++) {
		volatile unsigned long spin = 0;
		unsigned long n = 50 + (samples[i - 1] & 0xff);
		while (spin < n) {
			spin++;
		}
		samples[i] = ((unsigned long) VBeamPos() << 16) ^ (unsigned long) clock() ^ (spin << 8);
	}
	RAND_add(samples, sizeof(samples), 8.0);
}
#endif

// Brings the TLS library up on the calling task. Returns 0 on failure.
static int tls_ready(void)
{
#if defined(PLATFORM_AMIGAOS)
	if (!am_ssl_amissl_ensure_initialised_for_current_task()) {
		return 0;
	}
	tls_amiga_stir_entropy();
	return 1;
#else
	static int initialised = 0;
	if (!initialised) {
		OPENSSL_init_ssl(0, NULL);
		initialised = 1;
	}
	return 1;
#endif
}

static string_holder *tls_string(aobject *string_object)
{
	return (string_holder *) __unwrap(string_object)->object_properties.class_object_properties.object_data.value.custom_value;
}

// The last OpenSSL error, for an exception message.
static void tls_throw(const char *what, function_result *result, const char *where)
{
	char details[320];
	unsigned long code = ERR_peek_last_error();
	if (code != 0) {
		char err[200];
		ERR_error_string_n(code, err, sizeof(err));
		snprintf(details, sizeof(details), "%s: %s", what, err);
	} else {
		snprintf(details, sizeof(details), "%s", what);
	}
	__throw_simple_exception_copy(details, where, result);
}

static void tls_hex_fingerprint(const unsigned char *md, unsigned int length, char *out)
{
	static const char digits[] = "0123456789ABCDEF";
	unsigned int i;
	char *p = out;
	for (i = 0; i < length; i++) {
		if (i > 0) {
			*p++ = ':';
		}
		*p++ = digits[md[i] >> 4];
		*p++ = digits[md[i] & 15];
	}
	*p = '\0';
}

static int tls_certificate_fingerprint(X509 *cert, char *out)
{
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	if (X509_digest(cert, EVP_sha256(), md, &length) != 1) {
		return 0;
	}
	tls_hex_fingerprint(md, length, out);
	return 1;
}

static X509 *tls_read_certificate(const char *pem, int length)
{
	BIO *bio = BIO_new_mem_buf(pem, length);
	X509 *cert;
	if (bio == NULL) {
		return NULL;
	}
	cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
	BIO_free(bio);
	return cert;
}

static EVP_PKEY *tls_read_key(const char *pem, int length)
{
	BIO *bio = BIO_new_mem_buf(pem, length);
	EVP_PKEY *key;
	if (bio == NULL) {
		return NULL;
	}
	key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
	BIO_free(bio);
	return key;
}

function_result Am_Net_Ssl_TlsStream__native_init_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
	bool __returning = false;
	SSL_CTX *ssl_ctx = NULL;
	SSL *ssl = NULL;
	X509 *cert = NULL;
	EVP_PKEY *key = NULL;
	tls_stream_holder *holder = NULL;
	aobject *this_r;
	aobject *socket_obj;
	string_holder *material;
	bool server_mode;
	int s;
	int rc;
	TLS_GUARD_DECL;

	if (this != NULL) {
		__increase_reference_count(this);
	}
	if (!tls_ready()) {
		__throw_simple_exception("Failed to initialise the TLS library on this task", "in Am_Net_Ssl_TlsStream__native_init_0", &__result);
		goto __exit;
	}
	ERR_clear_error();

	this_r = __unwrap(this);
	socket_obj = __unwrap(this_r->object_properties.class_object_properties.properties[Am_Net_Ssl_TlsStream_P_socket].nullable_value.value.object_value);
	s = socket_obj->object_properties.class_object_properties.object_data.value.int_value;
	server_mode = this_r->object_properties.class_object_properties.properties[Am_Net_Ssl_TlsStream_P_serverMode].nullable_value.value.bool_value;
	material = tls_string(this_r->object_properties.class_object_properties.properties[Am_Net_Ssl_TlsStream_P_material].nullable_value.value.object_value);

	ssl_ctx = SSL_CTX_new(server_mode ? TLS_server_method() : TLS_client_method());
	if (ssl_ctx == NULL) {
		tls_throw("Failed to create the TLS context", &__result, "in Am_Net_Ssl_TlsStream__native_init_0");
		goto __exit;
	}
	SSL_CTX_set_min_proto_version(ssl_ctx, TLS1_2_VERSION);

	if (server_mode) {
		cert = tls_read_certificate(material->string_value, (int) material->length);
		key = tls_read_key(material->string_value, (int) material->length);
		if (cert == NULL || key == NULL) {
			tls_throw("The identity holds no certificate or no private key", &__result, "in Am_Net_Ssl_TlsStream__native_init_0");
			goto __fail;
		}
		if (SSL_CTX_use_certificate(ssl_ctx, cert) != 1 || SSL_CTX_use_PrivateKey(ssl_ctx, key) != 1
				|| SSL_CTX_check_private_key(ssl_ctx) != 1) {
			tls_throw("The identity's key does not match its certificate", &__result, "in Am_Net_Ssl_TlsStream__native_init_0");
			goto __fail;
		}
	} else {
		// The certificate is checked against the pinned fingerprint after the
		// handshake; there is no chain to verify.
		SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL);
	}

	ssl = SSL_new(ssl_ctx);
	if (ssl == NULL) {
		tls_throw("Failed to create the TLS connection", &__result, "in Am_Net_Ssl_TlsStream__native_init_0");
		goto __fail;
	}
#if defined(PLATFORM_AROS_X86_64)
	// SSL_set_fd's socket BIO would call send()/recv() through the SDK's global
	// SocketBase, which does not own this descriptor: the socket was opened (or
	// obtained) on this task's own bsdsocket base. Use the per-task BIO, as
	// SslSocketStream does.
	{
		BIO *bio = am_ssl_aros_bio_new(s);
		if (bio == NULL) {
			tls_throw("Failed to attach the socket", &__result, "in Am_Net_Ssl_TlsStream__native_init_0");
			goto __fail;
		}
		SSL_set_bio(ssl, bio, bio);
	}
#else
	if (!SSL_set_fd(ssl, s)) {
		tls_throw("Failed to attach the socket", &__result, "in Am_Net_Ssl_TlsStream__native_init_0");
		goto __fail;
	}
#endif
#if defined(SO_NOSIGPIPE) && !defined(PLATFORM_AMIGAOS) && !defined(PLATFORM_MORPHOS_PPC) && !defined(PLATFORM_AROS)
	{
		int no_sigpipe = 1;
		setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
	}
#endif

	TLS_GUARD_ENTER;
	rc = server_mode ? SSL_accept(ssl) : SSL_connect(ssl);
	TLS_GUARD_LEAVE;
	if (rc != 1) {
		tls_throw("TLS handshake failed", &__result, "in Am_Net_Ssl_TlsStream__native_init_0");
		goto __fail;
	}

	holder = calloc(1, sizeof(tls_stream_holder));
	if (holder == NULL) {
		__throw_simple_exception("Out of memory", "in Am_Net_Ssl_TlsStream__native_init_0", &__result);
		goto __fail;
	}

	if (!server_mode) {
		X509 *peer = SSL_get_peer_certificate(ssl);
		if (peer == NULL || !tls_certificate_fingerprint(peer, holder->fingerprint)) {
			if (peer != NULL) {
				X509_free(peer);
			}
			__throw_simple_exception("The server presented no certificate", "in Am_Net_Ssl_TlsStream__native_init_0", &__result);
			goto __fail;
		}
		X509_free(peer);
		if (material->length > 0 && strcmp(material->string_value, holder->fingerprint) != 0) {
			char details[400];
			snprintf(details, sizeof(details),
				"The server's certificate does not match the pinned fingerprint (got %s)", holder->fingerprint);
			__throw_simple_exception_copy(details, "in Am_Net_Ssl_TlsStream__native_init_0", &__result);
			goto __fail;
		}
	}

	holder->ssl_ctx = ssl_ctx;
	holder->ssl = ssl;
	this_r->object_properties.class_object_properties.object_data.value.custom_value = holder;
	holder = NULL;
	ssl = NULL;
	ssl_ctx = NULL;

__fail: ;
	if (holder != NULL) {
		free(holder);
	}
	if (ssl != NULL) {
		SSL_free(ssl);
	}
	if (ssl_ctx != NULL) {
		SSL_CTX_free(ssl_ctx);
	}
	if (cert != NULL) {
		X509_free(cert);
	}
	if (key != NULL) {
		EVP_PKEY_free(key);
	}
__exit: ;
	if (this != NULL) {
		__decrease_reference_count(this);
	}
	return __result;
}

function_result Am_Net_Ssl_TlsStream__native_release_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
	tls_stream_holder *holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
	if (holder != NULL) {
		TLS_GUARD_DECL;
		TLS_GUARD_ENTER;
		SSL_shutdown(holder->ssl);
		TLS_GUARD_LEAVE;
		SSL_free(holder->ssl);
		SSL_CTX_free(holder->ssl_ctx);
		free(holder);
		__unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = NULL;
	}
	return __result;
}

function_result Am_Net_Ssl_TlsStream__native_mark_children_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
	return __result;
}

static int tls_read_is_end_of_stream(int error, int result)
{
	if (error == SSL_ERROR_ZERO_RETURN) {
		return 1;
	}
	if (error == SSL_ERROR_SYSCALL) {
		return result == 0 && ERR_peek_error() == 0;
	}
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
	if (error == SSL_ERROR_SSL) {
		return ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING;
	}
#endif
	return 0;
}

function_result Am_Net_Ssl_TlsStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = true };
	bool __returning = false;
	if (this != NULL) {
		__increase_reference_count(this);
	}
	if (buffer != NULL) {
		__increase_reference_count(buffer);
	}
	tls_stream_holder *holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
	int received = 0;
	if (holder == NULL) {
		__throw_simple_exception("The TLS connection is closed", "in Am_Net_Ssl_TlsStream_read_0", &__result);
		goto __exit;
	}
	array_holder *a_holder = __unwrap(buffer)->object_properties.class_object_properties.object_data.value.custom_value;
	if ((unsigned long long) offset + length > a_holder->size) {
		__throw_simple_exception("Receive length is bigger than array", "in Am_Net_Ssl_TlsStream_read_0", &__result);
		goto __exit;
	}
	if (length > 0) {
		TLS_GUARD_DECL;
		ERR_clear_error();
		TLS_GUARD_ENTER;
		received = SSL_read(holder->ssl, ((unsigned char *) a_holder->array_data) + offset, (int) length);
		TLS_GUARD_LEAVE;
		if (received <= 0) {
			int error = SSL_get_error(holder->ssl, received);
			if (!tls_read_is_end_of_stream(error, received)) {
				if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
					__throw_simple_exception("Timed out reading from the TLS connection", "in Am_Net_Ssl_TlsStream_read_0", &__result);
				} else {
					__throw_simple_exception("Error reading from the TLS connection", "in Am_Net_Ssl_TlsStream_read_0", &__result);
				}
				goto __exit;
			}
			received = 0;
		}
	}
	__result.return_value.value.uint_value = (unsigned int) received;
	__result.return_value.flags = PRIMITIVE_UINT;
__exit: ;
	if (this != NULL) {
		__decrease_reference_count(this);
	}
	if (buffer != NULL) {
		__decrease_reference_count(buffer);
	}
	return __result;
}

function_result Am_Net_Ssl_TlsStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = false };
	bool __returning = false;
	if (this != NULL) {
		__increase_reference_count(this);
	}
	if (buffer != NULL) {
		__increase_reference_count(buffer);
	}
	tls_stream_holder *holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
	if (holder == NULL) {
		__throw_simple_exception("The TLS connection is closed", "in Am_Net_Ssl_TlsStream_write_0", &__result);
		goto __exit;
	}
	array_holder *a_holder = __unwrap(buffer)->object_properties.class_object_properties.object_data.value.custom_value;
	if ((unsigned long long) offset + length > a_holder->size) {
		__throw_simple_exception("Send length is bigger than array", "in Am_Net_Ssl_TlsStream_write_0", &__result);
		goto __exit;
	}
	unsigned int done = 0;
	while (done < length) {
		TLS_GUARD_DECL;
		ERR_clear_error();
		TLS_GUARD_ENTER;
		int sent = SSL_write(holder->ssl, ((unsigned char *) a_holder->array_data) + offset + done, (int) (length - done));
		TLS_GUARD_LEAVE;
		if (sent <= 0) {
			__throw_simple_exception("Error writing to the TLS connection", "in Am_Net_Ssl_TlsStream_write_0", &__result);
			goto __exit;
		}
		done += (unsigned int) sent;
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

function_result Am_Net_Ssl_TlsStream_peerFingerprint_0(aobject * const this)
{
	function_result __result = { .has_return_value = true };
	tls_stream_holder *holder = __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
	__result.return_value.value.object_value = __create_string(holder != NULL ? holder->fingerprint : "", &Am_Lang_String);
	return __result;
}

function_result Am_Net_Ssl_TlsStream_generateIdentityNative_0(aobject * common_name, int days)
{
	function_result __result = { .has_return_value = true };
	bool __returning = false;
	EVP_PKEY_CTX *pctx = NULL;
	EVP_PKEY *key = NULL;
	X509 *cert = NULL;
	BIO *bio = NULL;
	X509_NAME *name;
	unsigned char serial[8];
	char *pem = NULL;
	long pem_length;
	char *data;
	int i;
	unsigned long long serial_value = 0;

	if (common_name != NULL) {
		__increase_reference_count(common_name);
	}
	if (!tls_ready()) {
		__throw_simple_exception("Failed to initialise the TLS library on this task", "in Am_Net_Ssl_TlsStream_generateIdentityNative_0", &__result);
		goto __exit;
	}
	ERR_clear_error();

	pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
	if (pctx == NULL || EVP_PKEY_keygen_init(pctx) != 1
			|| EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) != 1
			|| EVP_PKEY_keygen(pctx, &key) != 1) {
		tls_throw("Failed to make the key", &__result, "in Am_Net_Ssl_TlsStream_generateIdentityNative_0");
		goto __done;
	}

	cert = X509_new();
	if (cert == NULL || RAND_bytes(serial, sizeof(serial)) != 1) {
		tls_throw("Failed to make the certificate", &__result, "in Am_Net_Ssl_TlsStream_generateIdentityNative_0");
		goto __done;
	}
	for (i = 0; i < (int) sizeof(serial); i++) {
		serial_value = (serial_value << 8) | serial[i];
	}
	serial_value &= 0x7fffffffffffffffULL;
	X509_set_version(cert, 2);
	ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), serial_value);
	X509_gmtime_adj(X509_getm_notBefore(cert), -86400L);
	X509_gmtime_adj(X509_getm_notAfter(cert), (long) days * 86400L);
	X509_set_pubkey(cert, key);
	name = X509_get_subject_name(cert);
	X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
		(const unsigned char *) tls_string(common_name)->string_value, -1, -1, 0);
	X509_set_issuer_name(cert, name);
	if (X509_sign(cert, key, EVP_sha256()) == 0) {
		tls_throw("Failed to sign the certificate", &__result, "in Am_Net_Ssl_TlsStream_generateIdentityNative_0");
		goto __done;
	}

	bio = BIO_new(BIO_s_mem());
	if (bio == NULL || PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) != 1
			|| PEM_write_bio_X509(bio, cert) != 1) {
		tls_throw("Failed to encode the identity", &__result, "in Am_Net_Ssl_TlsStream_generateIdentityNative_0");
		goto __done;
	}
	pem_length = BIO_get_mem_data(bio, &data);
	pem = malloc((size_t) pem_length + 1);
	if (pem == NULL) {
		__throw_simple_exception("Out of memory", "in Am_Net_Ssl_TlsStream_generateIdentityNative_0", &__result);
		goto __done;
	}
	memcpy(pem, data, (size_t) pem_length);
	pem[pem_length] = '\0';
	__result.return_value.value.object_value = __create_string(pem, &Am_Lang_String);
	OPENSSL_cleanse(pem, (size_t) pem_length);
	free(pem);

__done: ;
	if (bio != NULL) {
		BIO_free(bio);
	}
	if (cert != NULL) {
		X509_free(cert);
	}
	if (key != NULL) {
		EVP_PKEY_free(key);
	}
	if (pctx != NULL) {
		EVP_PKEY_CTX_free(pctx);
	}
__exit: ;
	if (common_name != NULL) {
		__decrease_reference_count(common_name);
	}
	return __result;
}

function_result Am_Net_Ssl_TlsStream_fingerprintOfNative_0(aobject * pem)
{
	function_result __result = { .has_return_value = true };
	bool __returning = false;
	char fingerprint[3 * EVP_MAX_MD_SIZE + 1];
	X509 *cert;
	string_holder *text;

	if (pem != NULL) {
		__increase_reference_count(pem);
	}
	if (!tls_ready()) {
		__throw_simple_exception("Failed to initialise the TLS library on this task", "in Am_Net_Ssl_TlsStream_fingerprintOfNative_0", &__result);
		goto __exit;
	}
	text = tls_string(pem);
	cert = tls_read_certificate(text->string_value, (int) text->length);
	if (cert == NULL || !tls_certificate_fingerprint(cert, fingerprint)) {
		if (cert != NULL) {
			X509_free(cert);
		}
		__throw_simple_exception("No certificate in the text", "in Am_Net_Ssl_TlsStream_fingerprintOfNative_0", &__result);
		goto __exit;
	}
	X509_free(cert);
	__result.return_value.value.object_value = __create_string(fingerprint, &Am_Lang_String);
__exit: ;
	if (pem != NULL) {
		__decrease_reference_count(pem);
	}
	return __result;
}

function_result Am_Net_Ssl_TlsStream_randomHexNative_0(int byte_count)
{
	function_result __result = { .has_return_value = true };
	bool __returning = false;
	static const char digits[] = "0123456789abcdef";
	unsigned char bytes[256];
	char hex[2 * 256 + 1];
	int i;

	if (byte_count < 1 || byte_count > 256) {
		__throw_simple_exception("randomHex takes 1 to 256 bytes", "in Am_Net_Ssl_TlsStream_randomHexNative_0", &__result);
		goto __exit;
	}
	if (!tls_ready()) {
		__throw_simple_exception("Failed to initialise the TLS library on this task", "in Am_Net_Ssl_TlsStream_randomHexNative_0", &__result);
		goto __exit;
	}
	if (RAND_bytes(bytes, byte_count) != 1) {
		tls_throw("The random generator is not seeded", &__result, "in Am_Net_Ssl_TlsStream_randomHexNative_0");
		goto __exit;
	}
	for (i = 0; i < byte_count; i++) {
		hex[2 * i] = digits[bytes[i] >> 4];
		hex[2 * i + 1] = digits[bytes[i] & 15];
	}
	hex[2 * byte_count] = '\0';
	OPENSSL_cleanse(bytes, sizeof(bytes));
	__result.return_value.value.object_value = __create_string(hex, &Am_Lang_String);
	OPENSSL_cleanse(hex, sizeof(hex));
__exit: ;
	return __result;
}

function_result Am_Net_Ssl_TlsStream_sha256HexNative_0(aobject * text)
{
	function_result __result = { .has_return_value = true };
	bool __returning = false;
	static const char digits[] = "0123456789abcdef";
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	char hex[2 * EVP_MAX_MD_SIZE + 1];
	unsigned int i;
	string_holder *s;

	if (text != NULL) {
		__increase_reference_count(text);
	}
	if (!tls_ready()) {
		__throw_simple_exception("Failed to initialise the TLS library on this task", "in Am_Net_Ssl_TlsStream_sha256HexNative_0", &__result);
		goto __exit;
	}
	s = tls_string(text);
	if (EVP_Digest(s->string_value, s->length, md, &length, EVP_sha256(), NULL) != 1) {
		tls_throw("Failed to digest the text", &__result, "in Am_Net_Ssl_TlsStream_sha256HexNative_0");
		goto __exit;
	}
	for (i = 0; i < length; i++) {
		hex[2 * i] = digits[md[i] >> 4];
		hex[2 * i + 1] = digits[md[i] & 15];
	}
	hex[2 * length] = '\0';
	__result.return_value.value.object_value = __create_string(hex, &Am_Lang_String);
__exit: ;
	if (text != NULL) {
		__decrease_reference_count(text);
	}
	return __result;
}

function_result Am_Net_Ssl_TlsStream_addEntropyNative_0(aobject * hex)
{
	function_result __result = { .has_return_value = false };
	bool __returning = false;
	unsigned char bytes[256];
	int count = 0;
	int high = -1;
	unsigned int i;
	string_holder *s;

	if (hex != NULL) {
		__increase_reference_count(hex);
	}
	if (!tls_ready()) {
		goto __exit;
	}
	s = tls_string(hex);
	for (i = 0; i < s->length && count < (int) sizeof(bytes); i++) {
		char c = s->string_value[i];
		int v = (c >= '0' && c <= '9') ? c - '0' : (c >= 'a' && c <= 'f') ? c - 'a' + 10 : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
		if (v < 0) {
			continue;
		}
		if (high < 0) {
			high = v;
		} else {
			bytes[count++] = (unsigned char) ((high << 4) | v);
			high = -1;
		}
	}
	if (count > 0) {
		RAND_add(bytes, count, (double) count / 2.0);
		OPENSSL_cleanse(bytes, sizeof(bytes));
	}
__exit: ;
	if (hex != NULL) {
		__decrease_reference_count(hex);
	}
	return __result;
}
