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

// AROS x86_64: still a placeholder. The ABIv11 SDK (SDK-202609, from
// deadwood2/AROS @ ABIv11_2026.09) does ship OpenSSL 1.1.0h
// (include/openssl + libssl.a/libcrypto.a; no Mbed TLS), so this platform
// gets an explicit unsupported implementation instead of the libc/OpenSSL
// one only until a real port is written — same approach as the aros
// (aarch64) placeholders.
//
// PLACEHOLDER: every entry point is inert. handshake reports failure
// (AMSSL_FAILED), send/receive report 0 bytes (end-of-stream), so a TLS
// connection FAILS QUIETLY rather than erroring. Deliberate for now, but it
// is the thing to remember when something that should have used https just
// returns nothing on AROS.
//
// Swap this file for a real port against the SDK's OpenSSL 1.1.0h
// (libssl.a/libcrypto.a) once one is written.

#define AMSSL_FAILED     (-3)

function_result Am_Net_Ssl_SslPollSession__native_init_0(aobject *const this)
{
	function_result __result = { .has_return_value = false };
	if (this != NULL) {
		__increase_reference_count(this);
	}
	return __result;
}

function_result Am_Net_Ssl_SslPollSession__native_release_0(aobject *const this)
{
	function_result __result = { .has_return_value = false };
	(void) this;
	return __result;
}

function_result Am_Net_Ssl_SslPollSession__native_mark_children_0(aobject *const this)
{
	function_result __result = { .has_return_value = false };
	(void) this;
	return __result;
}

function_result Am_Net_Ssl_SslPollSession_handshake_0(aobject *const this)
{
	function_result __result = { .has_return_value = true };
	(void) this;
	__result.return_value.value.int_value = AMSSL_FAILED;
	__result.return_value.flags = PRIMITIVE_INT;
	return __result;
}

function_result Am_Net_Ssl_SslPollSession_send_0(aobject *const this, aobject *buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = true };
	(void) this; (void) buffer; (void) offset; (void) length;
	// 0 = nothing sent; callers treat it as end-of-stream.
	__result.return_value.value.int_value = 0;
	__result.return_value.flags = PRIMITIVE_INT;
	return __result;
}

function_result Am_Net_Ssl_SslPollSession_receive_0(aobject *const this, aobject *buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = true };
	(void) this; (void) buffer; (void) offset; (void) length;
	// 0 = nothing read; callers treat it as end-of-stream.
	__result.return_value.value.int_value = 0;
	__result.return_value.flags = PRIMITIVE_INT;
	return __result;
}

function_result Am_Net_Ssl_SslPollSession_close_0(aobject *const this)
{
	function_result __result = { .has_return_value = false };
	(void) this;
	return __result;
}
