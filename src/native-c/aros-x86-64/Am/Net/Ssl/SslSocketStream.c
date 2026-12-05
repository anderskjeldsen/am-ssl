#include <libc/core.h>
#include <Am/Net/Ssl/SslSocketStream.h>
#include <aros-x86-64/Am/Net/Ssl/SslSocketStream.h>
#include <Am/Lang/ClassRef.h>
#include <Am/IO/Stream.h>
#include <Am/Lang/Object.h>
#include <Am/Net/Socket.h>
#include <Am/Lang/String.h>
#include <Am/Lang/Int.h>
#include <Am/Lang/Byte.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/Long.h>
#include <Am/Lang/Exception.h>
#include <libc/core_inline_functions.h>

// AROS x86_64: still a placeholder. The ABIv11 SDK (SDK-202609, from
// deadwood2/AROS @ ABIv11_2026.09) does ship OpenSSL 1.1.0h
// (include/openssl + libssl.a/libcrypto.a; no Mbed TLS), so a real
// implementation is possible — but this platform still gets an explicit
// unsupported implementation instead of the libc/OpenSSL one, same
// approach as the aros (aarch64) placeholder.
//
// PLACEHOLDER: every entry point is inert. Nothing throws, nothing is
// required to link, and no TLS library is referenced — the point is simply
// to let AROS builds complete while a real implementation is still being
// worked out.
//
// Read reports 0 bytes (which callers see as end-of-stream) and write
// silently discards. That means a TLS connection FAILS QUIETLY rather than
// erroring: deliberate for now, but it is the thing to remember when
// something that should have used https just returns nothing on AROS.
//
// Swap this file for a real port once an x86_64-aros OpenSSL (or an AROS
// AmiSSL equivalent) exists.

function_result Am_Net_Ssl_SslSocketStream__native_init_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
	// Mirror the real implementation's ownership contract: _native_init
	// takes a reference that _native_release drops.
	if (this != NULL) {
		__increase_reference_count(this);
	}
	return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_release_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
	return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_mark_children_0(aobject * const this)
{
	function_result __result = { .has_return_value = false };
	return __result;
}

function_result Am_Net_Ssl_SslSocketStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = true };
	(void) this; (void) buffer; (void) offset; (void) length;
	// 0 = nothing read; callers treat it as end-of-stream.
	__result.return_value.value.int_value = 0;
	__result.return_value.flags = PRIMITIVE_INT;
	return __result;
}

function_result Am_Net_Ssl_SslSocketStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
	function_result __result = { .has_return_value = false };
	(void) this; (void) buffer; (void) offset; (void) length;
	// Silently discarded.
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
