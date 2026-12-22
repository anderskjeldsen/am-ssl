// focOS: tls.library is a client only, with no server or pinning, so every
// TlsStream call throws. Generated from the libc signatures; regenerate when they change.
#include <libc/core.h>
#include <Am/Net/Ssl/TlsStream.h>
#include <Am/Lang/Exception.h>
#include <libc/core_inline_functions.h>

function_result Am_Net_Ssl_TlsStream__native_init_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_TlsStream__native_release_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_TlsStream__native_mark_children_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_TlsStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false }; (void)this; (void)buffer; (void)offset; (void)length;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_read_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_TlsStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false }; (void)this; (void)buffer; (void)offset; (void)length;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_write_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_TlsStream_peerFingerprint_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_peerFingerprint_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_TlsStream_generateIdentityNative_0(aobject * common_name, int days)
{
    function_result __result = { .has_return_value = false }; (void)common_name; (void)days;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_generateIdentityNative_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_TlsStream_fingerprintOfNative_0(aobject * pem)
{
    function_result __result = { .has_return_value = false }; (void)pem;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_fingerprintOfNative_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_TlsStream_randomHexNative_0(int byte_count)
{
    function_result __result = { .has_return_value = false }; (void)byte_count;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_randomHexNative_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_TlsStream_sha256HexNative_0(aobject * text)
{
    function_result __result = { .has_return_value = false }; (void)text;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_sha256HexNative_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_TlsStream_addEntropyNative_0(aobject * hex)
{
    function_result __result = { .has_return_value = false }; (void)hex;
    __throw_simple_exception("TlsStream is not available on focOS: tls.library is a client only (use SslSocketStream)", "Am_Net_Ssl_TlsStream_addEntropyNative_0", &__result);
    return __result;
}
