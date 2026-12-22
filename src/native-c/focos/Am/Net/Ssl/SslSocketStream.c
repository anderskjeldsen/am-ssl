// focOS: No TLS on focOS yet. Generated from the libc version's signatures;
// regenerate when they change.
#include <libc/core.h>
#include <Am/Net/Ssl/SslSocketStream.h>
#include <Am/Lang/Exception.h>
#include <libc/core_inline_functions.h>

function_result Am_Net_Ssl_SslSocketStream__native_init_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_release_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream__native_mark_children_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false }; (void)this; (void)buffer; (void)offset; (void)length;
    __throw_simple_exception("No TLS on focOS yet", "Am_Net_Ssl_SslSocketStream_read_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_SslSocketStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false }; (void)this; (void)buffer; (void)offset; (void)length;
    __throw_simple_exception("No TLS on focOS yet", "Am_Net_Ssl_SslSocketStream_write_0", &__result);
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
    __throw_simple_exception("No TLS on focOS yet", "Am_Net_Ssl_SslSocketStream_warmCurrentTask_0", &__result);
    return __result;
}
