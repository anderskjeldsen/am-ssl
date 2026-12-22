// focOS: No TLS on focOS yet. Generated from the libc version's signatures;
// regenerate when they change.
#include <libc/core.h>
#include <Am/Net/Ssl/SslPollSession.h>
#include <Am/Lang/Exception.h>
#include <libc/core_inline_functions.h>

function_result Am_Net_Ssl_SslPollSession__native_init_0(aobject *const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_SslPollSession__native_release_0(aobject *const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_SslPollSession__native_mark_children_0(aobject *const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_handshake_0(aobject *const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    __throw_simple_exception("No TLS on focOS yet", "Am_Net_Ssl_SslPollSession_handshake_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_send_0(aobject *const this, aobject *buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false }; (void)this; (void)buffer; (void)offset; (void)length;
    __throw_simple_exception("No TLS on focOS yet", "Am_Net_Ssl_SslPollSession_send_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_receive_0(aobject *const this, aobject *buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false }; (void)this; (void)buffer; (void)offset; (void)length;
    __throw_simple_exception("No TLS on focOS yet", "Am_Net_Ssl_SslPollSession_receive_0", &__result);
    return __result;
}

function_result Am_Net_Ssl_SslPollSession_close_0(aobject *const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}
