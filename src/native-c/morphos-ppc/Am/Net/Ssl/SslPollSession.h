#pragma once
#include <libc/core.h>
#include <Am/Net/Ssl/SslPollSession.h>
#include <Am/Lang/Object.h>
#include <Am/Net/Socket.h>
#include <Am/Lang/Int.h>
#include <Am/Lang/Long.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/String.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

struct _ssl_poll_session_holder {
    SSL_CTX *ssl_ctx;
    SSL *ssl;
};

typedef struct _ssl_poll_session_holder ssl_poll_session_holder;
