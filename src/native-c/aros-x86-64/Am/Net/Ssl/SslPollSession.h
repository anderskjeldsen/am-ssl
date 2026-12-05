#pragma once
#include <libc/core.h>
#include <Am/Net/Ssl/SslPollSession.h>
#include <Am/Lang/Object.h>
#include <Am/Net/Socket.h>
#include <Am/Lang/Int.h>
#include <Am/Lang/Long.h>
#include <Am/Lang/Array.h>
#include <Am/Lang/String.h>
// No <openssl/ssl.h> here on purpose: the placeholder SslPollSession.c
// keeps no TLS state, so the holder struct the libc variant defines is not
// needed either. (The ABIv11 SDK does ship OpenSSL 1.1.0h headers/libs for
// a future real implementation.)
