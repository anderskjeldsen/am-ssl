// tls.library v3. A successful Attach/Accept transfers the TCP handle.
#include <libc/core.h>
#include <Am/Net/Ssl/TlsStream.h>
#include <Am/Lang/Exception.h>
#include <Am/Lang/String.h>
#include <focos/focos_tls.h>
#include <stdlib.h>
#include <string.h>
#include <libc/core_inline_functions.h>

typedef struct {
    FocosTLS id;
    uint32_t timeout_ticks;
    char fingerprint[96];
    const FocosTLSLibrary *tls;
} Session;

static string_holder *string_of(aobject *object)
{
    return __unwrap(object)->object_properties.class_object_properties.object_data.value.custom_value;
}

static const FocosTLSLibrary *open_tls(function_result *r)
{
    const FocosTLSLibrary *tls = exec_open_library("tls.library", 3);
    if (!tls) __throw_simple_exception("TlsStream needs tls.library 3", __func__, r);
    return tls;
}

static void hex(char *out, const unsigned char *bytes, unsigned n, bool fingerprint)
{
    const char *digits = fingerprint ? "0123456789ABCDEF" : "0123456789abcdef";
    for (unsigned i = 0; i < n; i++) {
        if (fingerprint && i) *out++ = ':';
        *out++ = digits[bytes[i] >> 4];
        *out++ = digits[bytes[i] & 15];
    }
    *out = 0;
}

static bool parse_pin(string_holder *s, unsigned char pin[32])
{
    const char *digits = "0123456789ABCDEF";
    if (s->length != 95) return false;
    for (unsigned i = 0; i < 32; i++) {
        const char *p = s->string_value + 3*i;
        const char *a = strchr(digits, p[0]), *b = strchr(digits, p[1]);
        if (!a || !b || !*a || !*b || (i < 31 && p[2] != ':')) return false;
        pin[i] = (a - digits) * 16 + (b - digits);
    }
    return true;
}

// The SDK stores DER at the right end of each field. Preserve standard
// SEC1/PKCS#8 and X.509 PEM on disk for interoperability with OpenSSL.
static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static char *encode(char *out, const unsigned char *p, unsigned n)
{
    unsigned column = 0;
    while (n) {
        unsigned count = n < 3 ? n : 3;
        unsigned v = p[0] << 16;
        if (count > 1) v |= p[1] << 8;
        if (count > 2) v |= p[2];
        *out++ = alphabet[v >> 18];
        *out++ = alphabet[(v >> 12) & 63];
        *out++ = count > 1 ? alphabet[(v >> 6) & 63] : '=';
        *out++ = count > 2 ? alphabet[v & 63] : '=';
        p += count;
        n -= count;
        column += 4;
        if (column == 64 || !n) { *out++ = '\n'; column = 0; }
    }
    return out;
}

static unsigned decode(const char *pem, const char *begin, const char *end,
                       unsigned char *out, unsigned capacity)
{
    const char *p = strstr(pem, begin);
    if (!p) return 0;
    p += strlen(begin);
    unsigned n = 0, bits = 0, v = 0, pad = 0;
    for (; *p && *p != '-'; p++) {
        if (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t') continue;
        if (*p == '=') { if (++pad > 2) return 0; continue; }
        const char *digit = strchr(alphabet, *p);
        if (!digit || pad) return 0;
        v = (v << 6) | (unsigned)(digit - alphabet);
        bits += 6;
        if (bits >= 8) {
            if (n == capacity) return 0;
            bits -= 8;
            out[n++] = v >> bits;
        }
    }
    if (bits != pad*2 || (v & ((1u << bits)-1)) || strncmp(p,end,strlen(end))) return 0;
    memmove(out + capacity - n, out, n);
    memset(out, 0, capacity - n);
    return n;
}

static unsigned certificate(const char *pem, FocosTLSIdentity *id)
{
    return decode(pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----",
                  id->certificate, sizeof id->certificate);
}

static int accept_pem(const FocosTLSLibrary *tls, FocosSocket socket, const char *pem, FocosTLS *out)
{
    FocosTLSIdentity id = {0};
    unsigned k = decode(pem, "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----",
                        id.key, sizeof id.key);
    if (!k) k = decode(pem, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----",
                       id.key, sizeof id.key);
    unsigned c = certificate(pem, &id);
    id.lengths[0] = k >> 8;
    id.lengths[1] = k;
    id.lengths[2] = c >> 8;
    id.lengths[3] = c;
    int rc = k && c ? tls->Accept(socket, &id, out) : TLS_CERTIFICATE;
    memset(&id, 0, sizeof id);
    return rc;
}

static Session *session_of(aobject *this)
{
    return __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value;
}

function_result Am_Net_Ssl_TlsStream__native_init_0(aobject * const this)
{
    function_result r = {0};
    const FocosTLSLibrary *tls = open_tls(&r);
    if (!tls) return r;
    aobject *self = __unwrap(this);
#define FIELD(name) self->object_properties.class_object_properties.properties[Am_Net_Ssl_TlsStream_P_##name].nullable_value.value
    aobject *socket = FIELD(socket).object_value;
    bool server = FIELD(serverMode).bool_value;
    string_holder *material = string_of(FIELD(material).object_value);
#undef FIELD
    FocosConnection *raw = focos_socket(socket);
    FocosSocket handle = focos_socket_id(socket);
    Session *s = calloc(1, sizeof *s);
    unsigned char digest[32];
    int rc = EXEC_INVALID;
    if (!s || !handle) goto fail;
    s->timeout_ticks = raw->timeout_ticks;
    s->tls = tls;
    if (server) rc = accept_pem(tls, handle, material->string_value, &s->id);
    else if (!material->length || parse_pin(material, digest))
        rc = tls->Pinned(handle, material->length ? digest : NULL, &s->id);
    else rc = TLS_CERTIFICATE;
    if (rc) goto fail;
    raw->given = true;
    uint32_t start = exec_ticks();
    while ((rc = tls->Handshake(s->id)) == EXEC_AGAIN) {
        if (exec_cancelled() || exec_ticks() - start >= 6000) break;
        focos_net_wait();
    }
    if (!rc && !server) {
        rc = tls->Fingerprint(s->id, digest);
        if (!rc) hex(s->fingerprint, digest, 32, true);
    }
    if (rc) { tls->Close(s->id); goto fail; }
    self->object_properties.class_object_properties.object_data.value.custom_value = s;
    return r;
fail:
    exec_close_library(tls);
    free(s);
    __throw_simple_exception(rc == EXEC_AGAIN ? "TLS handshake timed out" : focos_tls_message(rc), __func__, &r);
    return r;
}

function_result Am_Net_Ssl_TlsStream__native_release_0(aobject * const this)
{
    Session *s = session_of(this);
    if (s) {
        s->tls->Close(s->id);
        exec_close_library(s->tls);
        __unwrap(this)->object_properties.class_object_properties.object_data.value.custom_value = NULL;
        free(s);
    }
    return (function_result){0};
}

function_result Am_Net_Ssl_TlsStream__native_mark_children_0(aobject * const this)
{
    function_result __result = { .has_return_value = false }; (void)this;
    return __result;
}

static char *range(aobject *buffer, long long offset, unsigned length)
{
    array_holder *a = get_array_holder(__unwrap(buffer));
    if (offset < 0 || (unsigned long long)offset + length > a->size) return NULL;
    return get_array_data(a) + offset;
}

// Returns 0 at the end of the stream, a peer closing without close_notify
// included, as a plain Socket does.
function_result Am_Net_Ssl_TlsStream_read_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = true };
    __result.return_value.flags = PRIMITIVE_UINT;
    const char *where = "Am_Net_Ssl_TlsStream_read_0";
    Session *s = session_of(this);
    char *data = range(buffer, offset, length);
    const char *why = "TLS stream is closed";
    const FocosTLSLibrary *tls = s ? s->tls : NULL;
    if (!tls || !data) {
        __throw_simple_exception(tls ? "Read length is bigger than array" : why, where, &__result);
        return __result;
    }
    if (!length) return __result;
    uint32_t start = exec_ticks();
    for (;;) {
        int n = tls->Read(s->id, data, length);
        if (n >= 0 || n == TLS_TRUNCATED) {
            __result.return_value.value.uint_value = n > 0 ? (unsigned)n : 0;
            return __result;
        }
        if (n != EXEC_AGAIN) {
            __throw_simple_exception(focos_tls_message(n), where, &__result);
            return __result;
        }
        if (s->timeout_ticks && exec_ticks() - start > s->timeout_ticks) {
            __throw_simple_exception("Receive timed out", where, &__result);
            return __result;
        }
        focos_net_wait();
    }
}

function_result Am_Net_Ssl_TlsStream_write_0(aobject * const this, aobject * buffer, long long offset, unsigned int length)
{
    function_result __result = { .has_return_value = false };
    const char *where = "Am_Net_Ssl_TlsStream_write_0";
    Session *s = session_of(this);
    char *data = range(buffer, offset, length);
    const char *why = "TLS stream is closed";
    const FocosTLSLibrary *tls = s ? s->tls : NULL;
    if (!tls || !data) {
        __throw_simple_exception(tls ? "Write length is bigger than array" : why, where, &__result);
        return __result;
    }
    unsigned sent = 0;
    while (sent < length) {
        // A retry after EXEC_AGAIN must pass the same bytes, which it does.
        int n = tls->Write(s->id, data + sent, length - sent);
        if (n == EXEC_AGAIN) { focos_net_wait(); continue; }
        if (n <= 0) {
            __throw_simple_exception(focos_tls_message(n), where, &__result);
            return __result;
        }
        sent += (unsigned)n;
    }
    return __result;
}

function_result Am_Net_Ssl_TlsStream_peerFingerprint_0(aobject * const this)
{
    function_result r = { .has_return_value = true };
    Session *s = session_of(this);
    r.return_value.value.object_value = __create_string(s ? s->fingerprint : "", &Am_Lang_String);
    return r;
}

function_result Am_Net_Ssl_TlsStream_generateIdentityNative_0(aobject *common_name, int days)
{
    function_result r = { .has_return_value = true };
    const FocosTLSLibrary *tls = open_tls(&r);
    if (!tls) return r;
    FocosTLSIdentity id = {0};
    unsigned char probe;
    uint32_t start = exec_ticks();
    int rc;
    while ((rc = tls->Random(&probe, 1)) == TLS_ENTROPY &&
           !exec_cancelled() && exec_ticks() - start < 6000) focos_net_wait();
    if (!rc) rc = days > 0 ? tls->Generate(&id, string_of(common_name)->string_value, days) : EXEC_INVALID;
    exec_close_library(tls);
    if (!rc) {
        unsigned k = id.lengths[0]*256u + id.lengths[1], c = id.lengths[2]*256u + id.lengths[3];
        char pem[2*sizeof id + 160] = "-----BEGIN EC PRIVATE KEY-----\n";
        char *p = encode(pem + strlen(pem), id.key + sizeof id.key - k, k);
        strcpy(p, "-----END EC PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\n");
        p = encode(p + strlen(p), id.certificate + sizeof id.certificate - c, c);
        strcpy(p, "-----END CERTIFICATE-----\n");
        r.return_value.value.object_value = __create_string(pem, &Am_Lang_String);
        memset(pem, 0, sizeof pem);
    } else __throw_simple_exception(focos_tls_message(rc), __func__, &r);
    memset(&id, 0, sizeof id);
    return r;
}

function_result Am_Net_Ssl_TlsStream_fingerprintOfNative_0(aobject *pem)
{
    function_result r = { .has_return_value = true };
    const FocosTLSLibrary *tls = open_tls(&r);
    if (!tls) return r;
    FocosTLSIdentity id;
    unsigned c = certificate(string_of(pem)->string_value, &id);
    unsigned char digest[32];
    char text[96];
    if (!c || tls->CertificateHash(id.certificate + sizeof id.certificate - c, c, digest))
        __throw_simple_exception("Invalid certificate", __func__, &r);
    else {
        hex(text, digest, 32, true);
        r.return_value.value.object_value = __create_string(text, &Am_Lang_String);
    }
    exec_close_library(tls);
    return r;
}

function_result Am_Net_Ssl_TlsStream_randomHexNative_0(int byte_count)
{
    function_result r = { .has_return_value = true };
    const FocosTLSLibrary *tls = open_tls(&r);
    if (!tls) return r;
    unsigned char bytes[256];
    char text[513];
    if (byte_count < 1 || byte_count > 256 || tls->Random(bytes, byte_count))
        __throw_simple_exception("Invalid length or unavailable entropy", __func__, &r);
    else {
        hex(text, bytes, byte_count, false);
        r.return_value.value.object_value = __create_string(text, &Am_Lang_String);
        memset(bytes, 0, sizeof bytes);
        memset(text, 0, sizeof text);
    }
    exec_close_library(tls);
    return r;
}

function_result Am_Net_Ssl_TlsStream_sha256HexNative_0(aobject *text)
{
    function_result r = { .has_return_value = true };
    const FocosTLSLibrary *tls = open_tls(&r);
    if (!tls) return r;
    string_holder *s = string_of(text);
    unsigned char digest[32];
    char result[65];
    if (tls->SHA256(s->string_value, s->length, digest))
        __throw_simple_exception("SHA-256 failed", __func__, &r);
    else {
        hex(result, digest, 32, false);
        r.return_value.value.object_value = __create_string(result, &Am_Lang_String);
    }
    exec_close_library(tls);
    return r;
}

function_result Am_Net_Ssl_TlsStream_addEntropyNative_0(aobject *hex)
{
    // The board RNG is read-only. Never count peer input as trusted entropy.
    (void)hex;
    return (function_result){0};
}
