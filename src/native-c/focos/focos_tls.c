// Am.Net.Ssl on focOS: tls.library sessions over Am.Net sockets. See
// focos_tls.h.
#include <focos/focos_tls.h>
#include <stdio.h>
#include <stdlib.h>
#include <libc/core_inline_functions.h>

enum { ANCHORS_MAX = 65536, BUSY_SECONDS = 60 };

const FocosTLSLibrary *focos_tls(const char **why)
{
    static const FocosTLSLibrary *tls;
    if (!tls) tls = (const FocosTLSLibrary *)exec_open_library("tls.library", 2);
    if (!tls) *why = "No TLS on this focOS: boot a build with tls.library 2 (make fhd-tls)";
    return tls;
}

// Read once and kept for the program's life.
static const unsigned char *anchors(unsigned *size, const char **why)
{
    static unsigned char *der;
    static unsigned length;
    if (der) { *size = length; return der; }
    static const char *const files[] = { FOCOS_TLS_ANCHOR_FILES };
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) {
        FILE *f = fopen(files[i], "rb");
        if (!f) continue;
        unsigned char *data = malloc(ANCHORS_MAX);
        size_t n = data ? fread(data, 1, ANCHORS_MAX, f) : 0;
        int more = data && n == ANCHORS_MAX && fgetc(f) != EOF;
        fclose(f);
        if (!n || more) {
            free(data);
            *why = more ? "CA certificate file is over 64 KiB" : "CA certificate file is empty";
            return NULL;
        }
        der = data;
        length = (unsigned)n;
        *size = length;
        return der;
    }
    *why = "No CA certificates: put DER roots, end to end, in DEVS:CACerts.der";
    return NULL;
}

int focos_tls_attach(aobject *socket, const char *host, bool wait, FocosTLS *out, const char **why)
{
    const FocosTLSLibrary *tls = focos_tls(why);
    if (!tls) return EXEC_UNSUPPORTED;
    unsigned size;
    const unsigned char *der = anchors(&size, why);
    if (!der) return TLS_CERTIFICATE;
    FocosConnection *s = focos_socket(socket);
    FocosSocket id = focos_socket_id(socket);
    if (!id) {
        *why = "Socket not connected";
        return EXEC_INVALID;
    }
    uint32_t start = exec_ticks();
    for (;;) {
        int rc = tls->Attach(id, host, der, size, out);
        if (rc == 0) {
            s->given = true;
            return 0;
        }
        // EXEC_LIMIT: another session is open, and only one can be.
        if (rc != FOCOS_EXEC_LIMIT) {
            *why = focos_tls_message(rc);
            return rc;
        }
        if (!wait) return EXEC_AGAIN;
        if (exec_ticks() - start > BUSY_SECONDS * 100u) {
            *why = "Timed out waiting for another TLS connection to close";
            return rc;
        }
        focos_net_wait();
    }
}

const char *focos_tls_message(int status)
{
    switch (status) {
    case TLS_CERTIFICATE: return "Certificate verification failed";
    case TLS_HOSTNAME: return "Certificate does not match the host name";
    case TLS_VALIDITY: return "Certificate expired or not yet valid";
    case TLS_CLOCK: return "TLS needs the system clock, which is not set";
    case TLS_ENTROPY: return "TLS needs a random source (QEMU: -device virtio-rng-device)";
    case TLS_PROTOCOL: return "TLS protocol error";
    case TLS_TRUNCATED: return "TLS connection cut off";
    case EXEC_INVALID: return "Invalid TLS request (host name?)";
    default: return focos_net_message(status);
    }
}
