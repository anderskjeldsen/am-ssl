#ifndef AM_SSL_FOCOS_TLS_H
#define AM_SSL_FOCOS_TLS_H
/* Am.Net.Ssl on focOS: client sessions of tls.library v2 over Am.Net
   sockets (am-net's focos_net.h). The types mirror <retro/tls.h>.

   Certificates are checked against the DER CA certificates, end to end, in
   the first of FOCOS_TLS_ANCHOR_FILES that exists. tls.library runs one
   session at a time: a second waits until the first closes. */
#include <focos/focos_net.h>

#define FOCOS_TLS_ANCHOR_FILES "DEVS:CACerts.der", "SYS:Devs/CACerts.der", "DH0:Devs/CACerts.der", "WORK:CA.der"

typedef uint32_t RetroTLS;
enum {
    TLS_CERTIFICATE = -20, TLS_HOSTNAME = -21, TLS_VALIDITY = -22,
    TLS_CLOCK = -23, TLS_ENTROPY = -24, TLS_PROTOCOL = -25, TLS_TRUNCATED = -26
};
typedef struct {
    int (*Begin)(RetroPeer peer, const char *hostname, const void *ca_der,
                 unsigned ca_size, RetroTLS *out);
    int (*Handshake)(RetroTLS session);
    int (*Version)(RetroTLS session);
    int (*Read)(RetroTLS session, void *bytes, unsigned capacity);
    int (*Write)(RetroTLS session, const void *bytes, unsigned size);
    int (*Close)(RetroTLS session);
    int (*Attach)(RetroSocket socket, const char *hostname, const void *ca_der,
                  unsigned ca_size, RetroTLS *out);
} RetroTLSLibrary;

const RetroTLSLibrary *focos_tls(const char **why);
/* Starts a session over the connected socket and hands the socket to it.
   With wait, waits while another session is open; without, returns
   EXEC_AGAIN then. Returns EXEC_OK or a status for focos_tls_message. */
int focos_tls_attach(aobject *socket, const char *host, bool wait, RetroTLS *out, const char **why);
const char *focos_tls_message(int status);
#endif
