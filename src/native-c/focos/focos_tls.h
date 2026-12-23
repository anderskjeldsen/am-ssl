#ifndef AM_SSL_FOCOS_TLS_H
#define AM_SSL_FOCOS_TLS_H
/* Am.Net.Ssl on focOS: CA clients (v2) and TlsStream (v3) over Am.Net
   sockets (am-net's focos_net.h). The types mirror <retro/tls.h>.

   For CA clients, certificates are checked against the DER CA certificates, end to end, in
   the first of FOCOS_TLS_ANCHOR_FILES that exists. Only one CA session
   runs at a time. Accept and Pinned have independent sessions. */
#include <focos/focos_net.h>

#define FOCOS_TLS_ANCHOR_FILES "DEVS:CACerts.der", "SYS:Devs/CACerts.der", "DH0:Devs/CACerts.der", "WORK:CA.der"

typedef uint32_t RetroTLS;
enum {
    TLS_CERTIFICATE = -20, TLS_HOSTNAME = -21, TLS_VALIDITY = -22,
    TLS_CLOCK = -23, TLS_ENTROPY = -24, TLS_PROTOCOL = -25, TLS_TRUNCATED = -26
};
typedef struct {
    unsigned char key[192], certificate[768], lengths[4];
} RetroTLSIdentity;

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
    /* Version 3, opt-in server builds only. Identity generates a P-256
       identity when name is non-null, otherwise verifies the stored pair.
       The digest is SHA-256 of the DER certificate. Accept takes ownership
       of a connected socket on success. Drive it like a client session. */
    int (*Identity)(RetroTLSIdentity *, const char *name, unsigned char digest[32]);
    int (*Accept)(RetroSocket, const RetroTLSIdentity *, RetroTLS *);
    int (*Random)(void *, unsigned);
    int (*SHA256)(const void *, unsigned, unsigned char digest[32]);
    /* A null pin explicitly requests first contact. Otherwise compare
       all 32 digest bytes before allowing any application data. */
    int (*Pinned)(RetroSocket, const unsigned char *pin, RetroTLS *);
    int (*Fingerprint)(RetroTLS, unsigned char digest[32]);
    int (*Generate)(RetroTLSIdentity *, const char *name, unsigned days);
    int (*CertificateHash)(const void *der, unsigned length, unsigned char digest[32]);
} RetroTLSLibrary;

const RetroTLSLibrary *focos_tls(const char **why);
/* Starts a session over the connected socket and hands the socket to it.
   With wait, waits while another session is open; without, returns
   EXEC_AGAIN then. Returns EXEC_OK or a status for focos_tls_message. */
int focos_tls_attach(aobject *socket, const char *host, bool wait, RetroTLS *out, const char **why);
const char *focos_tls_message(int status);
#endif
