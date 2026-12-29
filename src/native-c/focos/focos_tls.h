#ifndef AM_SSL_FOCOS_TLS_H
#define AM_SSL_FOCOS_TLS_H
/* Am.Net.Ssl on focOS: CA clients (v2) and TlsStream (v3) over Am.Net
   sockets (am-net's focos_net.h). The types are those of <focos/tls.h>.

   For CA clients, certificates are checked against the DER CA certificates, end to end, in
   the first of FOCOS_TLS_ANCHOR_FILES that exists. Only one CA session
   runs at a time. Accept and Pinned have independent sessions. */
#include <focos/focos_net.h>
#include <focos/tls.h>

#define FOCOS_TLS_ANCHOR_FILES "DEVS:CACerts.der", "SYS:Devs/CACerts.der", "DH0:Devs/CACerts.der", "WORK:CA.der"

const FocosTLSLibrary *focos_tls(const char **why);
/* Starts a session over the connected socket and hands the socket to it.
   With wait, waits while another session is open; without, returns
   EXEC_AGAIN then. Returns EXEC_OK or a status for focos_tls_message. */
int focos_tls_attach(aobject *socket, const char *host, bool wait, FocosTLS *out, const char **why);
const char *focos_tls_message(int status);
#endif
