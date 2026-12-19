#pragma once
/* An OpenSSL BIO over a bsdsocket.library descriptor of the CALLING task.
 *
 * SSL_set_fd() would use the SDK OpenSSL's own socket BIO, which calls
 * send()/recv() through the global SocketBase: libnet's base for the main
 * task. On AROS a base only works in the task that opened it, so TLS on any
 * other task failed. This BIO makes the same calls through am-net's
 * per-task base (aros/am_net_aros.h, included first by the files using it).
 *
 * Like SSL_set_fd()'s BIO, it does not close the descriptor: the Socket owns
 * it. Use as SSL_set_bio(ssl, bio, bio), which takes the one reference. */
#include <aros/am_net_aros.h>
#include <openssl/bio.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>

static int am_ssl_aros_bio_retry(void)
{
    int code = (int) Errno();
    return code == EWOULDBLOCK || code == EAGAIN || code == EINTR
        || code == EINPROGRESS || code == EALREADY;
}

static int am_ssl_aros_bio_fd(BIO *bio)
{
    return (int) (intptr_t) BIO_get_data(bio);
}

static int am_ssl_aros_bio_write(BIO *bio, const char *data, int length)
{
    BIO_clear_retry_flags(bio);
    int sent = (int) send(am_ssl_aros_bio_fd(bio), (APTR) data, length, 0);
    if (sent <= 0 && am_ssl_aros_bio_retry()) {
        BIO_set_retry_write(bio);
    }
    return sent;
}

static int am_ssl_aros_bio_read(BIO *bio, char *data, int length)
{
    if (data == NULL) {
        return 0;
    }
    BIO_clear_retry_flags(bio);
    int got = (int) recv(am_ssl_aros_bio_fd(bio), data, length, 0);
    if (got < 0 && am_ssl_aros_bio_retry()) {
        BIO_set_retry_read(bio);
    }
    return got;
}

static int am_ssl_aros_bio_puts(BIO *bio, const char *text)
{
    return am_ssl_aros_bio_write(bio, text, (int) strlen(text));
}

static long am_ssl_aros_bio_ctrl(BIO *bio, int command, long number, void *pointer)
{
    (void) number;
    switch (command) {
    case BIO_C_GET_FD:
        if (pointer != NULL) {
            *(int *) pointer = am_ssl_aros_bio_fd(bio);
        }
        return am_ssl_aros_bio_fd(bio);
    case BIO_CTRL_FLUSH:
        return 1;
    default:
        return 0;
    }
}

static int am_ssl_aros_bio_create(BIO *bio)
{
    BIO_set_init(bio, 1);
    return 1;
}

static int am_ssl_aros_bio_destroy(BIO *bio)
{
    (void) bio;     /* the descriptor belongs to the Socket */
    return 1;
}

/* One method table per program, built on first use by whichever task gets
 * there first. */
static BIO_METHOD *am_ssl_aros_bio_method = NULL;

static void am_ssl_aros_bio_make_method(void)
{
    BIO_METHOD *m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK | BIO_TYPE_DESCRIPTOR,
                                 "AROS bsdsocket (per task)");
    if (m != NULL) {
        BIO_meth_set_write(m, am_ssl_aros_bio_write);
        BIO_meth_set_read(m, am_ssl_aros_bio_read);
        BIO_meth_set_puts(m, am_ssl_aros_bio_puts);
        BIO_meth_set_ctrl(m, am_ssl_aros_bio_ctrl);
        BIO_meth_set_create(m, am_ssl_aros_bio_create);
        BIO_meth_set_destroy(m, am_ssl_aros_bio_destroy);
    }
    am_ssl_aros_bio_method = m;
}

static BIO *am_ssl_aros_bio_new(int fd)
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, am_ssl_aros_bio_make_method);
    if (am_ssl_aros_bio_method == NULL) {
        return NULL;
    }
    BIO *bio = BIO_new(am_ssl_aros_bio_method);
    if (bio != NULL) {
        BIO_set_data(bio, (void *) (intptr_t) fd);
    }
    return bio;
}
