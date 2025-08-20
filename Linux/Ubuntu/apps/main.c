/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Authors: Simon Kuenzer <simon.kuenzer@neclab.eu>
 *
 * Copyright (c) 2019, NEC Laboratories Europe GmbH, NEC Corporation.
 *                     All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived from
 *    this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <stdbool.h>
#include <ctype.h>

// Custom strcasestr implementation
char *my_strcasestr(const char *haystack, const char *needle) {
    if (!*needle)
        return (char *)haystack;

    for (; *haystack; haystack++) {
        const char *h = haystack;
        const char *n = needle;
        while (*h && *n && tolower((unsigned char)*h) == tolower((unsigned char)*n)) {
            h++;
            n++;
        }
        if (!*n)
            return (char *)haystack;
    }
    return NULL;
}

bool waf_check_sql_injection(const char *request) {
    const char *bad_patterns[] = {
        "select",
        "union",
        "insert",
        "update",
        "delete",
        "drop",
        "sleep",
        "or 1=1",
        "<script>",
        "alert(",
        NULL
    };

    for (int i = 0; bad_patterns[i] != NULL; i++) {
        if (my_strcasestr(request, bad_patterns[i]) != NULL) {
            printf("[WAF] Detected pattern: %s\n", bad_patterns[i]);
            return true;
        }
    }
    return false;
}

#define LISTEN_PORT 8123
static const char reply[] = "HTTP/1.1 200 OK\r\n" \
                            "Content-type: text/html\r\n" \
                            "Connection: close\r\n" \
                            "\r\n" \
                            "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">" \
                            "<html>" \
                            "<head><title>It works!</title></head>" \
                            "<body><h1>It works!</h1><p>This is only a test.</p></body>" \
                            "</html>\n";

#define BUFLEN 2048
static char recvbuf[BUFLEN];

int main(int argc __attribute__((unused)),
         char *argv[] __attribute__((unused)))
{
    int rc = 0;
    int srv, client;
    struct sockaddr_in srv_addr;

    srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        fprintf(stderr, "Failed to create socket: %d\n", errno);
        goto out;
    }

    srv_addr.sin_family = AF_INET;
    srv_addr.sin_addr.s_addr = INADDR_ANY;
    srv_addr.sin_port = htons(LISTEN_PORT);

    rc = bind(srv, (struct sockaddr *) &srv_addr, sizeof(srv_addr));
    if (rc < 0) {
        fprintf(stderr, "Failed to bind socket: %d\n", errno);
        goto out;
    }

    // Increase backlog to allow more queued connections (optional)
    rc = listen(srv, 128);
    if (rc < 0) {
        fprintf(stderr, "Failed to listen on socket: %d\n", errno);
        goto out;
    }

    printf("Listening on port %d...\n", LISTEN_PORT);
    while (1) {
        client = accept(srv, NULL, 0);
        if (client < 0) {
            fprintf(stderr,
                    "Failed to accept incoming connection: %d\n",
                    errno);
            goto out;
        }

        ssize_t received = read(client, recvbuf, BUFLEN - 1);
        if (received < 0) {
            fprintf(stderr, "Failed to read from client\n");
            close(client);
            continue;
        }
        recvbuf[received] = '\0'; // Null-terminate for string ops

        bool blocked = waf_check_sql_injection(recvbuf);

        if (blocked) {
            const char *forbidden_reply =
                "HTTP/1.1 403 Forbidden\r\n"
                "Content-Type: text/html\r\n"
                "Connection: close\r\n"
                "\r\n"
                "<html><body><h1>403 Forbidden</h1><p>Your request was blocked.</p></body></html>\n";

            write(client, forbidden_reply, strlen(forbidden_reply));
            printf("Blocked a suspicious request\n");
        } else {
            ssize_t n = write(client, reply, sizeof(reply) - 1);
            if (n < 0)
                fprintf(stderr, "Failed to send a reply\n");
            else
                printf("Sent a reply\n");
        }

        close(client);
    }

out:
    return rc;
}
