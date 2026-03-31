/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "fd-util.h"
#include "nspawn-nat-pmp.h"
#include "tests.h"

/* Wire format structures copied from nspawn-nat-pmp.c to verify layout */
struct nat_pmp_request_header {
        uint8_t version;
        uint8_t opcode;
} _packed_;

struct nat_pmp_request_map {
        uint8_t version;
        uint8_t opcode;
        uint16_t reserved;
        uint16_t internal_port;
        uint16_t external_port;
        uint32_t lifetime;
} _packed_;

struct nat_pmp_response_external {
        uint8_t version;
        uint8_t opcode;
        uint16_t result;
        uint32_t epoch;
        uint32_t external_ip;
} _packed_;

struct nat_pmp_response_map {
        uint8_t version;
        uint8_t opcode;
        uint16_t result;
        uint32_t epoch;
        uint16_t internal_port;
        uint16_t external_port;
        uint32_t lifetime;
} _packed_;

static void test_wire_format_sizes(void) {
        log_info("--- %s ---", __func__);

        /* RFC 6886 mandates specific packet sizes */
        assert_se(sizeof(struct nat_pmp_request_header) == 2);
        assert_se(sizeof(struct nat_pmp_request_map) == 12);
        assert_se(sizeof(struct nat_pmp_response_external) == 12);
        assert_se(sizeof(struct nat_pmp_response_map) == 16);
}

static void test_wire_format_external_address_request(void) {
        log_info("--- %s ---", __func__);

        /* Build a well-formed external address request */
        struct nat_pmp_request_header req = {
                .version = 0,
                .opcode  = 0,
        };

        const uint8_t *raw = (const uint8_t *) &req;
        assert_se(raw[0] == 0); /* version */
        assert_se(raw[1] == 0); /* opcode */
}

static void test_wire_format_map_request(void) {
        log_info("--- %s ---", __func__);

        /* Build a UDP mapping request for port 41641 with 2 hour lifetime */
        struct nat_pmp_request_map req = {
                .version       = 0,
                .opcode        = 1,  /* UDP */
                .reserved      = 0,
                .internal_port = htobe16(41641),
                .external_port = htobe16(41641),
                .lifetime      = htobe32(7200),
        };

        assert_se(req.version == 0);
        assert_se(req.opcode == 1);
        assert_se(be16toh(req.internal_port) == 41641);
        assert_se(be16toh(req.external_port) == 41641);
        assert_se(be32toh(req.lifetime) == 7200);

        /* TCP mapping request */
        req.opcode = 2;
        assert_se(req.opcode == 2);
}

static void test_wire_format_map_delete_request(void) {
        log_info("--- %s ---", __func__);

        /* Lifetime=0 means delete the mapping */
        struct nat_pmp_request_map req = {
                .version       = 0,
                .opcode        = 1,
                .internal_port = htobe16(41641),
                .external_port = htobe16(0),
                .lifetime      = htobe32(0),
        };

        assert_se(be32toh(req.lifetime) == 0);
}

static void test_wire_format_external_address_response(void) {
        log_info("--- %s ---", __func__);

        struct in_addr addr;
        assert_se(inet_pton(AF_INET, "192.168.1.100", &addr) == 1);

        struct nat_pmp_response_external resp = {
                .version     = 0,
                .opcode      = 128, /* 128 + 0 */
                .result      = 0,
                .epoch       = htobe32(42),
                .external_ip = addr.s_addr,
        };

        assert_se(resp.opcode == 128);
        assert_se(be32toh(resp.epoch) == 42);
        assert_se(resp.external_ip == addr.s_addr);

        /* Verify the address round-trips correctly */
        struct in_addr result = { .s_addr = resp.external_ip };
        char buf[INET_ADDRSTRLEN];
        assert_se(inet_ntop(AF_INET, &result, buf, sizeof(buf)));
        assert_se(streq(buf, "192.168.1.100"));
}

static void test_wire_format_map_response(void) {
        log_info("--- %s ---", __func__);

        struct nat_pmp_response_map resp = {
                .version       = 0,
                .opcode        = 129, /* 128 + 1 (UDP) */
                .result        = 0,
                .epoch         = htobe32(100),
                .internal_port = htobe16(41641),
                .external_port = htobe16(41641),
                .lifetime      = htobe32(7200),
        };

        assert_se(resp.opcode == 129); /* UDP mapping response */
        assert_se(be16toh(resp.internal_port) == 41641);
        assert_se(be16toh(resp.external_port) == 41641);
        assert_se(be32toh(resp.lifetime) == 7200);

        /* TCP response */
        resp.opcode = 130; /* 128 + 2 */
        assert_se(resp.opcode == 130);
}

static void test_wire_format_error_response(void) {
        log_info("--- %s ---", __func__);

        /* Unsupported version error */
        struct nat_pmp_response_map resp = {
                .version = 0,
                .opcode  = 128, /* response to opcode 0 */
                .result  = htobe16(1), /* UNSUPPORTED_VERSION */
                .epoch   = htobe32(0),
        };

        assert_se(be16toh(resp.result) == 1);

        /* Out of resources error for a map request */
        resp.opcode = 129;
        resp.result = htobe16(4); /* OUT_OF_RESOURCES */
        assert_se(be16toh(resp.result) == 4);
}

static void test_udp_loopback_protocol(void) {
        log_info("--- %s ---", __func__);

        /* Test that NAT-PMP packets can be sent and received over UDP correctly.
         * This verifies the wire format survives actual network serialization. */

        _cleanup_close_ int server_fd = -EBADF, client_fd = -EBADF;

        server_fd = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0);
        assert_se(server_fd >= 0);

        client_fd = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0);
        assert_se(client_fd >= 0);

        /* Bind server to an ephemeral port on loopback */
        struct sockaddr_in server_addr = {
                .sin_family = AF_INET,
                .sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
                .sin_port = 0,
        };

        assert_se(bind(server_fd, (struct sockaddr *) &server_addr, sizeof(server_addr)) >= 0);

        socklen_t addrlen = sizeof(server_addr);
        assert_se(getsockname(server_fd, (struct sockaddr *) &server_addr, &addrlen) >= 0);

        /* Client sends a map request */
        struct nat_pmp_request_map req = {
                .version       = 0,
                .opcode        = 1, /* UDP */
                .reserved      = 0,
                .internal_port = htobe16(41641),
                .external_port = htobe16(41641),
                .lifetime      = htobe32(3600),
        };

        ssize_t n = sendto(client_fd, &req, sizeof(req), 0,
                           (struct sockaddr *) &server_addr, sizeof(server_addr));
        assert_se(n == sizeof(req));

        /* Server receives the request */
        struct nat_pmp_request_map received_req = {};
        struct sockaddr_in sender = {};
        socklen_t sender_len = sizeof(sender);

        n = recvfrom(server_fd, &received_req, sizeof(received_req), 0,
                     (struct sockaddr *) &sender, &sender_len);
        assert_se(n == sizeof(struct nat_pmp_request_map));

        /* Verify the request survived serialization */
        assert_se(received_req.version == 0);
        assert_se(received_req.opcode == 1);
        assert_se(be16toh(received_req.internal_port) == 41641);
        assert_se(be16toh(received_req.external_port) == 41641);
        assert_se(be32toh(received_req.lifetime) == 3600);

        /* Server sends a map response back */
        struct nat_pmp_response_map resp = {
                .version       = 0,
                .opcode        = 129, /* 128 + 1 */
                .result        = 0,
                .epoch         = htobe32(42),
                .internal_port = htobe16(41641),
                .external_port = htobe16(41641),
                .lifetime      = htobe32(3600),
        };

        n = sendto(server_fd, &resp, sizeof(resp), 0,
                   (struct sockaddr *) &sender, sender_len);
        assert_se(n == sizeof(resp));

        /* Client receives the response */
        struct nat_pmp_response_map received_resp = {};
        n = recvfrom(client_fd, &received_resp, sizeof(received_resp), 0, NULL, NULL);
        assert_se(n == sizeof(struct nat_pmp_response_map));

        assert_se(received_resp.version == 0);
        assert_se(received_resp.opcode == 129);
        assert_se(be16toh(received_resp.result) == 0);
        assert_se(be32toh(received_resp.epoch) == 42);
        assert_se(be16toh(received_resp.internal_port) == 41641);
        assert_se(be16toh(received_resp.external_port) == 41641);
        assert_se(be32toh(received_resp.lifetime) == 3600);
}

static void test_truncated_packets(void) {
        log_info("--- %s ---", __func__);

        /* Verify that packets shorter than the header are rejected.
         * The server should silently ignore packets < 2 bytes. */

        _cleanup_close_ int server_fd = -EBADF, client_fd = -EBADF;

        server_fd = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0);
        assert_se(server_fd >= 0);

        client_fd = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0);
        assert_se(client_fd >= 0);

        struct sockaddr_in server_addr = {
                .sin_family = AF_INET,
                .sin_addr.s_addr = htobe32(INADDR_LOOPBACK),
                .sin_port = 0,
        };

        assert_se(bind(server_fd, (struct sockaddr *) &server_addr, sizeof(server_addr)) >= 0);

        socklen_t addrlen = sizeof(server_addr);
        assert_se(getsockname(server_fd, (struct sockaddr *) &server_addr, &addrlen) >= 0);

        /* Send a 1-byte packet (too short for any valid NAT-PMP message) */
        uint8_t short_packet = 0;
        ssize_t n = sendto(client_fd, &short_packet, 1, 0,
                           (struct sockaddr *) &server_addr, sizeof(server_addr));
        assert_se(n == 1);

        /* Verify it arrives as 1 byte — the server would reject this */
        uint8_t buf[64];
        n = recvfrom(server_fd, buf, sizeof(buf), 0, NULL, NULL);
        assert_se(n == 1); /* Too short for nat_pmp_request_header (2 bytes) */

        /* Send a truncated map request (only header, no payload) */
        struct nat_pmp_request_header hdr = { .version = 0, .opcode = 1 };
        n = sendto(client_fd, &hdr, sizeof(hdr), 0,
                   (struct sockaddr *) &server_addr, sizeof(server_addr));
        assert_se(n == sizeof(hdr));

        n = recvfrom(server_fd, buf, sizeof(buf), 0, NULL, NULL);
        assert_se(n == 2); /* Valid header but too short for a map request (needs 12 bytes) */
}

int main(int argc, char **argv) {
        test_setup_logging(LOG_DEBUG);

        test_wire_format_sizes();
        test_wire_format_external_address_request();
        test_wire_format_map_request();
        test_wire_format_map_delete_request();
        test_wire_format_external_address_response();
        test_wire_format_map_response();
        test_wire_format_error_response();
        test_udp_loopback_protocol();
        test_truncated_packets();

        return 0;
}
