/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <arpa/inet.h>
#include <netinet/in.h>

#include "alloc-util.h"
#include "errno-util.h"
#include "fd-util.h"
#include "firewall-util.h"
#include "in-addr-util.h"
#include "io-util.h"
#include "list.h"
#include "local-addresses.h"
#include "log.h"
#include "nspawn-nat-pmp.h"
#include "socket-util.h"
#include "time-util.h"

#define NAT_PMP_PORT 5351U

#define NAT_PMP_VERSION 0U

#define NAT_PMP_OPCODE_EXTERNAL_ADDRESS 0U
#define NAT_PMP_OPCODE_MAP_UDP          1U
#define NAT_PMP_OPCODE_MAP_TCP          2U

#define NAT_PMP_RESPONSE_FLAG           128U

#define NAT_PMP_RESULT_SUCCESS                  0U
#define NAT_PMP_RESULT_UNSUPPORTED_VERSION      1U
#define NAT_PMP_RESULT_NOT_AUTHORIZED           2U
#define NAT_PMP_RESULT_NETWORK_FAILURE          3U
#define NAT_PMP_RESULT_OUT_OF_RESOURCES         4U
#define NAT_PMP_RESULT_UNSUPPORTED_OPCODE       5U

#define NAT_PMP_MAX_LIFETIME_USEC       (7200U * USEC_PER_SEC)  /* RFC 6886 recommends max 2 hours */

/* Request: external address (2 bytes) */
struct nat_pmp_request_header {
        uint8_t version;
        uint8_t opcode;
} _packed_;

/* Request: map (12 bytes) */
struct nat_pmp_request_map {
        uint8_t version;
        uint8_t opcode;          /* 1=UDP, 2=TCP */
        uint16_t reserved;
        uint16_t internal_port;  /* network byte order */
        uint16_t external_port;  /* suggested, network byte order */
        uint32_t lifetime;       /* seconds, network byte order */
} _packed_;

/* Response: external address (12 bytes) */
struct nat_pmp_response_external {
        uint8_t version;
        uint8_t opcode;          /* 128 */
        uint16_t result;         /* network byte order */
        uint32_t epoch;          /* seconds since start, network byte order */
        uint32_t external_ip;    /* network byte order */
} _packed_;

/* Response: map (16 bytes) */
struct nat_pmp_response_map {
        uint8_t version;
        uint8_t opcode;          /* 129=UDP, 130=TCP */
        uint16_t result;         /* network byte order */
        uint32_t epoch;          /* seconds since start, network byte order */
        uint16_t internal_port;  /* network byte order */
        uint16_t external_port;  /* network byte order */
        uint32_t lifetime;       /* seconds, network byte order */
} _packed_;

typedef struct NatPmpMapping NatPmpMapping;
struct NatPmpMapping {
        int protocol;              /* IPPROTO_TCP or IPPROTO_UDP */
        uint16_t external_port;
        uint16_t internal_port;
        usec_t expiry;             /* CLOCK_BOOTTIME absolute */
        LIST_FIELDS(NatPmpMapping, mappings);
};

struct NatPmpServer {
        sd_event *event;
        sd_netlink *nfnl;
        int fd;
        sd_event_source *io_source;
        sd_event_source *timer_source;
        usec_t epoch;
        union in_addr_union container_address4;
        char *veth_name;
        LIST_HEAD(NatPmpMapping, mappings);
};

static uint32_t nat_pmp_epoch(NatPmpServer *s) {
        usec_t elapsed;

        assert(s);

        elapsed = usec_sub_unsigned(now(CLOCK_BOOTTIME), s->epoch);
        return (uint32_t) (elapsed / USEC_PER_SEC);
}

static NatPmpMapping *find_mapping(NatPmpServer *s, int protocol, uint16_t internal_port) {
        assert(s);

        LIST_FOREACH(mappings, m, s->mappings)
                if (m->protocol == protocol && m->internal_port == internal_port)
                        return m;

        return NULL;
}

static bool external_port_in_use(NatPmpServer *s, int protocol, uint16_t external_port, uint16_t internal_port) {
        assert(s);

        LIST_FOREACH(mappings, m, s->mappings)
                if (m->protocol == protocol && m->external_port == external_port && m->internal_port != internal_port)
                        return true;

        return false;
}

static uint16_t pick_external_port(NatPmpServer *s, int protocol, uint16_t suggested, uint16_t internal_port) {
        assert(s);

        /* If the suggested port is available, use it */
        if (suggested > 0 && !external_port_in_use(s, protocol, suggested, internal_port))
                return suggested;

        /* Try the internal port first */
        if (internal_port > 0 && !external_port_in_use(s, protocol, internal_port, internal_port))
                return internal_port;

        /* Scan for an available port starting from 1024 */
        for (uint16_t p = 1024; p > 0; p++)
                if (!external_port_in_use(s, protocol, p, internal_port))
                        return p;

        return 0; /* No port available */
}

static int rearm_timer(NatPmpServer *s) {
        usec_t next_expiry = USEC_INFINITY;

        assert(s);

        LIST_FOREACH(mappings, m, s->mappings)
                next_expiry = MIN(next_expiry, m->expiry);

        if (next_expiry == USEC_INFINITY) {
                /* No mappings, disable timer */
                if (s->timer_source)
                        (void) sd_event_source_set_enabled(s->timer_source, SD_EVENT_OFF);
                return 0;
        }

        if (s->timer_source) {
                int r = sd_event_source_set_time(s->timer_source, next_expiry);
                if (r < 0)
                        return r;
                return sd_event_source_set_enabled(s->timer_source, SD_EVENT_ONESHOT);
        }

        return 0;
}

static int remove_mapping(NatPmpServer *s, NatPmpMapping *m) {
        int r;

        assert(s);
        assert(m);

        if (in_addr_is_set(AF_INET, &s->container_address4)) {
                r = fw_nftables_add_local_dnat(
                                s->nfnl,
                                /* add= */ false,
                                AF_INET,
                                m->protocol,
                                m->external_port,
                                &s->container_address4,
                                m->internal_port,
                                /* previous_remote= */ NULL);
                if (r < 0)
                        log_warning_errno(r, "NAT-PMP: Failed to remove DNAT rule for port %u: %m", m->external_port);
        }

        LIST_REMOVE(mappings, s->mappings, m);
        free(m);

        return 0;
}

static int on_mapping_expiry(sd_event_source *source, usec_t usec, void *userdata) {
        NatPmpServer *s = ASSERT_PTR(userdata);
        usec_t current = now(CLOCK_BOOTTIME);

        LIST_FOREACH(mappings, m, s->mappings)
                if (m->expiry <= current) {
                        log_debug("NAT-PMP: Mapping %s port %u -> %u expired.",
                                  m->protocol == IPPROTO_UDP ? "UDP" : "TCP",
                                  m->external_port, m->internal_port);
                        remove_mapping(s, m);
                        /* LIST_FOREACH is not safe for removal, restart */
                        return on_mapping_expiry(source, usec, userdata);
                }

        (void) rearm_timer(s);
        return 0;
}

static int send_error_response(NatPmpServer *s, const struct sockaddr_in *dest, uint8_t opcode, uint16_t result) {
        /* Use map response format (largest) for error responses */
        struct nat_pmp_response_map resp = {
                .version = NAT_PMP_VERSION,
                .opcode  = NAT_PMP_RESPONSE_FLAG + opcode,
                .result  = htobe16(result),
                .epoch   = htobe32(nat_pmp_epoch(s)),
        };

        if (sendto(s->fd, &resp, sizeof(resp), 0, (const struct sockaddr *) dest, sizeof(*dest)) < 0)
                return log_debug_errno(errno, "NAT-PMP: Failed to send error response: %m");

        return 0;
}

static int handle_external_address_request(NatPmpServer *s, const struct sockaddr_in *sender) {
        _cleanup_free_ struct local_address *addresses = NULL;
        int n;

        assert(s);
        assert(sender);

        n = local_addresses(NULL, 0, AF_INET, &addresses);
        if (n < 0)
                return log_warning_errno(n, "NAT-PMP: Failed to enumerate local addresses: %m");

        struct nat_pmp_response_external resp = {
                .version = NAT_PMP_VERSION,
                .opcode  = NAT_PMP_RESPONSE_FLAG + NAT_PMP_OPCODE_EXTERNAL_ADDRESS,
                .result  = 0,
                .epoch   = htobe32(nat_pmp_epoch(s)),
        };

        /* Find first address with global scope (not link-local) */
        for (int i = 0; i < n; i++)
                if (addresses[i].scope < RT_SCOPE_LINK) {
                        resp.external_ip = addresses[i].address.in.s_addr;
                        break;
                }

        if (resp.external_ip == 0)
                log_debug("NAT-PMP: No suitable external address found, returning 0.0.0.0");

        if (sendto(s->fd, &resp, sizeof(resp), 0, (const struct sockaddr *) sender, sizeof(*sender)) < 0)
                return log_debug_errno(errno, "NAT-PMP: Failed to send external address response: %m");

        return 0;
}

static int handle_map_request(
                NatPmpServer *s,
                const struct sockaddr_in *sender,
                const struct nat_pmp_request_map *req) {

        assert(s);
        assert(sender);
        assert(req);

        int protocol = req->opcode == NAT_PMP_OPCODE_MAP_UDP ? IPPROTO_UDP : IPPROTO_TCP;
        uint16_t internal_port = be16toh(req->internal_port);
        uint16_t suggested_external = be16toh(req->external_port);
        uint32_t lifetime_sec = be32toh(req->lifetime);

        if (internal_port == 0)
                return send_error_response(s, sender, req->opcode, NAT_PMP_RESULT_NOT_AUTHORIZED);

        /* Check for delete request */
        if (lifetime_sec == 0) {
                NatPmpMapping *m = find_mapping(s, protocol, internal_port);
                if (m) {
                        log_debug("NAT-PMP: Removing mapping %s port %u -> %u.",
                                  protocol == IPPROTO_UDP ? "UDP" : "TCP",
                                  m->external_port, internal_port);
                        uint16_t old_external = m->external_port;
                        remove_mapping(s, m);
                        (void) rearm_timer(s);

                        struct nat_pmp_response_map resp = {
                                .version       = NAT_PMP_VERSION,
                                .opcode        = NAT_PMP_RESPONSE_FLAG + req->opcode,
                                .result        = 0,
                                .epoch         = htobe32(nat_pmp_epoch(s)),
                                .internal_port = htobe16(internal_port),
                                .external_port = htobe16(old_external),
                                .lifetime      = 0,
                        };

                        if (sendto(s->fd, &resp, sizeof(resp), 0, (const struct sockaddr *) sender, sizeof(*sender)) < 0)
                                return log_debug_errno(errno, "NAT-PMP: Failed to send delete response: %m");
                }
                return 0;
        }

        /* Cap lifetime */
        usec_t lifetime_usec = MIN((usec_t) lifetime_sec * USEC_PER_SEC, NAT_PMP_MAX_LIFETIME_USEC);

        /* Find existing mapping or create new one */
        NatPmpMapping *m = find_mapping(s, protocol, internal_port);
        uint16_t external_port;

        if (m) {
                /* Refresh existing mapping */
                external_port = m->external_port;
                m->expiry = usec_add(now(CLOCK_BOOTTIME), lifetime_usec);
        } else {
                /* Pick an external port */
                external_port = pick_external_port(s, protocol, suggested_external, internal_port);
                if (external_port == 0)
                        return send_error_response(s, sender, req->opcode, NAT_PMP_RESULT_OUT_OF_RESOURCES);

                /* Need a valid container address to create the DNAT rule */
                if (!in_addr_is_set(AF_INET, &s->container_address4))
                        return send_error_response(s, sender, req->opcode, NAT_PMP_RESULT_NETWORK_FAILURE);

                int r = fw_nftables_add_local_dnat(
                                s->nfnl,
                                /* add= */ true,
                                AF_INET,
                                protocol,
                                external_port,
                                &s->container_address4,
                                internal_port,
                                /* previous_remote= */ NULL);
                if (r < 0) {
                        log_warning_errno(r, "NAT-PMP: Failed to add DNAT rule for %s port %u -> %u: %m",
                                          protocol == IPPROTO_UDP ? "UDP" : "TCP",
                                          external_port, internal_port);
                        return send_error_response(s, sender, req->opcode, NAT_PMP_RESULT_NETWORK_FAILURE);
                }

                m = new(NatPmpMapping, 1);
                if (!m)
                        return log_oom();

                *m = (NatPmpMapping) {
                        .protocol      = protocol,
                        .external_port = external_port,
                        .internal_port = internal_port,
                        .expiry        = usec_add(now(CLOCK_BOOTTIME), lifetime_usec),
                };
                LIST_PREPEND(mappings, s->mappings, m);

                log_info("NAT-PMP: Added mapping %s port %u -> %u (lifetime %us).",
                         protocol == IPPROTO_UDP ? "UDP" : "TCP",
                         external_port, internal_port, (unsigned) (lifetime_usec / USEC_PER_SEC));
        }

        (void) rearm_timer(s);

        struct nat_pmp_response_map resp = {
                .version       = NAT_PMP_VERSION,
                .opcode        = NAT_PMP_RESPONSE_FLAG + req->opcode,
                .result        = 0,
                .epoch         = htobe32(nat_pmp_epoch(s)),
                .internal_port = htobe16(internal_port),
                .external_port = htobe16(external_port),
                .lifetime      = htobe32((uint32_t) (lifetime_usec / USEC_PER_SEC)),
        };

        if (sendto(s->fd, &resp, sizeof(resp), 0, (const struct sockaddr *) sender, sizeof(*sender)) < 0)
                return log_debug_errno(errno, "NAT-PMP: Failed to send map response: %m");

        return 0;
}

static int on_nat_pmp_packet(sd_event_source *source, int fd, uint32_t revents, void *userdata) {
        NatPmpServer *s = ASSERT_PTR(userdata);
        union {
                struct nat_pmp_request_header header;
                struct nat_pmp_request_map map;
        } buf;
        struct sockaddr_in sender = {};
        socklen_t sender_len = sizeof(sender);
        ssize_t n;

        assert(fd == s->fd);

        n = recvfrom(fd, &buf, sizeof(buf), 0, (struct sockaddr *) &sender, &sender_len);
        if (n < 0) {
                if (ERRNO_IS_TRANSIENT(errno))
                        return 0;
                return log_warning_errno(errno, "NAT-PMP: Failed to receive packet: %m");
        }

        if ((size_t) n < sizeof(struct nat_pmp_request_header))
                return 0; /* Too short, ignore */

        /* Security: only accept from known container address */
        if (in_addr_is_set(AF_INET, &s->container_address4) &&
            sender.sin_addr.s_addr != s->container_address4.in.s_addr) {
                log_debug("NAT-PMP: Ignoring packet from unknown source address.");
                return 0;
        }

        if (buf.header.version != NAT_PMP_VERSION)
                return send_error_response(s, &sender, buf.header.opcode, NAT_PMP_RESULT_UNSUPPORTED_VERSION);

        switch (buf.header.opcode) {

        case NAT_PMP_OPCODE_EXTERNAL_ADDRESS:
                return handle_external_address_request(s, &sender);

        case NAT_PMP_OPCODE_MAP_UDP:
        case NAT_PMP_OPCODE_MAP_TCP:
                if ((size_t) n < sizeof(struct nat_pmp_request_map))
                        return 0; /* Truncated, ignore */
                return handle_map_request(s, &sender, &buf.map);

        default:
                return send_error_response(s, &sender, buf.header.opcode, NAT_PMP_RESULT_UNSUPPORTED_OPCODE);
        }
}

int nat_pmp_server_new(
                sd_event *event,
                sd_netlink *nfnl,
                const char *veth_name,
                NatPmpServer **ret) {

        _cleanup_(nat_pmp_server_freep) NatPmpServer *s = NULL;
        _cleanup_close_ int fd = -EBADF;
        int r;

        assert(event);
        assert(nfnl);
        assert(veth_name);
        assert(ret);

        fd = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK, 0);
        if (fd < 0)
                return log_error_errno(errno, "NAT-PMP: Failed to create UDP socket: %m");

        r = socket_bind_to_ifname(fd, veth_name);
        if (r < 0)
                return log_error_errno(r, "NAT-PMP: Failed to bind socket to %s: %m", veth_name);

        struct sockaddr_in bind_addr = {
                .sin_family = AF_INET,
                .sin_port   = htobe16(NAT_PMP_PORT),
        };

        r = RET_NERRNO(bind(fd, (const struct sockaddr *) &bind_addr, sizeof(bind_addr)));
        if (r < 0)
                return log_error_errno(r, "NAT-PMP: Failed to bind to port %u on %s: %m", NAT_PMP_PORT, veth_name);

        s = new(NatPmpServer, 1);
        if (!s)
                return log_oom();

        *s = (NatPmpServer) {
                .event = sd_event_ref(event),
                .nfnl  = nfnl, /* borrowed reference */
                .fd    = TAKE_FD(fd),
                .epoch = now(CLOCK_BOOTTIME),
        };

        LIST_HEAD_INIT(s->mappings);

        s->veth_name = strdup(veth_name);
        if (!s->veth_name)
                return log_oom();

        r = sd_event_add_io(event, &s->io_source, s->fd, EPOLLIN, on_nat_pmp_packet, s);
        if (r < 0)
                return log_error_errno(r, "NAT-PMP: Failed to register event source: %m");

        (void) sd_event_source_set_description(s->io_source, "nat-pmp-udp");

        r = sd_event_add_time(event, &s->timer_source, CLOCK_BOOTTIME, USEC_INFINITY, 0, on_mapping_expiry, s);
        if (r < 0)
                return log_error_errno(r, "NAT-PMP: Failed to create expiry timer: %m");

        (void) sd_event_source_set_description(s->timer_source, "nat-pmp-expiry");
        (void) sd_event_source_set_enabled(s->timer_source, SD_EVENT_OFF);

        log_info("NAT-PMP: Listening on %s port %u.", veth_name, NAT_PMP_PORT);

        *ret = TAKE_PTR(s);
        return 0;
}

NatPmpServer *nat_pmp_server_free(NatPmpServer *s) {
        if (!s)
                return NULL;

        nat_pmp_server_flush(s);

        sd_event_source_disable_unref(s->io_source);
        sd_event_source_disable_unref(s->timer_source);
        sd_event_unref(s->event);
        safe_close(s->fd);
        free(s->veth_name);

        return mfree(s);
}

void nat_pmp_server_flush(NatPmpServer *s) {
        if (!s)
                return;

        while (s->mappings)
                remove_mapping(s, s->mappings);
}

int nat_pmp_server_update_container_address(NatPmpServer *s, int af, const union in_addr_union *address) {
        int r;

        assert(s);

        /* Only handle IPv4 — NAT-PMP is IPv4 only */
        if (af != AF_INET)
                return 0;

        union in_addr_union old = s->container_address4;

        if (!address || !in_addr_is_set(af, address)) {
                /* Container lost its address, flush all rules but keep mapping state so they can be
                 * re-established when a new address arrives */
                if (in_addr_is_set(AF_INET, &old))
                        LIST_FOREACH(mappings, m, s->mappings) {
                                r = fw_nftables_add_local_dnat(
                                                s->nfnl,
                                                /* add= */ false,
                                                AF_INET,
                                                m->protocol,
                                                m->external_port,
                                                &old,
                                                m->internal_port,
                                                /* previous_remote= */ NULL);
                                if (r < 0)
                                        log_warning_errno(r, "NAT-PMP: Failed to remove DNAT rule: %m");
                        }

                s->container_address4 = IN_ADDR_NULL;
                return 0;
        }

        if (in_addr_equal(AF_INET, &old, address))
                return 0; /* No change */

        s->container_address4 = *address;

        log_debug("NAT-PMP: Container address changed to %s, updating %s mappings.",
                  IN_ADDR_TO_STRING(AF_INET, address),
                  s->mappings ? "active" : "no");

        LIST_FOREACH(mappings, m, s->mappings) {
                r = fw_nftables_add_local_dnat(
                                s->nfnl,
                                /* add= */ true,
                                AF_INET,
                                m->protocol,
                                m->external_port,
                                address,
                                m->internal_port,
                                in_addr_is_set(AF_INET, &old) ? &old : NULL);
                if (r < 0)
                        log_warning_errno(r, "NAT-PMP: Failed to update DNAT rule for port %u: %m",
                                          m->external_port);
        }

        return 0;
}
