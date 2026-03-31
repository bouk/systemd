/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "sd-event.h"
#include "sd-netlink.h"

#include "in-addr-util.h"

typedef struct NatPmpServer NatPmpServer;

int nat_pmp_server_new(
                sd_event *event,
                sd_netlink *nfnl,
                const char *veth_name,
                NatPmpServer **ret);

NatPmpServer *nat_pmp_server_free(NatPmpServer *s);

static inline void nat_pmp_server_freep(NatPmpServer **p) {
        if (*p)
                *p = nat_pmp_server_free(*p);
}

/* Called when container IP changes */
int nat_pmp_server_update_container_address(NatPmpServer *s, int af, const union in_addr_union *address);

/* Flush all dynamic mappings */
void nat_pmp_server_flush(NatPmpServer *s);
