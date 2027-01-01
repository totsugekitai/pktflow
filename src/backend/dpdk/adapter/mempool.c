#include "mempool.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_mbuf_core.h>
#include <rte_mempool.h>

#include <assert.h>

#include "dpdk_api.h"
#include "mbuf.h"

// Comparing two equal values is the point of this check.
// NOLINTBEGIN(misc-redundant-expression)
static_assert(
        DPDK_MBUF_PRIV_ALIGN == RTE_MBUF_PRIV_ALIGN,
        "DPDK_MBUF_PRIV_ALIGN differs from the alignment DPDK requires");
// NOLINTEND(misc-redundant-expression)

dpdk_mempool_t *dpdk_mempool_create(
        const char *name,
        uint32_t num_mbufs,
        uint32_t cache_size,
        uint16_t priv_size,
        uint16_t data_room_size) {
        struct dpdk_mempool *pool = calloc(1, sizeof(*pool));
        if (!pool) {
                return nullptr;
        }

        pool->mp = rte_pktmbuf_pool_create(
                name, num_mbufs, cache_size, priv_size, data_room_size,
                (int)rte_socket_id());
        if (!pool->mp) {
                free(pool);
                return nullptr;
        }

        return pool;
}

static void zero_data_room(
        [[maybe_unused]] struct rte_mempool *mp,
        [[maybe_unused]] void *opaque,
        void *obj,
        [[maybe_unused]] unsigned int index) {
        struct rte_mbuf *m = obj;
        // memset_s, which the check asks for, is not in glibc.
        // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
        memset(m->buf_addr, 0, m->buf_len);
}

void dpdk_mempool_zero_data(dpdk_mempool_t *pool) {
        rte_mempool_obj_iter(pool->mp, zero_data_room, nullptr);
}

void dpdk_mempool_free(dpdk_mempool_t *pool) {
        if (!pool) {
                return;
        }
        if (pool->mp) {
                rte_mempool_free(pool->mp);
        }
        free(pool);
}

int dpdk_mempool_alloc_bulk(
        dpdk_mempool_t *pool,
        dpdk_mbuf_t **mbufs,
        unsigned int count) {
        return rte_pktmbuf_alloc_bulk(
                pool->mp, (struct rte_mbuf **)mbufs, count);
}
