#include "mbuf.h"

#include <stdint.h>

#include <rte_build_config.h>
#include <rte_mbuf.h>
#include <rte_mbuf_core.h>
#include <rte_prefetch.h>

#include <assert.h>

#include "dpdk_api.h"
#include "mempool.h"

// Comparing two equal values is the point of this check.
// NOLINTBEGIN(misc-redundant-expression)
static_assert(
        DPDK_MBUF_HEADROOM == RTE_PKTMBUF_HEADROOM,
        "DPDK_MBUF_HEADROOM differs from the headroom of the DPDK build");
// NOLINTEND(misc-redundant-expression)

static inline struct rte_mbuf *to_rte_mbuf(dpdk_mbuf_t *m) {
        return (struct rte_mbuf *)m;
}

static inline dpdk_mbuf_t *from_rte_mbuf(struct rte_mbuf *r) {
        return (dpdk_mbuf_t *)r;
}

uint32_t dpdk_mbuf_pkt_len(dpdk_mbuf_t *m) {
        return rte_pktmbuf_pkt_len(to_rte_mbuf(m));
}

void *dpdk_mbuf_data(dpdk_mbuf_t *m) {
        return rte_pktmbuf_mtod(to_rte_mbuf(m), void *);
}

uint16_t dpdk_mbuf_data_len(dpdk_mbuf_t *m) {
        return rte_pktmbuf_data_len(to_rte_mbuf(m));
}

void dpdk_mbuf_prefetch_data(dpdk_mbuf_t *const *mbufs, uint16_t nb_mbufs) {
        for (uint16_t i = 0; i < nb_mbufs; i++) {
                struct rte_mbuf *m = to_rte_mbuf(mbufs[i]);
                const uint8_t *data = rte_pktmbuf_mtod(m, const uint8_t *);
                const uint16_t len = rte_pktmbuf_data_len(m);
                rte_prefetch0(data);
                if (len > 0) {
                        rte_prefetch0(data + len - 1);
                }
        }
}

// Prefetches the data for writing and the private area for reading. The first
// must be a prefetchw: rte_prefetch0 loses the gain (10 % at 64 bytes), and
// rte_prefetch0_write is experimental. Compilers emit prefetchw only with this
// target, and CPUs without the feature ignore the instruction. The second
// matters as much on a P-core, and was slower as a write prefetch.
__attribute__((target("prfchw"))) uint16_t dpdk_mbuf_prepare_tx(
        dpdk_mbuf_t *const *mbufs,
        const uint16_t *lens,
        uint16_t nb_mbufs,
        void **data,
        void **priv) {
        uint16_t room = 0;
        for (uint16_t i = 0; i < nb_mbufs; i++) {
                struct rte_mbuf *m = to_rte_mbuf(mbufs[i]);
                // Before the lengths are set, all the data room is tailroom.
                room = rte_pktmbuf_tailroom(m);
                data[i] = rte_pktmbuf_mtod(m, void *);
                priv[i] = rte_mbuf_to_priv(m);
                __builtin_prefetch(data[i], 1, 3);
                __builtin_prefetch(priv[i], 0, 3);
                m->data_len = lens[i];
                m->pkt_len = lens[i];
        }
        return room;
}

dpdk_mbuf_t *dpdk_mbuf_next(dpdk_mbuf_t *m) {
        if (!m) {
                return nullptr;
        }
        return from_rte_mbuf(to_rte_mbuf(m)->next);
}

dpdk_mbuf_t *
dpdk_mbuf_copy(const dpdk_mbuf_t *m, dpdk_mempool_t *pool, uint32_t length) {
        return from_rte_mbuf(rte_pktmbuf_copy(&m->m, pool->mp, 0, length));
}

void dpdk_mbuf_free(dpdk_mbuf_t *m) {
        if (!m) {
                return;
        }
        rte_pktmbuf_free(to_rte_mbuf(m));
}
