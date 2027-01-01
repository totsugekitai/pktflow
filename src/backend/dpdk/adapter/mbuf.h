#ifndef PKTFLOW_MBUF_H
#define PKTFLOW_MBUF_H

#include <stdint.h>

#include <rte_mbuf_core.h>

// mempool.h includes this header, so its type is only declared here.
typedef struct dpdk_mempool dpdk_mempool_t;

typedef struct dpdk_mbuf {
        struct rte_mbuf m;
} dpdk_mbuf_t;

uint32_t dpdk_mbuf_pkt_len(dpdk_mbuf_t *m);
void *dpdk_mbuf_data(dpdk_mbuf_t *m);
uint16_t dpdk_mbuf_data_len(dpdk_mbuf_t *m);
void dpdk_mbuf_prefetch_data(dpdk_mbuf_t *const *mbufs, uint16_t nb_mbufs);
uint16_t dpdk_mbuf_prepare_tx(
        dpdk_mbuf_t *const *mbufs,
        const uint16_t *lens,
        uint16_t nb_mbufs,
        void **data,
        void **priv);
dpdk_mbuf_t *dpdk_mbuf_next(dpdk_mbuf_t *m);
void dpdk_mbuf_free(dpdk_mbuf_t *m);
dpdk_mbuf_t *
dpdk_mbuf_copy(const dpdk_mbuf_t *m, dpdk_mempool_t *pool, uint32_t length);

#endif
