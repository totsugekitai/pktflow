#ifndef PKTFLOW_DPDK_API_H
#define PKTFLOW_DPDK_API_H

#include <stdint.h>
#include <sys/types.h>

typedef int (*dpdk_lcore_fn_t)(void *);
typedef struct dpdk_mempool dpdk_mempool_t;
typedef struct dpdk_port dpdk_port_t;
typedef struct dpdk_runtime dpdk_runtime_t;
typedef struct dpdk_rx_queue dpdk_rx_queue_t;
typedef struct dpdk_tx_queue dpdk_tx_queue_t;
typedef struct dpdk_mbuf dpdk_mbuf_t;
typedef struct dpdk_pcapng dpdk_pcapng_t;

// Hardware-level counters of one port, cumulative since port start.
// Unlike the opaque handles above, the layout is public so that callers
// can read the fields directly.
typedef struct dpdk_port_stats {
        uint64_t rx_packets;
        uint64_t tx_packets;
        uint64_t rx_bytes;
        uint64_t tx_bytes;
        // Frames dropped by the NIC because the rx queues were full.
        uint64_t rx_missed;
        uint64_t rx_errors;
        uint64_t tx_errors;
        // Rx failures caused by mbuf allocation (mempool exhausted).
        uint64_t rx_nombuf;
} dpdk_port_stats_t;

// DPDK lcore
unsigned int dpdk_lcore_main_id(void);
// RTE_MAX_LCORE: lcore ids must be below this. Callable before EAL init.
unsigned int dpdk_lcore_max(void);
int dpdk_lcore_launch(unsigned int lcore_id, dpdk_lcore_fn_t fn, void *arg);
int dpdk_lcore_wait(unsigned int lcore_id);

// Mempool
// The size of a private area must be a multiple of this
// (RTE_MBUF_PRIV_ALIGN).
#define DPDK_MBUF_PRIV_ALIGN 8
// priv_size is that of the private area of each mbuf, which is zeroed.
dpdk_mempool_t *dpdk_mempool_create(
        const char *name,
        const uint32_t num_mbufs,
        const uint32_t cache_size,
        const uint16_t priv_size,
        const uint16_t data_room_size);
// Zeros the data room of every mbuf of a pool none of whose mbufs is in use.
void dpdk_mempool_zero_data(dpdk_mempool_t *pool);
void dpdk_mempool_free(dpdk_mempool_t *pool);
int dpdk_mempool_alloc_bulk(
        dpdk_mempool_t *pool,
        dpdk_mbuf_t **mbufs,
        unsigned int count);

// Port
// dpdk_port_t *dpdk_port_create_by_name(const char *name);
dpdk_port_t *dpdk_port_attach(const char *devargs);
int dpdk_port_detach(dpdk_port_t *p);
void dpdk_port_destroy(dpdk_port_t *p);
uint16_t dpdk_port_get_id(const dpdk_port_t *p);
int dpdk_port_configure(
        dpdk_port_t *p,
        const uint16_t nb_rxq,
        const uint16_t nb_txq,
        const uint16_t mtu);
int dpdk_port_start(dpdk_port_t *p);
int dpdk_port_stop(dpdk_port_t *p);
// The MTU of the device. Setting it needs a configured device.
int dpdk_port_get_mtu(const dpdk_port_t *p, uint16_t *mtu);
int dpdk_port_set_mtu(dpdk_port_t *p, uint16_t mtu);
// Reads the link status without waiting for negotiation; *link_up is
// set to 1 when the link is up, 0 otherwise. *link_speed is the speed in
// Mbit/s as the driver reports it, RTE_ETH_SPEED_NUM_* included. Takes the
// port id instead of the handle, so that it can be called without access to
// the handle. Returns -ENODEV if there is no port with that id.
int dpdk_port_get_link(uint16_t port_id, int *link_up, uint32_t *link_speed);
// Forces the link administratively up or down (up != 0 means up).
// Not every PHY/driver supports this; unsupported returns a negative
// DPDK errno.
int dpdk_port_set_link(dpdk_port_t *p, int up);
int dpdk_port_wait_linkup(dpdk_port_t *p);
int dpdk_port_get_stats(const dpdk_port_t *p, dpdk_port_stats_t *stats);

// Runtime
dpdk_runtime_t *dpdk_runtime_create(int argc, char **argv);
void dpdk_runtime_destroy(dpdk_runtime_t *rt);
// The per-lcore rte_errno left by the last failed DPDK call.
int dpdk_rte_errno(void);

// Rx Queue
dpdk_rx_queue_t *dpdk_rx_queue_create(
        const uint16_t port_id,
        const uint16_t queue_id);
int dpdk_rx_queue_setup(
        dpdk_rx_queue_t *q,
        dpdk_mempool_t *pool,
        const uint16_t nb_rx_desc);
void dpdk_rx_queue_destroy(dpdk_rx_queue_t *q);
uint16_t dpdk_rx_queue_burst(
        dpdk_rx_queue_t *q,
        dpdk_mbuf_t **pkts,
        const uint16_t nb_pkts);

// Tx Queue
dpdk_tx_queue_t *dpdk_tx_queue_create(
        const uint16_t port_id,
        const uint16_t queue_id);
int dpdk_tx_queue_setup(dpdk_tx_queue_t *q, const uint16_t nb_tx_desc);
void dpdk_tx_queue_destroy(dpdk_tx_queue_t *q);
uint16_t dpdk_tx_queue_burst(
        dpdk_tx_queue_t *q,
        dpdk_mbuf_t **pkts,
        const uint16_t nb_pkts);

// DPDK mbuf
// Room reserved in front of the data of a new mbuf (RTE_PKTMBUF_HEADROOM).
#define DPDK_MBUF_HEADROOM 128
// The length of the whole frame, all segments of it.
uint32_t dpdk_mbuf_pkt_len(dpdk_mbuf_t *m);
void *dpdk_mbuf_data(dpdk_mbuf_t *m);
uint16_t dpdk_mbuf_data_len(dpdk_mbuf_t *m);
// Prefetches the first and the last data byte of each of the mbufs.
void dpdk_mbuf_prefetch_data(dpdk_mbuf_t *const *mbufs, uint16_t nb_mbufs);
// Prepares mbufs for Tx, all of one pool and just allocated: sets the data and
// packet length of mbufs[i] to lens[i], gives its data pointer in data[i] and
// its private area in priv[i], and prefetches the first line of the data for
// writing and the private area for reading. Returns the room for data, the
// same for all. The lengths are not checked against it: the caller must not
// send a burst with a longer one.
uint16_t dpdk_mbuf_prepare_tx(
        dpdk_mbuf_t *const *mbufs,
        const uint16_t *lens,
        uint16_t nb_mbufs,
        void **data,
        void **priv);
void dpdk_mbuf_free(dpdk_mbuf_t *m);
// A copy, in an mbuf of pool, of at most length bytes from the start of the
// frame. NULL if the pool is exhausted.
dpdk_mbuf_t *
dpdk_mbuf_copy(const dpdk_mbuf_t *m, dpdk_mempool_t *pool, uint32_t length);

// TSC
uint64_t dpdk_rdtsc(void);
uint64_t dpdk_tsc_get_hz(void);

// pcapng capture
dpdk_pcapng_t *dpdk_pcapng_fdopen(int fd, const char *appname);
void dpdk_pcapng_close(dpdk_pcapng_t *p);
int dpdk_pcapng_add_interface(dpdk_pcapng_t *p, uint16_t port_id);
uint32_t dpdk_pcapng_mbuf_size(uint32_t length);
dpdk_mbuf_t *dpdk_pcapng_copy_rx(
        uint16_t port_id,
        uint16_t queue_id,
        const dpdk_mbuf_t *m,
        dpdk_mempool_t *pool,
        uint32_t snaplen);
ssize_t dpdk_pcapng_write_packets(
        dpdk_pcapng_t *p,
        dpdk_mbuf_t **pkts,
        uint16_t nb_pkts);
ssize_t dpdk_pcapng_write_stats(
        dpdk_pcapng_t *p,
        uint16_t port_id,
        uint64_t ifrecv,
        uint64_t ifdrop);

#endif
