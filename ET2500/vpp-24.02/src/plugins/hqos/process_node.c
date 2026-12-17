/*
 * Copyright 2024-2027 Asterfusion Network
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
/**
 * @file
 * @brief hqos process thread
 */

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vnet/vnet.h>
#include <vppinfra/error.h>
#include <vppinfra/atomics.h>
#include <vnet/feature/feature.h>

#include <hqos/hqos.h>

STATIC_ASSERT (VLIB_FRAME_SIZE == 256,
               "HQoS scheduler burst limit matches its regression tests");

static_always_inline u32
hqos_sched_run_port (hqos_main_t *hm, u32 hqos_port_id, u32 thread_index,
                     u64 cycles, int use_out_fifo)
{
    hqos_port_fifo_t *fifo = &hm->hqos_port_fifo_vec[hqos_port_id];
    hqos_sched_port *port = hm->hqos_port_ptr_vec[hqos_port_id];
    u32 n_in, n_in_ok = 0, n_out, n_out_ok;

    n_in = hqos_fifo_dequeue_sc (fifo->in_fifo, port->n_burst_size,
                                 (void *) fifo->enqueue_pkts);
    if (n_in)
    {
        n_in_ok = hqos_sched_port_enqueue_at (port, fifo->enqueue_pkts, n_in,
                                              cycles);
        hm->hqos_port_enqueue_drop[hqos_port_id].counters[thread_index] +=
            n_in - n_in_ok;
    }

    if (port->n_pkts_queued == 0)
        return 0;

    n_out = hqos_sched_port_dequeue_at (port, fifo->dequeue_pkts,
                                        port->n_burst_size, cycles);
    if (n_out == 0)
        return 0;

    if (!use_out_fifo)
        return n_out;

    n_out_ok = hqos_fifo_enqueue_sp (fifo->out_fifo, n_out,
                                     (void *) fifo->dequeue_pkts);
    if (n_out_ok != n_out)
    {
        u32 n_drop = n_out - n_out_ok;
        hm->hqos_port_dequeue_drop[hqos_port_id].counters[thread_index] += n_drop;
        vlib_get_buffer_indices (hm->vlib_main, fifo->dequeue_pkts + n_out_ok,
                                 fifo->free_buffer_indices, n_drop);
        vlib_buffer_free (hm->vlib_main, fifo->free_buffer_indices, n_drop);
    }
    return n_out_ok;
}

#ifndef CLIB_MARCH_VARIANT

static_always_inline void
hqos_sched_thread_internal ()
{
    u32 thread_index = vlib_get_thread_index ();
    hqos_main_t *hm = &hqos_main;
    uword hqos_port_id;
    u32 pause_request;

    while (1)
    {
        pause_request =
            clib_atomic_load_acq_n (&hm->hqos_sched_thread_pause_request);
        if (PREDICT_FALSE (pause_request != 0))
        {
            do
            {
                clib_atomic_store_rel_n (
                    &hm->hqos_sched_thread_pause_ack[thread_index],
                    pause_request);
                CLIB_PAUSE ();
                pause_request = clib_atomic_load_acq_n (
                    &hm->hqos_sched_thread_pause_request);
            }
            while (pause_request != 0);
        }

        //check hqos enabled by sw_if_index
        if (clib_bitmap_is_zero(hm->hqos_enabled_by_sw_if))
            continue;

        u64 cycles = clib_cpu_time_now ();

        //foreach all hqos_port
        hqos_port_id = clib_bitmap_first_set(hm->hqos_port_bitmap);
        while(hqos_port_id != ~0)
        {
            //Check if the current hqos_port_id is attached to the current thread
            if (hm->hqos_port_sched_mapping_thread[hqos_port_id] == (~0) ||
                hm->hqos_port_sched_mapping_thread[hqos_port_id] != thread_index)
            {
                hqos_port_id = clib_bitmap_next_set(hm->hqos_port_bitmap, hqos_port_id + 1);
                continue;
            }

            (void) hqos_sched_run_port (hm, hqos_port_id, thread_index, cycles,
                                        1);

            hqos_port_id = clib_bitmap_next_set(hm->hqos_port_bitmap, hqos_port_id + 1);
        }
    }
}

static void
hqos_sched_thread_fn (void *arg)
{
    vlib_worker_thread_t *w = (vlib_worker_thread_t *) arg;
    vlib_worker_thread_init (w);

    hqos_sched_thread_internal ();
}

VLIB_REGISTER_THREAD (hqos_sched_reg, static) =
{
    .name = "hqos-sched",
    .short_name = "hqos-sched",
    .function = hqos_sched_thread_fn,
    .no_data_structure_clone = 1,
};
#endif

static uword
hqos_sched_worker_fn (vlib_main_t * vm,
                      vlib_node_runtime_t * node,
                      vlib_frame_t * f)
{
    hqos_main_t *hm = &hqos_main;
    u32 thread_index = vlib_get_thread_index ();
    u32 *port_id;

    u32 output_pkt = 0;

    //check hqos enabled by sw_if_index
    if (clib_bitmap_is_zero(hm->hqos_enabled_by_sw_if))
        return 0;

    u64 cycles = clib_cpu_time_now ();

    vec_foreach (port_id, hm->hqos_sched_worker_ports[thread_index])
    {
        u32 n_out = hqos_sched_run_port (hm, *port_id, thread_index, cycles, 0);
        if (n_out)
            hqos_postprocess_tx_burst (
                vm, node, hm->hqos_port_fifo_vec[*port_id].dequeue_pkts, n_out,
                hm->sw_if_sched_tx_node_next_index);
        output_pkt += n_out;
    }

    return output_pkt;
}

VLIB_REGISTER_NODE(hqos_sched_node) = {
    .type = VLIB_NODE_TYPE_INPUT,
    .state = VLIB_NODE_STATE_DISABLED,
    .name = "hqos-sched",
    .vector_size = sizeof(u32),
    .n_errors = HQOS_N_ERROR,
    .error_counters = hqos_error_counters,
    .function = hqos_sched_worker_fn,
    .flags = VLIB_NODE_FLAG_TRACE_SUPPORTED,
    .format_trace = format_hqos_postprocess_trace,
    .n_next_nodes = 1,
    .next_nodes = {
        [0] = "error-drop",
    },
};
