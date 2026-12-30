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

#include <vnet/vnet.h>
#include <vnet/interface.h>
#include <vnet/plugin/plugin.h>
#include <vpp/app/version.h>
#include <vlib/threads.h>
#include <vppinfra/atomics.h>
#include <vppinfra/lock.h>
#include <vppinfra/time.h>

#include <hqos/hqos.h>

hqos_main_t hqos_main;

static void
hqos_worker_port_list_del (u32 *ports, u32 hqos_port_id)
{
    u32 i;

    vec_foreach_index (i, ports)
        if (ports[i] == hqos_port_id)
        {
            vec_del1 (ports, i);
            return;
        }
    ASSERT (0);
}

static void
hqos_attach_sched_core (hqos_main_t *hm, u32 hqos_port_id)
{
    vlib_global_main_t *vgm = vlib_get_global_main ();
    u32 thread_worker_index;

    if (hm->hqos_sched_thread_num != 0)
    {
        thread_worker_index = hm->hqos_sched_thread_first +
                              hqos_port_id % hm->hqos_sched_thread_num;
        hm->hqos_port_sched_mapping_thread[hqos_port_id] = thread_worker_index;
        hm->hqos_thread_worker_refcnt[thread_worker_index]++;
    }

    thread_worker_index = hm->hqos_sched_worker_first +
                          hqos_port_id % hm->hqos_sched_worker_num;
    hm->hqos_port_sched_mapping_worker[hqos_port_id] = thread_worker_index;
    vec_add1 (hm->hqos_sched_worker_ports[thread_worker_index], hqos_port_id);
    vec_add1 (hm->hqos_postprocess_worker_ports[thread_worker_index],
              hqos_port_id);
    hm->hqos_thread_worker_refcnt[thread_worker_index]++;
    if (hm->hqos_thread_worker_refcnt[thread_worker_index] == 1)
    {
        if (hm->hqos_sched_thread_num == 0 &&
            VLIB_NODE_STATE_POLLING !=
                vlib_node_get_state (vgm->vlib_mains[thread_worker_index],
                                     hqos_sched_node.index))
            vlib_node_set_state (vgm->vlib_mains[thread_worker_index],
                                 hqos_sched_node.index, VLIB_NODE_STATE_POLLING);

        if (hm->hqos_sched_thread_num != 0 &&
            VLIB_NODE_STATE_POLLING !=
                vlib_node_get_state (vgm->vlib_mains[thread_worker_index],
                                     hqos_postprocess_node.index))
            vlib_node_set_state (vgm->vlib_mains[thread_worker_index],
                                 hqos_postprocess_node.index,
                                 VLIB_NODE_STATE_POLLING);
    }
}

static void
hqos_detach_sched_worker (hqos_main_t *hm, u32 hqos_port_id)
{
    vlib_global_main_t *vgm = vlib_get_global_main ();
    u32 thread_worker_index =
        hm->hqos_port_sched_mapping_worker[hqos_port_id];

    hqos_worker_port_list_del (hm->hqos_sched_worker_ports[thread_worker_index],
                               hqos_port_id);
    hqos_worker_port_list_del (
        hm->hqos_postprocess_worker_ports[thread_worker_index], hqos_port_id);
    hm->hqos_port_sched_mapping_worker[hqos_port_id] = ~0;
    hm->hqos_thread_worker_refcnt[thread_worker_index]--;

    if (hm->hqos_thread_worker_refcnt[thread_worker_index] == 0)
    {
        if (hm->hqos_sched_thread_num == 0 &&
            VLIB_NODE_STATE_POLLING ==
                vlib_node_get_state (vgm->vlib_mains[thread_worker_index],
                                     hqos_sched_node.index))
            vlib_node_set_state (vgm->vlib_mains[thread_worker_index],
                                 hqos_sched_node.index, VLIB_NODE_STATE_DISABLED);

        if (hm->hqos_sched_thread_num != 0 &&
            VLIB_NODE_STATE_POLLING ==
                vlib_node_get_state (vgm->vlib_mains[thread_worker_index],
                                     hqos_postprocess_node.index))
            vlib_node_set_state (vgm->vlib_mains[thread_worker_index],
                                 hqos_postprocess_node.index,
                                 VLIB_NODE_STATE_DISABLED);
    }
}

static void
hqos_detach_sched_thread (hqos_main_t *hm, u32 hqos_port_id)
{
    u32 thread_worker_index;

    if (hm->hqos_sched_thread_num != 0)
    {
        thread_worker_index = hm->hqos_port_sched_mapping_thread[hqos_port_id];
        hm->hqos_thread_worker_refcnt[thread_worker_index]--;
        hm->hqos_port_sched_mapping_thread[hqos_port_id] = ~0;
    }
}

static int
hqos_sched_thread_pause (hqos_main_t *hm)
{
    u32 generation, thread_index;
    f64 deadline;

    if (hm->hqos_sched_thread_num == 0)
        return 0;

    generation = hm->hqos_sched_thread_pause_generation + 1;
    if (generation == 0)
        generation = 1;
    hm->hqos_sched_thread_pause_generation = generation;
    clib_atomic_store_rel_n (&hm->hqos_sched_thread_pause_request, generation);

    deadline = unix_time_now () + 1.0;
    for (thread_index = hm->hqos_sched_thread_first;
         thread_index < hm->hqos_sched_thread_first + hm->hqos_sched_thread_num;
         thread_index++)
    {
        while (clib_atomic_load_acq_n (
                   &hm->hqos_sched_thread_pause_ack[thread_index]) != generation)
        {
            if (PREDICT_FALSE (unix_time_now () >= deadline))
            {
                clib_atomic_store_rel_n (&hm->hqos_sched_thread_pause_request, 0);
                clib_warning ("HQoS private scheduler pause timed out");
                return VNET_API_ERROR_UNSPECIFIED;
            }
            CLIB_PAUSE ();
        }
    }

    return 0;
}

static void
hqos_sched_thread_resume (hqos_main_t *hm)
{
    if (hm->hqos_sched_thread_num != 0)
        clib_atomic_store_rel_n (&hm->hqos_sched_thread_pause_request, 0);
}

static int
hqos_port_fifo_init(hqos_port_fifo_t *hqos_port_fifo, u32 fifo_size,
                    u32 burst_size)
{
    size_t bytes;

    hqos_port_fifo->in_fifo = hqos_fifo_alloc(fifo_size, sizeof(void *));
    hqos_port_fifo->out_fifo = hqos_fifo_alloc(fifo_size, sizeof(void *));

    if (!hqos_port_fifo->in_fifo || !hqos_port_fifo->out_fifo)
        goto free;

    bytes = burst_size * (2 * sizeof(vlib_buffer_t *) + sizeof(u32));
    hqos_port_fifo->scratch = clib_mem_alloc_aligned(bytes, CLIB_CACHE_LINE_BYTES);
    if (hqos_port_fifo->scratch == NULL)
        goto free;

    hqos_port_fifo->enqueue_pkts = hqos_port_fifo->scratch;
    hqos_port_fifo->dequeue_pkts = hqos_port_fifo->enqueue_pkts + burst_size;
    hqos_port_fifo->free_buffer_indices =
        (u32 *) (hqos_port_fifo->dequeue_pkts + burst_size);
    return 0;

free:
    if (hqos_port_fifo->in_fifo)
    {
        hqos_fifo_free(hqos_port_fifo->in_fifo);
        hqos_port_fifo->in_fifo = NULL;
    }
    if (hqos_port_fifo->out_fifo)
    {
        hqos_fifo_free(hqos_port_fifo->out_fifo);
        hqos_port_fifo->out_fifo = NULL;
    }
    if (hqos_port_fifo->scratch)
    {
        clib_mem_free(hqos_port_fifo->scratch);
        hqos_port_fifo->scratch = NULL;
    }
    return -1;
}

static int
hqos_fifo_drain (hqos_fifo_t *fifo)
{
    vlib_main_t *vm = vlib_get_main ();
    vlib_buffer_t **pkts = vec_new (vlib_buffer_t *, VLIB_FRAME_SIZE);
    u32 *free_buffer_indices = vec_new (u32, VLIB_FRAME_SIZE);
    u32 fifo_count;
    int rv = 0;

    while ((fifo_count = hqos_fifo_count (fifo)) != 0)
    {
        u32 request_count = clib_min (fifo_count, VLIB_FRAME_SIZE);
        u32 dequeue_count =
            hqos_fifo_dequeue_sc (fifo, request_count, (void *) pkts);

        if (PREDICT_FALSE (dequeue_count == 0))
        {
            clib_warning ("HQoS FIFO dequeue made no progress with %u entries",
                          fifo_count);
            rv = -1;
            break;
        }

        vlib_get_buffer_indices (vm, pkts, free_buffer_indices, dequeue_count);
        vlib_buffer_free (vm, free_buffer_indices, dequeue_count);
    }

    vec_free (pkts);
    vec_free (free_buffer_indices);
    return rv;
}

static int
hqos_port_fifo_deinit (hqos_port_fifo_t *hqos_port_fifo)
{
    if (hqos_port_fifo->in_fifo && hqos_fifo_drain (hqos_port_fifo->in_fifo))
        return -1;
    if (hqos_port_fifo->out_fifo && hqos_fifo_drain (hqos_port_fifo->out_fifo))
        return -1;

    if (hqos_port_fifo->in_fifo)
    {
        hqos_fifo_free (hqos_port_fifo->in_fifo);
        hqos_port_fifo->in_fifo = NULL;
    }
    if (hqos_port_fifo->out_fifo)
    {
        hqos_fifo_free (hqos_port_fifo->out_fifo);
        hqos_port_fifo->out_fifo = NULL;
    }
    if (hqos_port_fifo->scratch)
        clib_mem_free (hqos_port_fifo->scratch);
    hqos_port_fifo->scratch = NULL;
    hqos_port_fifo->enqueue_pkts = NULL;
    hqos_port_fifo->dequeue_pkts = NULL;
    hqos_port_fifo->free_buffer_indices = NULL;
    return 0;
}

int hqos_user_add (u8 * tag, u32 *user_id)
{
    hqos_main_t *hm = &hqos_main;

    hqos_user_t *user = NULL;

    if (pool_elts(hm->user_pool) >= hm->hqos_max_user)
    {
        clib_warning ("%s: Maximum number of hqos users(No resources)", __FUNCTION__);
        return VNET_API_ERROR_UNSPECIFIED;
    }

    pool_get_zero (hm->user_pool, user);

    user->user_id = user - hm->user_pool;

    if (tag)
        strncpy ((char *) user->tag, (const char *) tag,
                 sizeof (user->tag) - 1);

    *user_id = user->user_id;
    return 0;
}

static int
hqos_qos_map64_set (hqos_main_t *hm, hqos_qos_map64_t **map, u8 key, u8 value)
{
    int rv = 0;

    if (key >= 64)
        return VNET_API_ERROR_INVALID_VALUE;

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    if (*map == NULL)
    {
        *map = clib_mem_alloc_aligned (sizeof (**map), CLIB_CACHE_LINE_BYTES);
        if (*map == NULL)
        {
            rv = VNET_API_ERROR_UNSPECIFIED;
            goto done;
        }
        clib_memset (*map, 0, sizeof (**map));
    }
    (*map)->values[key] = value;
    (*map)->configured |= 1ULL << key;

done:
    vlib_worker_thread_barrier_release (hm->vlib_main);
    return rv;
}

static int
hqos_qos_map8_set (hqos_main_t *hm, hqos_qos_map8_t **map, u8 key, u8 value)
{
    int rv = 0;

    if (key >= 8)
        return VNET_API_ERROR_INVALID_VALUE;

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    if (*map == NULL)
    {
        *map = clib_mem_alloc_aligned (sizeof (**map), CLIB_CACHE_LINE_BYTES);
        if (*map == NULL)
        {
            rv = VNET_API_ERROR_UNSPECIFIED;
            goto done;
        }
        clib_memset (*map, 0, sizeof (**map));
    }
    (*map)->values[key] = value;
    (*map)->configured |= 1U << key;

done:
    vlib_worker_thread_barrier_release (hm->vlib_main);
    return rv;
}

static void
hqos_qos_map64_remove (hqos_main_t *hm, hqos_qos_map64_t **map)
{
    vlib_worker_thread_barrier_sync (hm->vlib_main);
    clib_mem_free (*map);
    *map = NULL;
    vlib_worker_thread_barrier_release (hm->vlib_main);
}

static void
hqos_qos_map8_remove (hqos_main_t *hm, hqos_qos_map8_t **map)
{
    vlib_worker_thread_barrier_sync (hm->vlib_main);
    clib_mem_free (*map);
    *map = NULL;
    vlib_worker_thread_barrier_release (hm->vlib_main);
}

static int
hqos_user_has_mapping (hqos_main_t *hm, u32 user_id)
{
    hqos_interface_hqos_mapping_t *mapping;
    vnet_hw_interface_t *hw;

    vec_foreach (mapping, hm->interface_mapping_vec)
        if (mapping->user_id_to_hqos_pipe_id &&
            hash_get (mapping->user_id_to_hqos_pipe_id, user_id))
            return 1;
    vec_foreach (hw, hm->vnet_main->interface_main.hw_interfaces)
        if (hash_get (hw->user_to_ugroup, user_id))
            return 1;
    return 0;
}

int hqos_user_del (u32 user_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (user_id == 0)
        return VNET_API_ERROR_INVALID_VALUE;
    if (hqos_user_has_mapping (hm, user_id))
        return VNET_API_ERROR_INVALID_VALUE;
    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    clib_mem_free (user->dscp_to_tc);
    clib_mem_free (user->dscp_to_color);
    clib_mem_free (user->dot1p_to_tc);
    clib_mem_free (user->dot1p_to_color);
    clib_mem_free (user->mpls_exp_to_tc);
    clib_mem_free (user->mpls_exp_to_color);
    user->dscp_to_tc = NULL;
    user->dscp_to_color = NULL;
    user->dot1p_to_tc = NULL;
    user->dot1p_to_color = NULL;
    user->mpls_exp_to_tc = NULL;
    user->mpls_exp_to_color = NULL;

    pool_put_index (hm->user_pool, user_id);
    vlib_worker_thread_barrier_release (hm->vlib_main);
    return 0;
}

int hqos_user_update_queue_mode(u32 user_id, u32 tc_queue_id, bool is_dwrr, u8 weight)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    if (tc_queue_id >= HQOS_SCHED_BE_QUEUES_PER_PIPE)
    {
        clib_warning ("%s :current hqos tc_queue_id must be les than %u", __FUNCTION__, HQOS_SCHED_BE_QUEUES_PER_PIPE);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    if (is_dwrr)
    {
        user->tc_queue_mode[tc_queue_id] = HQOS_TC_QUEUE_MODE_DWRR;
        user->tc_queue_weight[tc_queue_id] = weight;
    }
    else
    {
        user->tc_queue_mode[tc_queue_id] = HQOS_TC_QUEUE_MODE_SP;
        user->tc_queue_weight[tc_queue_id] = 1;
    }

    return 0;
}

int hqos_user_group_add (u8 * tag, u32 *user_group_id)
{
    hqos_main_t *hm = &hqos_main;

    hqos_user_group_t *user_group = NULL;

    if (pool_elts(hm->user_group_pool) >= hm->hqos_max_user_group)
    {
        clib_warning ("%s: Maximum number of hqos user groups(No resources)", __FUNCTION__);
        return VNET_API_ERROR_UNSPECIFIED;
    }

    pool_get_zero (hm->user_group_pool, user_group);

    user_group->user_group_id = user_group - hm->user_group_pool;

    if (tag)
        strncpy ((char *) user_group->tag, (const char *) tag,
                 sizeof (user_group->tag) - 1);

    *user_group_id = user_group->user_group_id;
    return 0;
}

static int
hqos_user_group_has_mapping (hqos_main_t *hm, u32 user_group_id)
{
    hqos_interface_hqos_mapping_t *mapping;
    vnet_hw_interface_t *hw;

    vec_foreach (mapping, hm->interface_mapping_vec)
    {
        hqos_subport_map_t *map = mapping->user_group_id_to_hqos_subport_id;
        if (map && user_group_id < HQOS_MAX_USER_GROUP &&
            (map->configured[user_group_id / 64] &
             (1ULL << (user_group_id % 64))))
            return 1;
    }
    vec_foreach (hw, hm->vnet_main->interface_main.hw_interfaces)
    {
        uword user, group;
        hash_foreach (user, group, hw->user_to_ugroup, ({
            if (group == user_group_id)
                return 1;
        }));
    }
    return 0;
}

int hqos_user_group_del (u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (user_group_id == 0)
        return VNET_API_ERROR_INVALID_VALUE;
    if (hqos_user_group_has_mapping (hm, user_group_id))
        return VNET_API_ERROR_INVALID_VALUE;
    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user group id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    clib_mem_free (user_group->dscp_to_tc);
    clib_mem_free (user_group->dscp_to_color);
    clib_mem_free (user_group->dot1p_to_tc);
    clib_mem_free (user_group->dot1p_to_color);
    clib_mem_free (user_group->mpls_exp_to_tc);
    clib_mem_free (user_group->mpls_exp_to_color);
    user_group->dscp_to_tc = NULL;
    user_group->dscp_to_color = NULL;
    user_group->dot1p_to_tc = NULL;
    user_group->dot1p_to_color = NULL;
    user_group->mpls_exp_to_tc = NULL;
    user_group->mpls_exp_to_color = NULL;

    pool_put_index (hm->user_group_pool, user_group_id);
    vlib_worker_thread_barrier_release (hm->vlib_main);
    return 0;
}

int hqos_user_group_range_check_add_del(u32 user_group_id,
                                        bool is_add,
                                        ip_address_family_t af,
                                        ip46_address_t *start,
                                        ip46_address_t *end)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current user group not create", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    if (is_add)
    {
        user_group->range_valid = 1;
        user_group->ip_range_version = af;
        user_group->ip_range_start.as_u64[0] = start->as_u64[0];
        user_group->ip_range_start.as_u64[1] = start->as_u64[1];
        user_group->ip_range_end.as_u64[0] = end->as_u64[0];
        user_group->ip_range_end.as_u64[1] = end->as_u64[1];
    }
    else
    {
        user_group->range_valid = 0;
        user_group->ip_range_version = AF_IP4;
        user_group->ip_range_start.as_u64[0] = 0;
        user_group->ip_range_start.as_u64[1] = 0;
        user_group->ip_range_end.as_u64[0] = 0;
        user_group->ip_range_end.as_u64[1] = 0;
    }

    return 0;
}

int hqos_interface_update_user_group_user(u32 sw_if_index, u32 user_id, u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;

    vnet_hw_interface_t *hw;
    uword *result = NULL;

    hw = vnet_get_hw_interface_or_null (hm->vnet_main, sw_if_index);

    if (!hw)
    {
        clib_warning ("%s :current sw_if_index not have hw-interfaces", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current user not create", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (user_group_id == UINT32_MAX)
    {
        vlib_worker_thread_barrier_sync (hm->vlib_main);
        result = hash_get(hw->user_to_ugroup, user_id);
        if (result)
            hash_unset(hw->user_to_ugroup, user_id);
        vlib_worker_thread_barrier_release (hm->vlib_main);

        return 0;
    }

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current user group not create", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    hash_set(hw->user_to_ugroup, user_id, user_group_id);
    vlib_worker_thread_barrier_release (hm->vlib_main);

    return 0;
}

int hqos_interface_mapping_hqos_port(u32 sw_if_index, u32 hqos_port_id)
{
    hqos_main_t *hm = &hqos_main;

    vnet_hw_interface_t *hw;
    hqos_interface_hqos_mapping_t *interface_hqos_mapping;

    hw = vnet_get_hw_interface_or_null (hm->vnet_main, sw_if_index);

    if (!hw)
    {
        clib_warning ("%s :current sw_if_index not have hw-interfaces", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    vec_validate(hm->interface_mapping_vec, sw_if_index);

    interface_hqos_mapping = vec_elt_at_index(hm->interface_mapping_vec, sw_if_index);

    //reset
    if (hqos_port_id == (~0))
    {
        if (interface_hqos_mapping->hqos_port_id != (~0))
            hm->hqos_port_refcnt[interface_hqos_mapping->hqos_port_id]--;

        interface_hqos_mapping->hqos_port_id = hqos_port_id;
        return 0;
    }

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port not create", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    interface_hqos_mapping->hqos_port_id = hqos_port_id;

    hm->hqos_port_refcnt[hqos_port_id]++;

    return 0;
}

int hqos_interface_mapping_user_group_to_hqos_subport(u32 sw_if_index, u32 user_group_id, u32 hqos_subport_id)
{
    hqos_main_t *hm = &hqos_main;

    vnet_hw_interface_t *hw;
    hqos_interface_hqos_mapping_t *interface_hqos_mapping;
    hqos_subport_map_t *map;

    hw = vnet_get_hw_interface_or_null (hm->vnet_main, sw_if_index);

    if (!hw)
    {
        clib_warning ("%s :current sw_if_index not have hw-interfaces", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (user_group_id >= HQOS_MAX_USER_GROUP)
    {
        clib_warning ("%s :current user_group_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    vec_validate(hm->interface_mapping_vec, sw_if_index);

    interface_hqos_mapping = vec_elt_at_index(hm->interface_mapping_vec, sw_if_index);

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    map = interface_hqos_mapping->user_group_id_to_hqos_subport_id;
    if (hqos_subport_id == UINT32_MAX)
    {
        if (map)
        {
            map->values[user_group_id] = 0;
            map->configured[user_group_id / 64] &=
                ~(1ULL << (user_group_id % 64));
        }
        vlib_worker_thread_barrier_release (hm->vlib_main);
        return 0;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        vlib_worker_thread_barrier_release (hm->vlib_main);
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (map == NULL)
    {
        map = clib_mem_alloc_aligned (sizeof (*map), CLIB_CACHE_LINE_BYTES);
        if (map == NULL)
        {
            vlib_worker_thread_barrier_release (hm->vlib_main);
            return VNET_API_ERROR_UNSPECIFIED;
        }
        clib_memset (map, 0, sizeof (*map));
        interface_hqos_mapping->user_group_id_to_hqos_subport_id = map;
    }
    map->values[user_group_id] = hqos_subport_id;
    map->configured[user_group_id / 64] |= 1ULL << (user_group_id % 64);
    vlib_worker_thread_barrier_release (hm->vlib_main);
    return 0;
}

int hqos_interface_mapping_user_to_hqos_pipe(u32 sw_if_index, u32 user_id, u32 hqos_pipe_id)
{
    hqos_main_t *hm = &hqos_main;

    vnet_hw_interface_t *hw;
    hqos_interface_hqos_mapping_t *interface_hqos_mapping;
    uword *result = NULL;

    hw = vnet_get_hw_interface_or_null (hm->vnet_main, sw_if_index);

    if (!hw)
    {
        clib_warning ("%s :current sw_if_index not have hw-interfaces", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    vec_validate(hm->interface_mapping_vec, sw_if_index);

    interface_hqos_mapping = vec_elt_at_index(hm->interface_mapping_vec, sw_if_index);

    if (hqos_pipe_id == UINT32_MAX)
    {
        vlib_worker_thread_barrier_sync (hm->vlib_main);
        result = hash_get(interface_hqos_mapping->user_id_to_hqos_pipe_id, user_id);
        if (result)
        {
            uword old_pipe_id = result[0];
            hash_unset(interface_hqos_mapping->user_id_to_hqos_pipe_id, user_id);
            hash_unset(interface_hqos_mapping->hqos_pipe_id_to_user_id,
                       old_pipe_id);
        }
        vlib_worker_thread_barrier_release (hm->vlib_main);

        return 0;
    }

    if (hqos_pipe_id >= hm->hqos_node_max_pipe_per_subport)
    {
        clib_warning ("%s :current hqos_pipe_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    uword *old_pipe = hash_get(
        interface_hqos_mapping->user_id_to_hqos_pipe_id, user_id);
    if (old_pipe)
    {
        uword old_pipe_id = old_pipe[0];
        uword *old_user = hash_get(
            interface_hqos_mapping->hqos_pipe_id_to_user_id, old_pipe_id);
        hash_unset(interface_hqos_mapping->user_id_to_hqos_pipe_id, user_id);
        if (old_user && old_user[0] == user_id)
            hash_unset(interface_hqos_mapping->hqos_pipe_id_to_user_id,
                       old_pipe_id);
    }
    uword *old_user = hash_get(
        interface_hqos_mapping->hqos_pipe_id_to_user_id, hqos_pipe_id);
    if (old_user)
    {
        hash_unset(interface_hqos_mapping->user_id_to_hqos_pipe_id, old_user[0]);
        hash_unset(interface_hqos_mapping->hqos_pipe_id_to_user_id, hqos_pipe_id);
    }
    hash_set(interface_hqos_mapping->user_id_to_hqos_pipe_id,  user_id, hqos_pipe_id);
    hash_set(interface_hqos_mapping->hqos_pipe_id_to_user_id,  hqos_pipe_id, user_id);
    vlib_worker_thread_barrier_release (hm->vlib_main);

    return 0;
}

int hqos_interface_enable_disable(u32 sw_if_index, bool is_enable)
{
    hqos_main_t *hm = &hqos_main;

    if (pool_is_free_index (hm->vnet_main->interface_main.sw_interfaces,
                sw_if_index))
        return VNET_API_ERROR_INVALID_SW_IF_INDEX;

    is_enable = ! !is_enable;

    if (clib_bitmap_get (hm->hqos_enabled_by_sw_if, sw_if_index) == is_enable)
        return 0;

    vnet_feature_enable_disable ("interface-output", "hqos-preprocess", sw_if_index, is_enable ? 1 : 0, 0, 0);
    hm->hqos_enabled_by_sw_if = clib_bitmap_set (hm->hqos_enabled_by_sw_if, sw_if_index, is_enable);

    return 0;
}

int hqos_port_add(u64 port_rate,
                  u32 n_subports_per_port,
                  u32 n_max_subport_profiles,
                  u32 n_pipes_per_subport,
                  u32 n_default_subport_pipes_enabled,
                  u32 n_default_subport_max_pipe_profiles,
                  u32 n_queue_size,
                  u32 mtu, u32 frame_overhead,
                  u32 n_sched_burst_size,
                  u32 *hqos_port_id)
{
    int rv;
    hqos_main_t *hm = &hqos_main;

    hqos_sched_port *hqos_port = NULL;

    u32 tmp_port_id = (~0);

    if (clib_bitmap_count_set_bits(hm->hqos_port_bitmap) >= hm->hqos_node_port_max)
    {
        clib_warning ("%s: Maximum number of hqos port(No resources)", __FUNCTION__);
        return VNET_API_ERROR_UNSPECIFIED;
    }

    if (n_subports_per_port > hm->hqos_node_max_subport_per_port)
    {
        n_subports_per_port = hm->hqos_node_max_subport_per_port;
    }

    if (n_pipes_per_subport > hm->hqos_node_max_pipe_per_subport)
    {
        n_pipes_per_subport = hm->hqos_node_max_pipe_per_subport;
    }

    if (n_default_subport_pipes_enabled == 0)
        n_default_subport_pipes_enabled = n_pipes_per_subport;
    if (n_default_subport_max_pipe_profiles == 0)
        n_default_subport_max_pipe_profiles = n_pipes_per_subport;

    tmp_port_id = clib_bitmap_first_clear(hm->hqos_port_bitmap);
    if (tmp_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s: Maximum number of hqos port(No resources)", __FUNCTION__);
        return VNET_API_ERROR_UNSPECIFIED;
    }

    //default subport profile params
    hqos_sched_subport_profile_params default_subport_profile_params = {
        .tb_rate = port_rate,
        .tb_size = HQOS_DEFAULT_BUCKET_SIZE,
        .tc_rate = { port_rate, port_rate, port_rate,
                     port_rate, port_rate, port_rate,
                     port_rate, port_rate, port_rate },
        .tc_period = HQOS_DEFAULT_TC_PERIOD,
    };

    hqos_sched_port_params port_params = {
        .rate = port_rate,
        .mtu = mtu,
        .frame_overhead = frame_overhead,
        .n_subports_per_port = n_subports_per_port,
        .n_max_subport_profiles = n_max_subport_profiles,
        .n_pipes_per_subport = n_pipes_per_subport,
        .n_queue_size = n_queue_size,
        .n_burst_size = n_sched_burst_size,
        .n_subport_profiles = 1,
        .subport_profiles = &default_subport_profile_params,
    };

    //create and config port
    hqos_port = hqos_sched_port_config(&port_params);

    if (!hqos_port)
    {
        clib_warning ("hqos_sched_port_config failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    //default pipe profile params
    hqos_sched_pipe_params default_pipe_params = {
        .tb_rate = port_rate,
        .tb_size = HQOS_DEFAULT_BUCKET_SIZE,
        .tc_rate = { port_rate, port_rate, port_rate,
                     port_rate, port_rate, port_rate,
                     port_rate, port_rate, port_rate },
        .tc_period = HQOS_DEFAULT_TC_PERIOD,
        .tc_ov_weight = HQOS_DEFAULT_BE_TC_OV_WEIGHT,
        .wrr_weights = {1, 1, 1, 1, 1, 1, 1, 1},
    };

    hqos_sched_subport_params default_subport_params = {
        .n_pipes_per_subport_enabled = n_default_subport_pipes_enabled,
        .qsize = { n_queue_size, n_queue_size, n_queue_size,
                   n_queue_size, n_queue_size, n_queue_size,
                   n_queue_size, n_queue_size, n_queue_size},
        .n_max_pipe_profiles = n_default_subport_max_pipe_profiles,
        .n_pipe_profiles = 1,
        .pipe_profiles = &default_pipe_params,
        .cman_params = NULL,
    };

    //config default subport 
    rv = hqos_sched_subport_config(hqos_port, 
                                   HQOS_DEFAULT_SUBPORT_ID, 
                                   &default_subport_params, 
                                   HQOS_DEFAULT_SUBPORT_PROFILE_ID);
    
    if (rv)
    {
        clib_warning ("hqos_sched_subport_config default failed", __FUNCTION__);
        hqos_sched_port_free(hqos_port);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }


    //config default pipe
    rv = hqos_sched_pipe_config(hqos_port, 
                                HQOS_DEFAULT_SUBPORT_ID, 
                                HQOS_DEFAULT_PIPE_ID,
                                HQOS_DEFAULT_PIPE_PROFILE_ID);
    if (rv)
    {
        clib_warning ("hqos_sched_pipe_config default failed", __FUNCTION__);
        hqos_sched_port_free(hqos_port);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    //Reset Counter
    vec_zero(hm->hqos_port_enqueue_drop[tmp_port_id].counters);
    vec_zero(hm->hqos_port_dequeue_drop[tmp_port_id].counters);

    //port fifo init
    rv = hqos_port_fifo_init(&hm->hqos_port_fifo_vec[tmp_port_id],
                             HQOS_PER_PORT_FIFO_LENGTH, n_sched_burst_size);
    if (rv)
    {
        clib_warning ("hqos port fifo init failed", __FUNCTION__);
        hqos_sched_port_free(hqos_port);
        return VNET_API_ERROR_UNSPECIFIED;
    }

    rv = hqos_sched_thread_pause (hm);
    if (rv)
    {
        (void) hqos_port_fifo_deinit (&hm->hqos_port_fifo_vec[tmp_port_id]);
        hqos_sched_port_free (hqos_port);
        return rv;
    }

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    hm->hqos_port_ptr_vec[tmp_port_id] = hqos_port;
    hqos_attach_sched_core (hm, tmp_port_id);
    clib_bitmap_set_no_check (hm->hqos_port_bitmap, tmp_port_id, 1);
    vlib_worker_thread_barrier_release (hm->vlib_main);
    hqos_sched_thread_resume (hm);

    *hqos_port_id = tmp_port_id;
    return 0;
}

int hqos_port_del(u32 hqos_port_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;
    int rv;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
        return 0;

    rv = hqos_sched_thread_pause (hm);
    if (rv)
        return rv;

    vlib_worker_thread_barrier_sync (hm->vlib_main);
    rv = hqos_port_fifo_deinit (&hm->hqos_port_fifo_vec[hqos_port_id]);
    if (rv)
    {
        vlib_worker_thread_barrier_release (hm->vlib_main);
        hqos_sched_thread_resume (hm);
        return VNET_API_ERROR_UNSPECIFIED;
    }

    clib_bitmap_set_no_check(hm->hqos_port_bitmap, hqos_port_id, 0);
    hqos_detach_sched_worker (hm, hqos_port_id);
    vlib_worker_thread_barrier_release (hm->vlib_main);

    hqos_detach_sched_thread (hm, hqos_port_id);
    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];
    hm->hqos_port_ptr_vec[hqos_port_id] = NULL;
    hqos_sched_port_free (hqos_port);
    hqos_sched_thread_resume (hm);
    return 0;
}

int hqos_port_subport_profile_add(u32 hqos_port_id,
                                  u64 tb_rate,
                                  u64 tb_size,
                                  u64 *tc_rate,
                                  u64 tc_period,
                                  u32 *hqos_port_subport_profile_id)
{
    int rv, i;
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    u32 tmp_port_subport_profile_id = (~0);

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    hqos_sched_subport_profile_params subport_profile_params = {
        .tb_rate = tb_rate,
        .tb_size = tb_size,
        .tc_period = tc_period,
    };

    for (i = 0; i < HQOS_SCHED_TRAFFIC_CLASSES_PER_PIPE; i++)
    {
        subport_profile_params.tc_rate[i] = tc_rate[i];
    }

    rv = hqos_sched_port_subport_profile_add(hqos_port,
                                             &subport_profile_params,
                                             &tmp_port_subport_profile_id);
    if (rv)
    {
        clib_warning ("hqos_sched_port_subport_profile_add add failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    *hqos_port_subport_profile_id = tmp_port_subport_profile_id;
    return 0;
}

int hqos_port_subport_profile_update(u32 hqos_port_id, 
                                     u32 hqos_port_subport_profile_id,
                                     u64 tb_rate,
                                     u64 tb_size,
                                     u64 *tc_rate,
                                     u64 tc_period)
{
    int rv, i;
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    hqos_sched_subport_profile_params subport_profile_params = {
        .tb_rate = tb_rate,
        .tb_size = tb_size,
        .tc_period = tc_period,
    };

    for (i = 0; i < HQOS_SCHED_TRAFFIC_CLASSES_PER_PIPE; i++)
    {
        subport_profile_params.tc_rate[i] = tc_rate[i];
    }

    rv = hqos_sched_port_subport_profile_update(hqos_port,
                                             &subport_profile_params,
                                             hqos_port_subport_profile_id);
    if (rv)
    {
        clib_warning ("hqos_sched_port_subport_profile_update update failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    return 0;
}

int hqos_port_subport_config(u32 hqos_port_id,
                           u32 hqos_subport_id,
                           u32 hqos_port_subport_profile_id,
                           u32 n_pipes_per_subport_enabled,
                           u32 n_max_pipe_profiles,
                           u16 *qsize)
{
    int rv, i;
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    if (hqos_port_subport_profile_id >= hqos_port->n_subport_profiles)
    {
        clib_warning ("%s :current hqos_port_subport_profile_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_sched_subport_params subport_params = {
        .n_pipes_per_subport_enabled = n_pipes_per_subport_enabled,
        .n_max_pipe_profiles = n_max_pipe_profiles,
        .n_pipe_profiles = 0,
        .pipe_profiles = NULL,
        .cman_params = NULL,
    };

    for (i = 0; i < HQOS_SCHED_TRAFFIC_CLASSES_PER_PIPE; i++)
    {
        subport_params.qsize[i] = qsize[i];
    }

    rv = hqos_sched_subport_config(hqos_port,
                                   hqos_subport_id,
                                   &subport_params,
                                   hqos_port_subport_profile_id);

    if (rv)
    {
        clib_warning ("hqos_sched_subport_config add failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    return 0;
}

int hqos_port_subport_update_profile(u32 hqos_port_id,
                                     u32 hqos_subport_id,
                                     u32 hqos_port_subport_profile_id)
{
    int rv;
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    if (hqos_port_subport_profile_id >= hqos_port->n_subport_profiles)
    {
        clib_warning ("%s :current hqos_port_subport_profile_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    rv = hqos_sched_subport_config(hqos_port,
                                   hqos_subport_id,
                                   NULL,
                                   hqos_port_subport_profile_id);

    if (rv)
    {
        clib_warning ("hqos_sched_subport_config update failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    return 0;
}

int hqos_subport_pipe_profile_add(u32 hqos_port_id,
                                  u32 hqos_subport_id,
                                  u64 tb_rate,
                                  u64 tb_size, 
                                  u64 *tc_rate,
                                  u64 tc_period,
                                  u8 tc_ov_weight,
                                  u8 *wrr_weights,
                                  u32 *hqos_pipe_profile_id)
{
    int rv, i;

    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    u32 tmp_pipe_profile_id = (~0);

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    hqos_sched_pipe_params pipe_params = {
        .tb_rate = tb_rate,
        .tb_size = tb_size,
        .tc_period = tc_period,
        .tc_ov_weight = tc_ov_weight,
    };

    for (i = 0; i < HQOS_SCHED_TRAFFIC_CLASSES_PER_PIPE; i++)
    {
        pipe_params.tc_rate[i] = tc_rate[i];
    }

    for (i = 0; i < HQOS_SCHED_BE_QUEUES_PER_PIPE; i++)
    {
        pipe_params.wrr_weights[i] = wrr_weights[i];
    }

    rv = hqos_sched_subport_pipe_profile_add(hqos_port,
                                             hqos_subport_id,
                                             &pipe_params,
                                             &tmp_pipe_profile_id);
    if (rv)
    {
        clib_warning ("hqos_sched_subport_pipe_profile_add add failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    *hqos_pipe_profile_id = tmp_pipe_profile_id;
    return 0;
}

int hqos_subport_pipe_profile_update(u32 hqos_port_id,
                                     u32 hqos_subport_id,
                                     u32 hqos_pipe_profile_id,
                                     u64 tb_rate,
                                     u64 tb_size, 
                                     u64 *tc_rate,
                                     u64 tc_period,
                                     u8 tc_ov_weight,
                                     u8 *wrr_weights)
{
    int rv, i;

    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    hqos_sched_pipe_params pipe_params = {
        .tb_rate = tb_rate,
        .tb_size = tb_size,
        .tc_period = tc_period,
        .tc_ov_weight = tc_ov_weight,
    };

    for (i = 0; i < HQOS_SCHED_TRAFFIC_CLASSES_PER_PIPE; i++)
    {
        pipe_params.tc_rate[i] = tc_rate[i];
    }

    for (i = 0; i < HQOS_SCHED_BE_QUEUES_PER_PIPE; i++)
    {
        pipe_params.wrr_weights[i] = wrr_weights[i];
    }

    rv = hqos_sched_subport_pipe_profile_update(hqos_port,
                                             hqos_subport_id,
                                             &pipe_params,
                                             hqos_pipe_profile_id);
    if (rv)
    {
        clib_warning ("hqos_sched_subport_pipe_profile_update update failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }
    return 0;
}

int hqos_subport_pipe_update_profile(u32 hqos_port_id,
                                     u32 hqos_subport_id,
                                     u32 hqos_pipe_id,
                                     u32 hqos_pipe_profile_id)
{
    int rv;
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return VNET_API_ERROR_INVALID_VALUE;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    rv = hqos_sched_pipe_config(hqos_port,
                                hqos_subport_id,
                                hqos_pipe_id,
                                hqos_pipe_profile_id);

    if (rv)
    {
        clib_warning ("hqos_sched_pipe_config update failed", __FUNCTION__);
        return VNET_API_ERROR_INVALID_ARGUMENT;
    }

    return 0;
}

void hqos_subport_stat_get(u32 hqos_port_id, u32 hqos_subport_id, hqos_sched_subport_stats *stat)
{
    u32 tc_ov = 0;
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    hqos_sched_subport_read_stats(hqos_port, hqos_subport_id, stat, &tc_ov);

    return;
}

void hqos_queue_stat_get(u32 hqos_port_id, u32 hqos_subport_id, u32 hqos_pipe_id, u32 hqos_queue_id, hqos_sched_queue_stats *stat)
{
    u16 qlen = 0;
    u32 queue_id;
    hqos_main_t *hm = &hqos_main;
    hqos_sched_port *hqos_port = NULL;
    hqos_sched_subport *hqos_subport = NULL;

    if (hqos_port_id >= hm->hqos_node_port_max)
    {
        clib_warning ("%s :current hqos port id invalid", __FUNCTION__);
        return;
    }

    if (!clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        clib_warning ("%s :current hqos port id not created", __FUNCTION__);
        return;
    }

    if (hqos_subport_id >= hm->hqos_node_max_subport_per_port)
    {
        clib_warning ("%s :current hqos_subport_id invalid", __FUNCTION__);
        return;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];

    if (hqos_subport_id >= hqos_port->n_subports_per_port || hqos_port->subports[hqos_subport_id] == NULL)
    {
        clib_warning ("%s :current hqos_subport_id invalid or not configured", __FUNCTION__);
        return;
    }

    hqos_subport = hqos_port->subports[hqos_subport_id];

    if (hqos_pipe_id >= hqos_subport->n_pipes_per_subport_enabled)
    {
        clib_warning ("%s :current hqos_pipe_id invalid", __FUNCTION__);
        return;
    }

    if (hqos_queue_id >= HQOS_SCHED_QUEUES_PER_PIPE)
    {
        clib_warning ("%s :current hqos_queue_id invalid", __FUNCTION__);
        return;
    }

    queue_id = (hqos_subport_id << (hqos_port->n_pipes_per_subport_log2 + HQOS_SCHED_QUEUES_PER_PIPE_LOG2)) |
               (hqos_pipe_id  << (HQOS_SCHED_QUEUES_PER_PIPE_LOG2) ) |
                hqos_queue_id;

    hqos_sched_queue_read_stats(hqos_port, queue_id, stat, &qlen);

    return;
}

int hqos_user_set_dscp_tc_map(u32 user_id, u8 dscp, u8 tc)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    return hqos_qos_map64_set (hm, &user->dscp_to_tc, dscp, tc);
}

int hqos_user_set_dscp_color_map(u32 user_id, u8 dscp, u8 color)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    return hqos_qos_map64_set (hm, &user->dscp_to_color, dscp, color);
}

int hqos_user_set_dot1p_tc_map(u32 user_id, u8 dot1p, u8 tc)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    return hqos_qos_map8_set (hm, &user->dot1p_to_tc, dot1p, tc);
}

int hqos_user_set_dot1p_color_map(u32 user_id, u8 dot1p, u8 color)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    return hqos_qos_map8_set (hm, &user->dot1p_to_color, dot1p, color);
}

int hqos_user_set_mpls_exp_tc_map(u32 user_id, u8 mpls_exp, u8 tc)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    return hqos_qos_map8_set (hm, &user->mpls_exp_to_tc, mpls_exp, tc);
}

int hqos_user_set_mpls_exp_color_map(u32 user_id, u8 mpls_exp, u8 color)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    return hqos_qos_map8_set (hm, &user->mpls_exp_to_color, mpls_exp, color);
}

int hqos_user_remove_dscp_tc_map(u32 user_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    hqos_qos_map64_remove (hm, &user->dscp_to_tc);
    return 0;
}

int hqos_user_remove_dscp_color_map(u32 user_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    hqos_qos_map64_remove (hm, &user->dscp_to_color);
    return 0;
}

int hqos_user_remove_dot1p_tc_map(u32 user_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    hqos_qos_map8_remove (hm, &user->dot1p_to_tc);
    return 0;
}

int hqos_user_remove_dot1p_color_map(u32 user_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    hqos_qos_map8_remove (hm, &user->dot1p_to_color);
    return 0;
}

int hqos_user_remove_mpls_exp_tc_map(u32 user_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    hqos_qos_map8_remove (hm, &user->mpls_exp_to_tc);
    return 0;
}

int hqos_user_remove_mpls_exp_color_map(u32 user_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_t *user = NULL;

    if (pool_is_free_index(hm->user_pool, user_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user = pool_elt_at_index(hm->user_pool, user_id);

    hqos_qos_map8_remove (hm, &user->mpls_exp_to_color);
    return 0;
}

int hqos_user_group_set_dscp_tc_map(u32 user_group_id, u8 dscp, u8 tc)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user group id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    return hqos_qos_map64_set (hm, &user_group->dscp_to_tc, dscp, tc);
}

int hqos_user_group_set_dscp_color_map(u32 user_group_id, u8 dscp, u8 color)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user group id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    return hqos_qos_map64_set (hm, &user_group->dscp_to_color, dscp, color);
}

int hqos_user_group_set_dot1p_tc_map(u32 user_group_id, u8 dot1p, u8 tc)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user group id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    return hqos_qos_map8_set (hm, &user_group->dot1p_to_tc, dot1p, tc);
}

int hqos_user_group_set_dot1p_color_map(u32 user_group_id, u8 dot1p, u8 color)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user group id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    return hqos_qos_map8_set (hm, &user_group->dot1p_to_color, dot1p, color);
}

int hqos_user_group_set_mpls_exp_tc_map(u32 user_group_id, u8 mpls_exp, u8 tc)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user group id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    return hqos_qos_map8_set (hm, &user_group->mpls_exp_to_tc, mpls_exp, tc);
}

int hqos_user_group_set_mpls_exp_color_map(u32 user_group_id, u8 mpls_exp, u8 color)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user group id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    return hqos_qos_map8_set (hm, &user_group->mpls_exp_to_color, mpls_exp, color);
}

int hqos_user_group_remove_dscp_tc_map(u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    hqos_qos_map64_remove (hm, &user_group->dscp_to_tc);
    return 0;
}

int hqos_user_group_remove_dscp_color_map(u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    hqos_qos_map64_remove (hm, &user_group->dscp_to_color);
    return 0;
}

int hqos_user_group_remove_dot1p_tc_map(u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    hqos_qos_map8_remove (hm, &user_group->dot1p_to_tc);
    return 0;
}

int hqos_user_group_remove_dot1p_color_map(u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    hqos_qos_map8_remove (hm, &user_group->dot1p_to_color);
    return 0;
}

int hqos_user_group_remove_mpls_exp_tc_map(u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    hqos_qos_map8_remove (hm, &user_group->mpls_exp_to_tc);
    return 0;
}

int hqos_user_group_remove_mpls_exp_color_map(u32 user_group_id)
{
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    if (pool_is_free_index(hm->user_group_pool, user_group_id))
    {
        clib_warning ("%s :current hqos user id is free", __FUNCTION__);
        return 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);

    hqos_qos_map8_remove (hm, &user_group->mpls_exp_to_color);
    return 0;
}

/*
 * HW Interface Add/Del callback
 */

static clib_error_t *
hqos_hw_interface_add_del (vnet_main_t * vnm, u32 hw_if_index, u32 is_add)
{
    hqos_main_t *hm = &hqos_main;
    hqos_interface_hqos_mapping_t *intf_hqos_map;

    vnet_hw_interface_t *hw = NULL;

    u32 next_index;
    vlib_node_t *tx_node;

    if (is_add)
    {
        vec_validate(hm->interface_mapping_vec, hw_if_index);
        intf_hqos_map = vec_elt_at_index(hm->interface_mapping_vec, hw_if_index);
        memset(intf_hqos_map, 0, sizeof(hqos_interface_hqos_mapping_t));
        intf_hqos_map->hqos_port_id = (~0);

        /* Register hardware TX with postprocess and fused scheduler. */
        hw = vnet_get_hw_interface(vnm, hw_if_index);

        u8 *tx_node_name = format(0, "%v-tx", hw->name);
        vec_add1(tx_node_name, 0);
        tx_node = vlib_get_node_by_name(vnm->vlib_main, tx_node_name);
        vec_free(tx_node_name);

        if (tx_node != NULL)
        {
            next_index = vlib_node_add_next(vnm->vlib_main, hqos_postprocess_node.index, tx_node->index);
            vec_validate(hm->sw_if_tx_node_next_index, hw->sw_if_index);
            hm->sw_if_tx_node_next_index[hw->sw_if_index] = next_index;
            next_index = vlib_node_add_next(vnm->vlib_main, hqos_sched_node.index, tx_node->index);
            vec_validate(hm->sw_if_sched_tx_node_next_index, hw->sw_if_index);
            hm->sw_if_sched_tx_node_next_index[hw->sw_if_index] = next_index;
        }
    }
    else
    {
        intf_hqos_map = vec_elt_at_index(hm->interface_mapping_vec, hw_if_index);
        hw = vnet_get_hw_interface(vnm, hw_if_index);
        vlib_worker_thread_barrier_sync (hm->vlib_main);
        clib_mem_free (intf_hqos_map->user_group_id_to_hqos_subport_id);
        intf_hqos_map->user_group_id_to_hqos_subport_id = NULL;
        hash_free(intf_hqos_map->user_id_to_hqos_pipe_id);
        intf_hqos_map->user_id_to_hqos_pipe_id = NULL;
        hash_free(intf_hqos_map->hqos_pipe_id_to_user_id);
        intf_hqos_map->hqos_pipe_id_to_user_id = NULL;
        hash_free(hw->user_to_ugroup);
        hw->user_to_ugroup = NULL;
        vlib_worker_thread_barrier_release (hm->vlib_main);

        /* Clear postprocess and fused scheduler TX next indices. */
        vec_validate(hm->sw_if_tx_node_next_index, hw->sw_if_index);
        hm->sw_if_tx_node_next_index[hw->sw_if_index] = 0;
        vec_validate(hm->sw_if_sched_tx_node_next_index, hw->sw_if_index);
        hm->sw_if_sched_tx_node_next_index[hw->sw_if_index] = 0;
    }

    return 0;
}
VNET_HW_INTERFACE_ADD_DEL_FUNCTION (hqos_hw_interface_add_del);

/*
 * hqos_init
 */
static void hqos_default_user(hqos_main_t *hm)
{
    hqos_user_t *user = NULL;
    pool_get_zero (hm->user_pool, user);

    user->user_id = user - hm->user_pool;

    sprintf((char *)user->tag, "%s", "default_user");
}

static void hqos_default_user_group(hqos_main_t *hm)
{
    hqos_user_group_t *user_group = NULL;
    pool_get_zero (hm->user_group_pool, user_group);

    user_group->user_group_id = user_group - hm->user_group_pool;

    sprintf((char *)user_group->tag, "%s", "default_user_group");
}

clib_error_t *
hqos_init (vlib_main_t * vm)
{
    hqos_main_t *hm = &hqos_main;
    clib_error_t *error = 0;
    uword *thread_worker, *thread_hqos;
    vlib_thread_registration_t *tr_worker, *tr_hqos;

    vlib_thread_main_t *tm = vlib_get_thread_main ();

    hqos_combined_counter_t *hcc;

    memset (hm, 0, sizeof (*hm));

    hm->hqos_enabled_by_sw_if = 0;
    hm->hqos_node_port_max = HQOS_NODE_PORT_MAX;
    hm->hqos_node_max_subport_per_port = HQOS_NODE_MAX_SUBPORT_PER_PORT;
    hm->hqos_node_max_pipe_per_subport = HQOS_NODE_MAX_PIPE_PER_SUBPORT;

    hm->hqos_max_user = HQOS_MAX_USER;
    hm->hqos_max_user_group = HQOS_MAX_USER_GROUP;
    hm->hqos_max_user_group_per_port = HQOS_MAX_USER_GROUP_PER_PORT;
    hm->hqos_max_user_per_user_group = HQOS_MAX_USER_PER_USER_GROUP;

    pool_alloc_aligned(hm->user_pool, hm->hqos_max_user, CLIB_CACHE_LINE_BYTES);
    pool_alloc_aligned(hm->user_group_pool, hm->hqos_max_user_group, CLIB_CACHE_LINE_BYTES);

    clib_bitmap_alloc(hm->hqos_port_bitmap, hm->hqos_node_port_max);

    hm->hqos_port_ptr_vec = vec_new(hqos_sched_port *, hm->hqos_node_port_max);
    vec_zero(hm->hqos_port_ptr_vec);

    //port fifo
    hm->hqos_port_fifo_vec = vec_new(hqos_port_fifo_t, hm->hqos_node_port_max);
    vec_zero(hm->hqos_port_fifo_vec);

    //hqos_node_port refcnt
    vec_validate(hm->hqos_port_refcnt, hm->hqos_node_port_max);

    /*
     * core mapping
     */
    vec_validate(hm->hqos_thread_worker_refcnt, tm->n_thread_stacks - 1);
    vec_zero (hm->hqos_thread_worker_refcnt);
    vec_validate (hm->hqos_sched_worker_ports, tm->n_thread_stacks - 1);
    vec_zero (hm->hqos_sched_worker_ports);
    vec_validate (hm->hqos_postprocess_worker_ports, tm->n_thread_stacks - 1);
    vec_zero (hm->hqos_postprocess_worker_ports);
    vec_validate (hm->hqos_sched_thread_pause_ack, tm->n_thread_stacks - 1);
    vec_zero (hm->hqos_sched_thread_pause_ack);
    /* 
     * find out which dedicated cpus will be used for hqos sched thread 
     */
    vec_validate(hm->hqos_port_sched_mapping_thread, hm->hqos_node_port_max);
    vec_set(hm->hqos_port_sched_mapping_thread, (~0));
    thread_hqos = hash_get_mem (tm->thread_registrations_by_name, "hqos-sched");
    tr_hqos = thread_hqos ? (vlib_thread_registration_t *) thread_hqos[0] : 0;
    if (tr_hqos && tr_hqos->count > 0)
    {
        hm->hqos_sched_thread_first = tr_hqos->first_index;
        hm->hqos_sched_thread_num = tr_hqos->count;
    }

    /* 
     * find out which share cpus will be used for hqos sched thread 
     */
    vec_validate(hm->hqos_port_sched_mapping_worker, hm->hqos_node_port_max);
    vec_set(hm->hqos_port_sched_mapping_worker, (~0));
    thread_worker = hash_get_mem (tm->thread_registrations_by_name, "workers");
    tr_worker = thread_worker ? (vlib_thread_registration_t *) thread_worker[0] : 0;
    if (tr_worker && tr_worker->count > 0)
    {
        hm->hqos_sched_worker_num = tr_worker->count;
        hm->hqos_sched_worker_first = tr_worker->first_index;
    }

    /* Counter */

    vec_validate (hm->hqos_port_enqueue_drop, hm->hqos_node_port_max);
    vec_foreach (hcc, hm->hqos_port_enqueue_drop)
    {
        vec_validate(hcc->counters, tm->n_thread_stacks);
        vec_zero(hcc->counters);
    }
    vec_validate (hm->hqos_port_dequeue_drop, hm->hqos_node_port_max);
    vec_foreach (hcc, hm->hqos_port_dequeue_drop)
    {
        vec_validate(hcc->counters, tm->n_thread_stacks);
        vec_zero(hcc->counters);
    }

    /* prealloc default user and default user group*/
    hqos_default_user(hm);
    hqos_default_user_group(hm);

    hm->vnet_main = vnet_get_main ();
    hm->vlib_main = vm;

    hqos_vlib_main = vm;
    error = hqos_plugin_api_hookup (vm);

    return error;
}

VLIB_INIT_FUNCTION (hqos_init);

__clib_export u8
hqos_user_group_check_ip4_range(u32 hqos_user_group_id, ip4_address_t *ip, u32 *user_offset)
{
    /*
     * The scope of our support is limited
     * If it exceeds the range, it also returns failure
     * For IPv6, the upper 16 bits must be consistent
     */
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    u16 compare = 0, start = 0, end = 0;

    if (pool_is_free_index(hm->user_group_pool, hqos_user_group_id)) return 0;

    user_group = pool_elt_at_index(hm->user_group_pool, hqos_user_group_id);

    if (!user_group->range_valid) return 0;
    if (user_group->ip_range_version != AF_IP4) return 0;


    if (ip->as_u16[0] != user_group->ip_range_start.ip4.as_u16[0])
        return 0;

    compare = ip->as_u8[2] << 8 | ip->as_u8[3];
    start = user_group->ip_range_start.ip4.as_u8[2] << 8 | user_group->ip_range_start.ip4.as_u8[3];
    end = user_group->ip_range_end.ip4.as_u8[2] << 8 | user_group->ip_range_end.ip4.as_u8[3];

    if (compare < start || compare > end)
        return 0;

    *user_offset = compare - start;

    if (*user_offset > hm->hqos_max_user_per_user_group)
        return 0;

    return 1;
}

__clib_export u8
hqos_user_group_check_ip6_range(u32 hqos_user_group_id, ip6_address_t *ip, u32 *user_offset)
{
    /*
     * The scope of our support is limited
     * If it exceeds the range, it also returns failure
     * For IPv6, the upper 112 bits must be consistent
     */
    hqos_main_t *hm = &hqos_main;
    hqos_user_group_t *user_group = NULL;

    u16 compare = 0, start = 0, end = 0;

    if (pool_is_free_index(hm->user_group_pool, hqos_user_group_id)) return 0;

    user_group = pool_elt_at_index(hm->user_group_pool, hqos_user_group_id);

    if (!user_group->range_valid) return 0;
    if (user_group->ip_range_version != AF_IP6) return 0;

    if (ip->as_u32[0] != user_group->ip_range_start.ip6.as_u32[0] ||
        ip->as_u32[1] != user_group->ip_range_start.ip6.as_u32[1] ||
        ip->as_u32[2] != user_group->ip_range_start.ip6.as_u32[2] ||
        ip->as_u16[6] != user_group->ip_range_start.ip6.as_u16[6])
        return 0;

    compare = ip->as_u8[14] << 8 | ip->as_u8[15];
    start = user_group->ip_range_start.ip6.as_u8[14] << 8 | user_group->ip_range_start.ip6.as_u8[15];
    end = user_group->ip_range_end.ip6.as_u8[14] << 8 | user_group->ip_range_end.ip6.as_u8[15];

    if (compare < start || compare > end)
        return 0;

    *user_offset = compare - start;

    if (*user_offset > hm->hqos_max_user_per_user_group)
        return 0;

    return 1;
}

VLIB_PLUGIN_REGISTER() = {
  .version = VPP_BUILD_VER,
  .description = "Hierarchical Quality of Service",
};
