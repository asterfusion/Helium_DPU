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
 * @brief hqos preprocess node
 */

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vnet/vnet.h>
#include <vnet/dpo/dpo.h>
#include <vppinfra/error.h>
#include <vnet/feature/feature.h>

#include <hqos/hqos.h>

enum hqos_preprocess_next_e
{
    HQOS_PREPROCESS_NEXT_ERROR_DROP,
    HQOS_PREPROCESS_N_NEXT,
};

#define HQOS_PREPROCESS_CHUNK 64

typedef struct
{
  vlib_buffer_t *buffer;
  hqos_port_fifo_t *fifo;
  u32 next;
  u32 error;
  hqos_preprocess_trace_t trace;
  hqos_preprocess_trace_t *trace_dst;
} hqos_classification_result_t;

static __clib_noinline hqos_preprocess_trace_t *
hqos_preprocess_add_trace (vlib_main_t *vm, vlib_node_runtime_t *node,
                           vlib_buffer_t *p,
                           const hqos_preprocess_trace_t *src)
{
    hqos_preprocess_trace_t *dst =
        vlib_add_trace (vm, node, p, sizeof (*dst));
    *dst = *src;
    dst->pkt_len = vlib_buffer_length_in_chain (vm, p);
    return dst;
}

static_always_inline void
hqos_classification_proc (vlib_main_t *vm, vlib_node_runtime_t *node,
                          vlib_buffer_t *p,
                          hqos_classification_result_t *result)
{
    vnet_main_t *vnm = vnet_get_main ();
    hqos_main_t *hm = &hqos_main;
    u32 arc_next;
    u32 sw_if_index;
    vnet_hw_interface_t *hi = NULL;

    u32 state = HQOS_ERROR_INTO_HQOS;

    hqos_interface_hqos_mapping_t *hqos_mapping = NULL;
    u32 hqos_port_id = ~0;

    uword *user_group_id_ptr = NULL;
    hqos_user_group_t *user_group = NULL;
    u32 user_group_id = ~0;

    u32 user_offset = ~0;
    uword *user_id_ptr = NULL;

    hqos_user_t *user = NULL;
    u32 user_id = ~0;

    u32 tc = 0;
    u32 color = HQOS_COLOR_GREEN;

    hqos_sched_port *hqos_port = NULL;
    uword *hqos_pipe_id_ptr = NULL;
    u32 hqos_subport_id = ~0;
    u32 hqos_pipe_id = ~0;
    u32 hqos_queue_id = ~0;
    u8 qos_bit = ~0;

    hqos_port_fifo_t *hqos_port_fifo = NULL;

    result->buffer = p;
    result->fifo = NULL;
    result->next = ~0;
    result->error = node->errors[HQOS_ERROR_INTO_HQOS];
    result->trace.state = HQOS_ERROR_INTO_HQOS;
    result->trace_dst = NULL;

    sw_if_index = vnet_buffer2(p)->actual_tx_sw_if_index;
    hi = vnet_get_sup_hw_interface (vnm, sw_if_index);

    if (!hi)
    {
        //throught to interface-output feature
        vnet_feature_next (&arc_next, p);
        result->next = arc_next;
        result->error = node->errors[HQOS_ERROR_CUT_THROUGTH];
        state = HQOS_ERROR_CUT_THROUGTH;
        goto trace;
    }

    hqos_mapping = vec_elt_at_index(hm->interface_mapping_vec, sw_if_index);
    hqos_port_id = hqos_mapping->hqos_port_id;
    if (hqos_port_id == UINT32_MAX || 
        !clib_bitmap_get_no_check(hm->hqos_port_bitmap, hqos_port_id))
    {
        vnet_feature_next (&arc_next, p);
        result->next = arc_next;
        result->error = node->errors[HQOS_ERROR_NOT_HQOS_PORT];
        state = HQOS_ERROR_NOT_HQOS_PORT;
        goto trace;
    }

    if (!(p->flags & VLIB_BUFFER_ACL_SET_USER_VALID) &&
          p->flags & VLIB_BUFFER_ACL_SET_GUSER_IP_RANGE_VALID)
    {
        user_group_id = vnet_buffer2(p)->hqos_guser_id;

        hqos_subport_id = hqos_subport_map_get (
            hqos_mapping->user_group_id_to_hqos_subport_id, user_group_id) &
            (hm->hqos_node_max_subport_per_port - 1);

        user_offset = vnet_buffer2(p)->hqos_user_id;
        user_id_ptr = hash_get(hqos_mapping->hqos_pipe_id_to_user_id, user_offset);
        if (user_id_ptr)
            user_id = (*user_id_ptr) & (hm->hqos_max_user - 1);
        else
            user_id = 0;

        hqos_pipe_id_ptr = hash_get(hqos_mapping->user_id_to_hqos_pipe_id, user_id);
        if (hqos_pipe_id_ptr)
            hqos_pipe_id = (*hqos_pipe_id_ptr) & (hm->hqos_node_max_pipe_per_subport - 1);
        else
            hqos_pipe_id = 0;
    }
    else
    {
        user_id = vlib_buffer_hqos_user_get(p);
        if (pool_is_free_index(hm->user_pool, user_id))
        {
            //user to default user
            user_id = 0;
        }

        user_group_id_ptr = hash_get(hi->user_to_ugroup, user_id);
        if (user_group_id_ptr)
            user_group_id = (*user_group_id_ptr) & (hm->hqos_max_user_group - 1);
        else
            user_group_id = 0;

        hqos_subport_id = hqos_subport_map_get (
            hqos_mapping->user_group_id_to_hqos_subport_id, user_group_id) &
            (hm->hqos_node_max_subport_per_port - 1);

        hqos_pipe_id_ptr = hash_get(hqos_mapping->user_id_to_hqos_pipe_id, user_id);
        if (hqos_pipe_id_ptr)
            hqos_pipe_id = (*hqos_pipe_id_ptr) & (hm->hqos_node_max_pipe_per_subport - 1);
        else
            hqos_pipe_id = 0;
    }

    user_group = pool_elt_at_index(hm->user_group_pool, user_group_id);
    user = pool_elt_at_index(hm->user_pool, user_id);

    //GET TC
    if (p->flags & VLIB_BUFFER_ACL_SET_TC_VALID)
    {
        tc = vnet_buffer2(p)->tc_index & HQOS_TC_MASK;
    }
    else if (p->flags & VNET_BUFFER_F_QOS_DATA_VALID)
    {
        tc = vnet_buffer2(p)->tc_index & HQOS_TC_MASK;
        qos_bit = vnet_buffer2(p)->qos.bits;
        switch(vnet_buffer2(p)->tc_index_dpo)
        {
        case DPO_PROTO_IP4:
        case DPO_PROTO_IP6:
            {
                qos_bit = qos_bit >> 2;
                if (user->dscp_to_tc)
                    tc = hqos_qos_map64_get (user->dscp_to_tc, qos_bit) & HQOS_TC_MASK;
                else if (user_group->dscp_to_tc)
                    tc = hqos_qos_map64_get (user_group->dscp_to_tc, qos_bit) & HQOS_TC_MASK;
                else
                    tc = 0;

                if (user->dscp_to_color)
                    color = hqos_qos_map64_get (user->dscp_to_color, qos_bit);
                else if (user_group->dscp_to_color)
                    color = hqos_qos_map64_get (user_group->dscp_to_color, qos_bit);
                else
                    color = 0;
            }
            break;
        case DPO_PROTO_ETHERNET:
            {
                if (user->dot1p_to_tc)
                    tc = hqos_qos_map8_get (user->dot1p_to_tc, qos_bit) & HQOS_TC_MASK;
                else if (user_group->dot1p_to_tc)
                    tc = hqos_qos_map8_get (user_group->dot1p_to_tc, qos_bit) & HQOS_TC_MASK;
                else
                    tc = 0;

                if (user->dot1p_to_color)
                    color = hqos_qos_map8_get (user->dot1p_to_color, qos_bit);
                else if (user_group->dot1p_to_color)
                    color = hqos_qos_map8_get (user_group->dot1p_to_color, qos_bit);
                else
                    color = 0;
            }
            break;
        case DPO_PROTO_MPLS:
            {
                if (user->mpls_exp_to_tc)
                    tc = hqos_qos_map8_get (user->mpls_exp_to_tc, qos_bit) & HQOS_TC_MASK;
                else if (user_group->mpls_exp_to_tc)
                    tc = hqos_qos_map8_get (user_group->mpls_exp_to_tc, qos_bit) & HQOS_TC_MASK;
                else
                    tc = 0;

                if (user->mpls_exp_to_color)
                    color = hqos_qos_map8_get (user->mpls_exp_to_color, qos_bit);
                else if (user_group->mpls_exp_to_color)
                    color = hqos_qos_map8_get (user_group->mpls_exp_to_color, qos_bit);
                else
                    color = 0;
            }
            break;
        }

        color = color < HQOS_COLORS ? color : HQOS_COLOR_RED;
    }

    hqos_port = hm->hqos_port_ptr_vec[hqos_port_id];
    hqos_port_fifo = vec_elt_at_index(hm->hqos_port_fifo_vec, hqos_port_id);

    hqos_queue_id = hqos_get_queue_id(hqos_port, hqos_subport_id, hqos_pipe_id, 
                                      user->tc_queue_mode[tc] == HQOS_TC_QUEUE_MODE_SP ?
                                           tc : HQOS_SCHED_TRAFFIC_CLASS_BE + tc);

    vlib_buffer_hqos_tc_set(p, tc);
    vlib_buffer_hqos_color_set(p, color);
    vlib_buffer_hqos_queue_set(p, hqos_queue_id);

    result->fifo = hqos_port_fifo;

trace:
    result->trace.state = state;
    if (PREDICT_FALSE (p->flags & VLIB_BUFFER_IS_TRACED))
    {
        result->trace.tx_sw_if_index = vnet_buffer (p)->sw_if_index[VLIB_TX];
        result->trace.actual_tx_sw_if_index = sw_if_index;
        result->trace.tc = tc;
        result->trace.user_id = user_id;
        result->trace.user_group_id = user_group_id;
        result->trace.color = color;
        result->trace.hqos_port_id = hqos_port_id;
        result->trace.hqos_subport_id = hqos_subport_id;
        result->trace.hqos_pipe_id = hqos_pipe_id;
        result->trace.hqos_queue_id = hqos_queue_id;
    }
}

static_always_inline void
hqos_preprocess_flush_run (vlib_main_t *vm, vlib_node_runtime_t *node,
                           hqos_classification_result_t *results, u32 first,
                           u32 count, hqos_fifo_t *fifo, u32 *throught_num,
                           u32 *throught_from, u16 *throught_nexts)
{
  vlib_buffer_t *packets[HQOS_PREPROCESS_CHUNK];
  u32 i, n_ok;

  for (i = 0; i < count; i++)
    {
      hqos_classification_result_t *r = &results[first + i];
      vlib_buffer_t *p = r->buffer;

      packets[i] = p;
      r->error = node->errors[HQOS_ERROR_INTO_HQOS];
      p->error = r->error;
      if (PREDICT_FALSE (p->flags & VLIB_BUFFER_IS_TRACED))
        r->trace_dst = hqos_preprocess_add_trace (vm, node, p, &r->trace);
    }

  n_ok = hqos_fifo_enqueue_mp (fifo, count, (void *) packets);
  for (i = n_ok; i < count; i++)
    {
      hqos_classification_result_t *r = &results[first + i];
      vlib_buffer_t *p = r->buffer;

      r->trace.state = HQOS_ERROR_INTO_HQOS_QUEUE_FULL;
      if (r->trace_dst)
        r->trace_dst->state = HQOS_ERROR_INTO_HQOS_QUEUE_FULL;
      r->error = node->errors[HQOS_ERROR_INTO_HQOS_QUEUE_FULL];
      r->next = HQOS_PREPROCESS_NEXT_ERROR_DROP;
      p->error = r->error;
      throught_from[*throught_num] = vlib_get_buffer_index (vm, p);
      throught_nexts[*throught_num] = r->next;
      (*throught_num)++;
    }
}

VLIB_NODE_FN (hqos_preprocess_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
    u32 *from;
    vlib_buffer_t *bufs[VLIB_FRAME_SIZE];
    hqos_classification_result_t results[HQOS_PREPROCESS_CHUNK];

    u32 throught_num = 0;
    u32 throught_from[VLIB_FRAME_SIZE];
    u16 throught_nexts[VLIB_FRAME_SIZE];
    u32 offset = 0;

    from = vlib_frame_vector_args (frame);
    vlib_get_buffers (vm, from, bufs, frame->n_vectors);

    while (offset < frame->n_vectors)
      {
        u32 n_classified =
          clib_min (frame->n_vectors - offset, HQOS_PREPROCESS_CHUNK);
        u32 i;

        for (i = 0; i < n_classified; i++)
          {
            if (i + 4 < n_classified)
              vlib_prefetch_buffer_header (bufs[offset + i + 4], STORE);
            hqos_classification_proc (vm, node, bufs[offset + i],
                                      &results[i]);
          }

        i = 0;
        while (i < n_classified)
          {
            u32 first = i;
            hqos_port_fifo_t *port_fifo = results[i].fifo;

            if (port_fifo == NULL)
              {
                hqos_classification_result_t *r = &results[i];
                vlib_buffer_t *p = r->buffer;

                p->error = r->error;
                throught_from[throught_num] = vlib_get_buffer_index (vm, p);
                throught_nexts[throught_num] = r->next;
                throught_num++;
                if (PREDICT_FALSE (p->flags & VLIB_BUFFER_IS_TRACED))
                  hqos_preprocess_add_trace (vm, node, p, &r->trace);
                i++;
                continue;
              }

            i++;
            while (i < n_classified && results[i].fifo == port_fifo)
              i++;
            hqos_preprocess_flush_run (vm, node, results, first, i - first,
                                       port_fifo->in_fifo, &throught_num,
                                       throught_from, throught_nexts);
          }

        offset += n_classified;
      }

    vlib_buffer_enqueue_to_next (vm, node, throught_from, throught_nexts,
                                 throught_num);

    return frame->n_vectors;
}

VLIB_REGISTER_NODE (hqos_preprocess_node) = {
  .name = "hqos-preprocess",
  .vector_size = sizeof (u32),
  .format_trace = format_hqos_preprocess_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,

  .n_errors = HQOS_N_ERROR,
  .error_counters = hqos_error_counters,

  .n_next_nodes = HQOS_PREPROCESS_N_NEXT,
  .next_nodes = {
      [HQOS_PREPROCESS_NEXT_ERROR_DROP] = "error-drop",
  },
};

VNET_FEATURE_INIT (hqos_preprocess_feature, static) = {
  .arc_name = "interface-output",
  .node_name = "hqos-preprocess",
  .runs_after = VNET_FEATURES ("nsim-output-feature", "mactime-tx", "isolation_group",
                               "flowprobe-output-l2", "ct6-in2out", "policer-output",
                               "stats-collect-tx", "ipsec-if-output", "span-output"),
  .runs_before = VNET_FEATURES ("interface-output-arc-end"),
};
