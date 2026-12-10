/* SPDX-License-Identifier: Apache-2.0 */

#include <vlib/vlib.h>
#include <vnet/buffer.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/qinq.h>
#include <vnet/feature/feature.h>
#include <vnet/fib/fib_table.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip4.h>
#include <vnet/ip/ip6.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/ip/reass/ip4_sv_reass.h>
#include <vnet/ip/reass/ip6_sv_reass.h>
#include <vnet/arp/arp.h>
#include <vnet/llc/llc.h>
#include <vnet/l2/l2_fib.h>
#include <vnet/l2/l2_input.h>
#include <vnet/osi/osi.h>
#include <vnet/udp/udp_local.h>
#include <vnet/session/session_lookup.h>

#include <linux-cp/lcp.api_enum.h>
#include <linux-cp/lcp_interface.h>
#include <linux-cp/lcp_match.h>
#include <linux-cp/lcp_match_inlines.h>
#include <linux-cp/lcp_punt.h>
#include <linux-cp/lcp_stats.h>

u16 *bpdu_drop;

static_always_inline bool
lcp_trap_is_ndp (vl_api_lcp_trap_type_t trap_type)
{
  return trap_type == LCP_TRAP_IPV6_NEIGHBOR_DISCOVERY ||
	 trap_type == LCP_TRAP_IPV6_NEIGHBOR_SOLICITATION ||
	 trap_type == LCP_TRAP_IPV6_NEIGHBOR_ADVERTISEMENT;
}

/* DHCP packets addressed to a bridge-domain BVI are routed/local traffic.
 * Do not let the earlier l2-input feature claim them as DHCP_L2; the local
 * IP feature will classify them as DHCP/DHCPV6 after the BVI handoff. */
static_always_inline bool
lcp_l2_dhcp_is_bvi_bound (vlib_buffer_t *b,
			  vl_api_lcp_trap_type_t trap_type)
{
  ethernet_header_t *eh;
  l2fib_entry_result_t result = { .raw = 0 };
  clib_bihash_kv_8_8_t lookup;

  if (trap_type != LCP_TRAP_DHCP_L2 &&
      trap_type != LCP_TRAP_DHCPV6_L2)
    return false;

  eh = vlib_buffer_get_current (b);
  lookup.key = l2fib_make_key (eh->dst_address,
			       vnet_buffer (b)->l2.bd_index);
  lookup.value = ~0ULL;
  if (clib_bihash_search_inline_8_8 (&l2fib_main.mac_table, &lookup) != 0)
    return false;

  result.raw = lookup.value;
  return l2fib_entry_result_is_set_BVI (&result);
}

#define foreach_lcp_ip4_producer_next                                    \
  _ (DROP, "error-drop")                                                \
  _ (PUNT, "linux-cp-copp-punt")

typedef enum
{
#define _(sym, node) LCP_IP4_PRODUCER_NEXT_##sym,
  foreach_lcp_ip4_producer_next
#undef _
  LCP_IP4_PRODUCER_N_NEXT,
} lcp_ip4_producer_next_t;

#define foreach_lcp_ip6_producer_next                                    \
  _ (DROP, "error-drop")                                                \
  _ (PUNT, "linux-cp-copp-punt")

typedef enum
{
#define _(sym, node) LCP_IP6_PRODUCER_NEXT_##sym,
  foreach_lcp_ip6_producer_next
#undef _
  LCP_IP6_PRODUCER_N_NEXT,
} lcp_ip6_producer_next_t;

#define foreach_lcp_local_producer_next                                  \
  _ (DROP, "error-drop")                                                \
  _ (PUNT, "linux-cp-copp-punt")

typedef enum
{
#define _(sym, node) LCP_LOCAL_PRODUCER_NEXT_##sym,
  foreach_lcp_local_producer_next
#undef _
  LCP_LOCAL_PRODUCER_N_NEXT,
} lcp_local_producer_next_t;

typedef enum
{
  LCP_IP_ADAPTER_UNICAST,
  LCP_IP_ADAPTER_MULTICAST,
  LCP_IP_ADAPTER_LOCAL,
  LCP_IP_ADAPTER_LEGACY,
} lcp_ip_adapter_t;

typedef enum
{
  LCP_IP_ERROR_SV_METADATA_HIT,
  LCP_IP_ERROR_SV_METADATA_MISS,
  LCP_IP_N_ERROR,
} lcp_ip_error_t;

static char *lcp_ip_error_strings[] = {
  [LCP_IP_ERROR_SV_METADATA_HIT] = "local SV metadata query hit",
  [LCP_IP_ERROR_SV_METADATA_MISS] = "local SV metadata query fallback",
};

#define foreach_lcp_l2_feature_next                                      \
  _ (DROP, "error-drop")                                                \
  _ (PUNT, "linux-cp-l2-delivery")

typedef enum
{
#define _(sym, node) LCP_L2_FEATURE_NEXT_##sym,
  foreach_lcp_l2_feature_next
#undef _
  LCP_L2_FEATURE_N_NEXT,
} lcp_l2_feature_next_t;

#define foreach_lcp_l2_direct_next                                       \
  _ (DROP, "error-drop")                                                \
  _ (PUNT, "linux-cp-l2-delivery")                                     \
  _ (IO, "interface-output")

typedef enum
{
#define _(sym, node) LCP_L2_DIRECT_NEXT_##sym,
  foreach_lcp_l2_direct_next
#undef _
  LCP_L2_DIRECT_N_NEXT,
} lcp_l2_direct_next_t;

#define foreach_lcp_l2_delivery_next                                     \
  _ (DROP, "error-drop")                                                \
  _ (IO, "interface-output")

typedef enum
{
#define _(sym, node) LCP_L2_DELIVERY_NEXT_##sym,
  foreach_lcp_l2_delivery_next
#undef _
  LCP_L2_DELIVERY_N_NEXT,
} lcp_l2_delivery_next_t;

typedef struct
{
  u32 sw_if_index;
  u16 rule_id;
  u8 trap_id;
  u8 context;
  u8 llc_dsap;
  u8 llc_ssap;
  u8 llc_control;
  u8 osi_protocol;
  u8 isis_pdu_type;
  u8 metadata_source;
  u32 valid_fields;
} lcp_producer_trace_t;

static u8 *
format_lcp_producer_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t *vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t *node) = va_arg (*args, vlib_node_t *);
  lcp_producer_trace_t *t = va_arg (*args, lcp_producer_trace_t *);
  const lcp_match_rule_t *rule = lcp_match_rule_find (t->rule_id);

  return format (s, "linux-cp context 0x%x sw_if_index %u trap %u "
		 "matched-rule %s (%u) fields 0x%x llc %02x/%02x/%02x "
		 "osi %02x pdu %u metadata-source %u",
		 t->context, t->sw_if_index, t->trap_id,
		 rule ? rule->name : "unknown", t->rule_id, t->valid_fields,
		 t->llc_dsap, t->llc_ssap, t->llc_control, t->osi_protocol,
		 t->isis_pdu_type, t->metadata_source);
}

static_always_inline void
lcp_ip_metadata_from_buffer (vlib_buffer_t *b, bool is_ip6,
			     lcp_ip_metadata_t *metadata)
{
  metadata->ip_protocol = vnet_buffer (b)->ip.reass.ip_proto;
  metadata->l4_src_port =
    clib_net_to_host_u16 (vnet_buffer (b)->ip.reass.l4_src_port);
  metadata->l4_dst_port =
    clib_net_to_host_u16 (vnet_buffer (b)->ip.reass.l4_dst_port);
  metadata->icmp_type = vnet_buffer (b)->ip.reass.icmp_type_or_tcp_flags;
  metadata->l4_ports_valid =
    is_ip6 || !vnet_buffer (b)->ip.reass.l4_layer_truncated;
  metadata->icmp_type_valid = metadata->l4_ports_valid;
}

/* Is this IP protocol registered with a native VPP consumer (ESP, AH, GRE,
 * IPIP, ...) at ip4/ip6-local protocol dispatch?  Unregistered protocols
 * resolve to IP_LOCAL_NEXT_PUNT. */
static_always_inline bool
lcp_ip_local_proto_registered (u8 ip_protocol, bool is_ip6)
{
  ip_lookup_main_t *lm =
    is_ip6 ? &ip6_main.lookup_main : &ip4_main.lookup_main;

  return lm->local_next_by_ip_protocol[ip_protocol] != IP_LOCAL_NEXT_PUNT;
}

/* The legacy punt arc also carries forwarding exceptions. Classify BGP as
 * a local service only for destinations owned in the receiving VRF/link. */
static bool
lcp_bgp_destination_is_local (lcp_packet_view_t *view, bool is_ip6)
{
  if (is_ip6 && ip6_address_is_link_local_unicast (&view->dst_ip.ip6))
    {
      const ip6_address_t *local =
	ip6_get_link_local_address (view->rx_sw_if_index);
      return local && ip6_address_is_equal (local, &view->dst_ip.ip6);
    }

  u32 fib_index = fib_table_get_index_for_sw_if_index (
    is_ip6 ? FIB_PROTOCOL_IP6 : FIB_PROTOCOL_IP4, view->rx_sw_if_index);
  return fib_index != ~0 && ip_is_local (fib_index, &view->dst_ip, !is_ip6);
}

static_always_inline bool
lcp_ip_local_metadata_find (vlib_main_t *vm, vlib_buffer_t *b, bool is_ip6,
			    lcp_ip_metadata_t *metadata)
{
  if (is_ip6)
    {
      ip6_sv_reass_metadata_t sv;
      if (!ip6_sv_reass_find_metadata (vm, b, &sv))
	return false;
      metadata->ip_protocol = sv.ip_proto;
      metadata->l4_src_port = clib_net_to_host_u16 (sv.l4_src_port);
      metadata->l4_dst_port = clib_net_to_host_u16 (sv.l4_dst_port);
      metadata->icmp_type = sv.icmp_type_or_tcp_flags;
      metadata->l4_ports_valid =
	(sv.valid_fields & IP6_SV_REASS_METADATA_FIELD_L4_PORTS) != 0;
      metadata->icmp_type_valid =
	(sv.valid_fields & IP6_SV_REASS_METADATA_FIELD_ICMP_TYPE) != 0;
      return true;
    }
  else
    {
      ip4_sv_reass_metadata_t sv;
      if (!ip4_sv_reass_find_metadata (vm, b, &sv))
	return false;
      metadata->ip_protocol = sv.ip_proto;
      metadata->l4_src_port = clib_net_to_host_u16 (sv.l4_src_port);
      metadata->l4_dst_port = clib_net_to_host_u16 (sv.l4_dst_port);
      metadata->icmp_type = sv.icmp_type_or_tcp_flags;
      metadata->l4_ports_valid =
	(sv.valid_fields & IP4_SV_REASS_METADATA_FIELD_L4_PORTS) != 0;
      metadata->icmp_type_valid =
	(sv.valid_fields & IP4_SV_REASS_METADATA_FIELD_ICMP_TYPE) != 0;
      return true;
    }
}

static_always_inline uword
lcp_ip_producer_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
			vlib_frame_t *frame, u32 context,
			lcp_ip_adapter_t adapter, u32 drop_next, u32 punt_next)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u32 next_index = node->cached_next_index;
  u32 copies[VLIB_FRAME_SIZE];
  u32 n_copies = 0;

  while (n_left)
    {
      u32 *to_next, n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
      while (n_left && n_left_to_next)
	{
	  u32 bi = from[0], next, original_next;
	  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
	  lcp_action_result_t action_result;
	  lcp_packet_view_t view;
	  lcp_match_result_t result;
	  lcp_ip_metadata_t metadata = { 0 };
	  const lcp_ip_metadata_t *metadata_ptr = NULL;
	  u32 packet_context = context;
	  u8 metadata_source = 0;
	  bool parsed;

	  bool copp_processed = lcp_buffer_copp_processed (b);

	  vnet_feature_next (&original_next, b);
	  next = original_next;

	  /* device-input initializes freshly received buffers.  Graph adapters
	   * preserve an earlier decision; the legacy punt boundary consumes its
	   * marker before continuing toward Linux delivery. */
	  if (adapter == LCP_IP_ADAPTER_LEGACY && copp_processed)
	    {
	      lcp_buffer_clear_copp_processed (b);
	      vnet_buffer2 (b)->trap_id = LCP_TRAP_INVALID;
	    }
	  else if (!copp_processed)
	    vnet_buffer2 (b)->trap_id = LCP_TRAP_INVALID;

	  if (context == LCP_MATCH_CTX_LOCAL_IP46)
	    packet_context =
	      b->current_length &&
		(*(u8 *) vlib_buffer_get_current (b) >> 4) == 6 ?
		LCP_MATCH_CTX_LOCAL6 : LCP_MATCH_CTX_LOCAL4;
	  bool is_ip6 = packet_context == LCP_MATCH_CTX_IP6 ||
			packet_context == LCP_MATCH_CTX_LOCAL6;
	  bool shallow_enabled = lcp_copp_reassembly_metadata_valid (
	    vnet_buffer (b)->sw_if_index[VLIB_RX]);

	  if (adapter == LCP_IP_ADAPTER_UNICAST && shallow_enabled)
	    {
	      lcp_ip_metadata_from_buffer (b, is_ip6, &metadata);
	      metadata_ptr = &metadata;
	      metadata_source = 1;
	    }

	  /* Transit TCP/UDP that cannot match a CoPP rule stays on the
	   * forwarding path without parsing or zeroing the packet view. */
	  if (PREDICT_TRUE (!(b->flags & VLIB_BUFFER_IS_TRACED)) &&
	      (adapter == LCP_IP_ADAPTER_UNICAST ||
	       adapter == LCP_IP_ADAPTER_MULTICAST) &&
	      lcp_transport_can_skip (
		b, packet_context, false,
		adapter == LCP_IP_ADAPTER_MULTICAST, metadata_ptr))
	    {
	      to_next[0] = bi;
	      from++;
	      to_next++;
	      n_left--;
	      n_left_to_next--;
	      vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					       n_left_to_next, bi, next);
	      continue;
	    }

	  clib_memset (&view, 0, sizeof (view));
	  clib_memset (&result, 0, sizeof (result));
	  parsed = lcp_packet_parse_for_match (vm, b, packet_context, metadata_ptr,
                                  adapter == LCP_IP_ADAPTER_MULTICAST,
				  &view);
	  if (parsed && adapter == LCP_IP_ADAPTER_LOCAL && shallow_enabled &&
	      (view.state & LCP_MATCH_STATE_FRAGMENT))
	    {
	      if (lcp_ip_local_metadata_find (vm, b, is_ip6, &metadata))
		{
		  metadata_ptr = &metadata;
		  metadata_source = 2;
		  lcp_packet_view_apply_ip_metadata (&view, metadata_ptr);
		  vlib_node_increment_counter (vm, node->node_index,
					       LCP_IP_ERROR_SV_METADATA_HIT, 1);
		}
	      else
		vlib_node_increment_counter (vm, node->node_index,
					     LCP_IP_ERROR_SV_METADATA_MISS, 1);
	    }

	  /* A registered VPP UDP service owns this local packet. Generic
	   * IP2ME is a Linux fallback, not an override for native consumers
	   * such as DNS replies, IKE or WireGuard. Dedicated protocol rules
	   * remain eligible and retain their configured CoPP policy. */
	  if (parsed && adapter == LCP_IP_ADAPTER_LOCAL &&
	      view.ip_protocol == IP_PROTOCOL_UDP &&
	      (view.valid_fields & LCP_MATCH_FIELD_L4_PORTS) &&
	      udp_is_valid_dst_port (view.l4_dst_port, !is_ip6))
	    view.state &= ~LCP_MATCH_STATE_HOST_BOUND;

          if (parsed && adapter == LCP_IP_ADAPTER_LOCAL &&
             view.ip_protocol == IP_PROTOCOL_TCP &&
             (view.valid_fields & LCP_MATCH_FIELD_L4_PORTS) &&
             (view.state & LCP_MATCH_STATE_HOST_BOUND))
           {
             u32 fib_index = vnet_buffer (b)->ip.fib_index;
             u16 dst_port = clib_host_to_net_u16 (view.l4_dst_port);
             session_t *listener =
               is_ip6 ?
                 session_lookup_listener6 (fib_index, &view.dst_ip.ip6,
                                           dst_port, TRANSPORT_PROTO_TCP,
                                           1 /* use_wildcard */) :
                 session_lookup_listener4 (fib_index, &view.dst_ip.ip4,
                                           dst_port, TRANSPORT_PROTO_TCP,
                                           1 /* use_wildcard */);
             if (listener)
               view.state &= ~LCP_MATCH_STATE_HOST_BOUND;
           }

          /* Only ESP is exempted from the generic IP2ME punt: when VPP has
           * an IPsec tunnel configured, the ESP protocol is registered to
           * ipsec4-tun-input and the packet must stay in VPP for decap.
           * All other protocols keep the Linux fallback behavior. */
          if (parsed && adapter == LCP_IP_ADAPTER_LOCAL &&
              (view.state & LCP_MATCH_STATE_HOST_BOUND) &&
              view.ip_protocol == IP_PROTOCOL_IPSEC_ESP &&
              lcp_ip_local_proto_registered (view.ip_protocol, is_ip6))
            view.state &= ~LCP_MATCH_STATE_HOST_BOUND;

	  if (adapter == LCP_IP_ADAPTER_LEGACY && !copp_processed && parsed &&
	      view.ip_protocol == IP_PROTOCOL_TCP &&
	      (view.valid_fields & LCP_MATCH_FIELD_L4_PORTS) &&
	      (view.l4_src_port == IP_PORT_BGP ||
	       view.l4_dst_port == IP_PORT_BGP) &&
	      !lcp_bgp_destination_is_local (&view, is_ip6))
	    parsed = false;

	  if (!copp_processed && vnet_buffer2 (b)->trap_id == LCP_TRAP_INVALID &&
	      parsed &&
	      lcp_match_select (&view, &result))
	    {
	      if (!lcp_buffer_set_trap_id (b, result.trap_type))
		next = drop_next;
	      else
		{
		  action_result = lcp_punt_process_with_default (
		    vm, b, lcp_legacy_action (result.trap_type));
		  switch (action_result.disposition)
		    {
		    case LCP_DISPOSITION_DROP:
		      next = drop_next;
		      break;
		    case LCP_DISPOSITION_FORWARD:
		    case LCP_DISPOSITION_COPY:
		      next = original_next;
		      /* The CPU copy carries the trap id; the original must continue
		       * through the feature arc without a stale punt marker. */
		      lcp_buffer_mark_copp_processed (b);
		      break;
		    case LCP_DISPOSITION_TRAP:
		      next = punt_next;
		      break;
		    }
		  if (action_result.cpu_bi != LCP_PUNT_BUFFER_INVALID)
		    {
		      /* The Linux copy owns NDP processing.  Mark only the
		       * original packet so VPP suppresses duplicate replies/punts. */
		      if (lcp_trap_is_ndp (result.trap_type))
			vnet_buffer2 (b)->lcp_host_copy_done = 1;
		      copies[n_copies++] = action_result.cpu_bi;
		    }
		}
	    }

	  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      lcp_producer_trace_t *t =
		vlib_add_trace (vm, node, b, sizeof (*t));

	      t->sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
	      t->trap_id = result.trap_type;
	      t->rule_id = result.evidence_rule_id;
	      t->context = packet_context;
	      t->metadata_source = metadata_source;
	      t->valid_fields = view.valid_fields;
	    }

	  to_next[0] = bi;
	  from++;
	  to_next++;
	  n_left--;
	  n_left_to_next--;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi, next);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (n_copies)
    vlib_buffer_enqueue_to_single_next (vm, node, copies,
					punt_next, n_copies);
  return frame->n_vectors;
}

VLIB_NODE_FN (lcp_copp_input_init_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *buffers = vlib_frame_vector_args (frame);
  u16 nexts[VLIB_FRAME_SIZE];
  u32 n = frame->n_vectors;
  u32 i;

  if (PREDICT_TRUE (n > 0))
    {
      vlib_buffer_t *b0 = vlib_get_buffer (vm, buffers[0]);
      u32 cfg0 = b0->current_config_index;
      u32 same = 1;

      for (i = 1; i < n; i++)
	{
	  if (vlib_get_buffer (vm, buffers[i])->current_config_index != cfg0)
	    {
	      same = 0;
	      break;
	    }
	}

      if (PREDICT_TRUE (same))
	{
	  u32 next0;
	  u32 new_cfg;

	  vnet_buffer2 (b0)->lcp_host_copy_done = 0;
	  vnet_buffer2 (b0)->trap_id = LCP_TRAP_INVALID;
	  vnet_feature_next (&next0, b0);
	  new_cfg = b0->current_config_index;
	  nexts[0] = next0;
	  for (i = 1; i < n; i++)
	    {
	      vlib_buffer_t *b = vlib_get_buffer (vm, buffers[i]);
	      vnet_buffer2 (b)->lcp_host_copy_done = 0;
	      vnet_buffer2 (b)->trap_id = LCP_TRAP_INVALID;
	      b->current_config_index = new_cfg;
	      nexts[i] = next0;
	    }
	  vlib_buffer_enqueue_to_next (vm, node, buffers, nexts, n);
	  return n;
	}
    }

  for (i = 0; i < n; i++)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, buffers[i]);
      u32 next;

      vnet_buffer2 (b)->lcp_host_copy_done = 0;
      vnet_buffer2 (b)->trap_id = LCP_TRAP_INVALID;
      vnet_feature_next (&next, b);
      nexts[i] = next;
    }

  vlib_buffer_enqueue_to_next (vm, node, buffers, nexts, n);
  return n;
}

VLIB_NODE_FN (lcp_ip4_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_ip_producer_inline (vm, node, frame, LCP_MATCH_CTX_IP4,
				 LCP_IP_ADAPTER_UNICAST,
				 LCP_IP4_PRODUCER_NEXT_DROP,
				 LCP_IP4_PRODUCER_NEXT_PUNT);
}

VLIB_NODE_FN (lcp_ip4_multicast_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_ip_producer_inline (vm, node, frame, LCP_MATCH_CTX_IP4,
				 LCP_IP_ADAPTER_MULTICAST,
				 LCP_IP4_PRODUCER_NEXT_DROP,
				 LCP_IP4_PRODUCER_NEXT_PUNT);
}

VLIB_NODE_FN (lcp_ip6_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_ip_producer_inline (vm, node, frame, LCP_MATCH_CTX_IP6,
				 LCP_IP_ADAPTER_UNICAST,
				 LCP_IP6_PRODUCER_NEXT_DROP,
				 LCP_IP6_PRODUCER_NEXT_PUNT);
}

VLIB_NODE_FN (lcp_ip6_multicast_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_ip_producer_inline (vm, node, frame, LCP_MATCH_CTX_IP6,
				 LCP_IP_ADAPTER_MULTICAST,
				 LCP_IP6_PRODUCER_NEXT_DROP,
				 LCP_IP6_PRODUCER_NEXT_PUNT);
}

VLIB_NODE_FN (lcp_local_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_ip_producer_inline (vm, node, frame, LCP_MATCH_CTX_LOCAL_IP46,
				 LCP_IP_ADAPTER_LEGACY,
				 LCP_LOCAL_PRODUCER_NEXT_DROP,
				 LCP_LOCAL_PRODUCER_NEXT_PUNT);
}

VLIB_NODE_FN (lcp_ip4_local_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_ip_producer_inline (vm, node, frame, LCP_MATCH_CTX_LOCAL4,
				 LCP_IP_ADAPTER_LOCAL,
				 LCP_LOCAL_PRODUCER_NEXT_DROP,
				 LCP_LOCAL_PRODUCER_NEXT_PUNT);
}

VLIB_NODE_FN (lcp_ip6_local_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_ip_producer_inline (vm, node, frame, LCP_MATCH_CTX_LOCAL6,
				 LCP_IP_ADAPTER_LOCAL,
				 LCP_LOCAL_PRODUCER_NEXT_DROP,
				 LCP_LOCAL_PRODUCER_NEXT_PUNT);
}

VLIB_REGISTER_NODE (lcp_copp_input_init_node) = {
  .name = "linux-cp-copp-input-init",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
};

VLIB_REGISTER_NODE (lcp_ip4_producer_node) = {
  .name = "linux-cp-ip4-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_IP4_PRODUCER_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_IP4_PRODUCER_NEXT_##sym] = node,
    foreach_lcp_ip4_producer_next
#undef _
  },
};

VLIB_REGISTER_NODE (lcp_ip4_multicast_producer_node) = {
  .name = "linux-cp-ip4-multicast-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_IP4_PRODUCER_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_IP4_PRODUCER_NEXT_##sym] = node,
    foreach_lcp_ip4_producer_next
#undef _
  },
};

VLIB_REGISTER_NODE (lcp_ip6_producer_node) = {
  .name = "linux-cp-ip6-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_IP6_PRODUCER_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_IP6_PRODUCER_NEXT_##sym] = node,
    foreach_lcp_ip6_producer_next
#undef _
  },
};

VLIB_REGISTER_NODE (lcp_ip6_multicast_producer_node) = {
  .name = "linux-cp-ip6-multicast-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_IP6_PRODUCER_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_IP6_PRODUCER_NEXT_##sym] = node,
    foreach_lcp_ip6_producer_next
#undef _
  },
};

VLIB_REGISTER_NODE (lcp_local_producer_node) = {
  .name = "linux-cp-local-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_LOCAL_PRODUCER_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_LOCAL_PRODUCER_NEXT_##sym] = node,
    foreach_lcp_local_producer_next
#undef _
  },
};

#define LCP_REGISTER_LOCAL_PRODUCER_NODE(node, node_name)                 \
  VLIB_REGISTER_NODE (node) = {                                          \
    .name = node_name, .vector_size = sizeof (u32),                       \
    .format_trace = format_lcp_producer_trace,                            \
    .type = VLIB_NODE_TYPE_INTERNAL,                                      \
    .n_errors = LCP_IP_N_ERROR,                                           \
    .error_strings = lcp_ip_error_strings,                                \
    .n_next_nodes = LCP_LOCAL_PRODUCER_N_NEXT,                            \
    .next_nodes = {                                                       \
      [LCP_LOCAL_PRODUCER_NEXT_DROP] = "error-drop",                     \
      [LCP_LOCAL_PRODUCER_NEXT_PUNT] = "linux-cp-copp-punt",             \
    },                                                                    \
  }

LCP_REGISTER_LOCAL_PRODUCER_NODE (lcp_ip4_local_producer_node,
				  "linux-cp-ip4-local-punt");
LCP_REGISTER_LOCAL_PRODUCER_NODE (lcp_ip6_local_producer_node,
				  "linux-cp-ip6-local-punt");
#undef LCP_REGISTER_LOCAL_PRODUCER_NODE

VNET_FEATURE_INIT (lcp_copp_input_init, static) = {
  .arc_name = "device-input",
  .node_name = "linux-cp-copp-input-init",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};

VNET_FEATURE_INIT (lcp_ip4_producer_uc, static) = {
  .arc_name = "ip4-unicast",
  .node_name = "linux-cp-ip4-punt",
  .runs_before = VNET_FEATURES ("ip4-not-enabled"),
  .runs_after = VNET_FEATURES ("ip4-sv-reassembly-feature"),
};
VNET_FEATURE_INIT (lcp_ip4_producer_mc, static) = {
  .arc_name = "ip4-multicast",
  .node_name = "linux-cp-ip4-multicast-punt",
  .runs_before = VNET_FEATURES ("ip4-not-enabled"),
};
VNET_FEATURE_INIT (lcp_ip6_producer_uc, static) = {
  .arc_name = "ip6-unicast",
  .node_name = "linux-cp-ip6-punt",
  .runs_before = VNET_FEATURES ("ip6-not-enabled"),
  .runs_after = VNET_FEATURES ("ip6-sv-reassembly-feature"),
};
VNET_FEATURE_INIT (lcp_ip6_producer_mc, static) = {
  .arc_name = "ip6-multicast",
  .node_name = "linux-cp-ip6-multicast-punt",
  .runs_before = VNET_FEATURES ("ip6-not-enabled"),
};
VNET_FEATURE_INIT (lcp_local_ip4_feature, static) = {
  .arc_name = "ip4-punt",
  .node_name = "linux-cp-local-punt",
  .runs_before = VNET_FEATURES ("linux-cp-punt-l3", "ip4-punt-redirect"),
};
VNET_FEATURE_INIT (lcp_local_ip6_feature, static) = {
  .arc_name = "ip6-punt",
  .node_name = "linux-cp-local-punt",
  .runs_before = VNET_FEATURES ("linux-cp-punt-l3", "ip6-punt-redirect"),
};
VNET_FEATURE_INIT (lcp_local_ip4_classify_feature, static) = {
  .arc_name = "ip4-local",
  .node_name = "linux-cp-ip4-local-punt",
  .runs_after =
    VNET_FEATURES ("linux-cp-igmp-xc", "lb-local4-input", "syn-filter-4"),
  .runs_before = VNET_FEATURES ("ip4-local-end-of-arc"),
};
VNET_FEATURE_INIT (lcp_local_ip6_classify_feature, static) = {
  .arc_name = "ip6-local",
  .node_name = "linux-cp-ip6-local-punt",
  .runs_after = VNET_FEATURES ("lb-local6-input"),
  .runs_before = VNET_FEATURES ("ip6-local-end-of-arc"),
};

static_always_inline u32
lcp_l2_direct_rx_sw_if_index (vlib_buffer_t *b)
{
  u32 sw_if_index = qinq_buffer_rx_parent (b);

  if (sw_if_index != vnet_buffer (b)->sw_if_index[VLIB_RX])
    {
      vnet_buffer (b)->sw_if_index[VLIB_RX] = sw_if_index;
      return sw_if_index;
    }

  if ((b->flags & VLIB_BUFFER_NOT_PHY_INTF) &&
      vnet_buffer2 (b)->l2_rx_sw_if_index != 0 &&
      vnet_buffer2 (b)->l2_rx_sw_if_index != ~0)
    {
      sw_if_index = vnet_buffer2 (b)->l2_rx_sw_if_index;
      vnet_buffer2 (b)->l2_rx_sw_if_index = ~0;
      vnet_buffer (b)->sw_if_index[VLIB_RX] = sw_if_index;
    }
  return sw_if_index;
}

VLIB_NODE_FN (lcp_l2_delivery_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u32 next_index = node->cached_next_index;

  while (n_left)
    {
      u32 *to_next, n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
      while (n_left && n_left_to_next)
	{
	  u32 bi = from[0], next = LCP_L2_DELIVERY_NEXT_DROP;
	  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
	  u32 delivery_sw_if_index;
#ifdef SUPPORT_LCP_VLAN_TAG_ACT
	  u8 is_qinq = qinq_buffer_matches_rx (b);
#endif
	  delivery_sw_if_index = lcp_l2_direct_rx_sw_if_index (b);
	  index_t lipi = lcp_itf_pair_find_by_phy (delivery_sw_if_index);
	  lcp_itf_pair_t *lip = lcp_itf_pair_get (lipi);

	  if (lip)
	    {
	      word len = (u8 *) vlib_buffer_get_current (b) -
			 (u8 *) ethernet_buffer_get_header (b);
	      vnet_buffer (b)->sw_if_index[VLIB_TX] = lip->lip_host_sw_if_index;
	      vlib_buffer_advance (b, -len);
#ifdef SUPPORT_LCP_VLAN_TAG_ACT
	      if (!is_qinq)
		lcp_itf_host_vlan_tag_process (lip, b);
#endif
	      if (lcp_cpu_branch_pass (vm, b) ||
		  vnet_buffer2 (b)->trap_id == LCP_TRAP_INVALID)
		next = LCP_L2_DELIVERY_NEXT_IO;
	    }
	  else if (vnet_buffer2 (b)->trap_id != 0)
	    lcp_stats_increment (vm, vnet_buffer2 (b)->trap_id,
				 LCP_STATS_DELIVERY_DROP);

	  to_next[0] = bi;
	  from++;
	  to_next++;
	  n_left--;
	  n_left_to_next--;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi, next);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (lcp_l2_delivery_node) = {
  .name = "linux-cp-l2-delivery",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_L2_DELIVERY_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_L2_DELIVERY_NEXT_##sym] = node,
    foreach_lcp_l2_delivery_next
#undef _
  },
};

static_always_inline bool
lcp_l2_vrrp_needs_punt (vlib_buffer_t *b, vl_api_lcp_trap_type_t trap_type)
{
  if (trap_type != LCP_TRAP_VRRP && trap_type != LCP_TRAP_VRRPV6)
    return false;

  /* The generic L2 CoPP feature runs first when enabled. */
  if (vnet_buffer2 (b)->trap_id == (trap_type | LCP_TRAP_PROCESSED_FLAG))
    return false;

  u32 rx = vnet_buffer (b)->sw_if_index[VLIB_RX];
  const l2_input_config_t *input = vec_elt_at_index (l2input_main.configs, rx);
  if (!l2_input_is_bridge (input))
    return false;

  const l2_bridge_domain_t *bd =
    l2input_bd_config_from_index (&l2input_main, input->bd_index);
  return bd && bd->bvi_sw_if_index != ~0;
}

static_always_inline uword
lcp_l2_producer_inline (vlib_main_t *vm, vlib_node_runtime_t *node,
			vlib_frame_t *frame, bool is_feature, bool fail_closed,
			bool vrrp_only)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u32 next_index = node->cached_next_index;
  u32 copies[VLIB_FRAME_SIZE];
  u32 n_copies = 0;
  u32 drop_next = is_feature ? LCP_L2_FEATURE_NEXT_DROP :
			       LCP_L2_DIRECT_NEXT_DROP;
  u32 punt_next = is_feature ? LCP_L2_FEATURE_NEXT_PUNT :
			       LCP_L2_DIRECT_NEXT_PUNT;

  while (n_left)
    {
      u32 *to_next, n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
      while (n_left && n_left_to_next)
	{
	  u32 bi = from[0], next = drop_next, original_next = drop_next;
	  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
	  lcp_action_result_t action_result;
	  u32 context = LCP_MATCH_CTX_L2_DIRECT;
	  lcp_packet_view_t view;
	  lcp_match_result_t result = { 0 };

	  if (is_feature)
	    {
	      u32 l2_len = vnet_buffer (b)->l2.l2_len;
	      u8 *ip;

	      vnet_feature_next (&original_next, b);
	      next = original_next;
	      if (l2_len >= b->current_length)
		goto enqueue;
	      ip = (u8 *) vlib_buffer_get_current (b) + l2_len;
	      context = (*ip >> 4) == 6 ? LCP_MATCH_CTX_L2_IP6 :
					 LCP_MATCH_CTX_L2_IP4;
	    }
	  else
	    {
	      u32 rx_sw_if_index = lcp_l2_direct_rx_sw_if_index (b);
	      index_t lipi = lcp_itf_pair_find_by_host (rx_sw_if_index);
	      lcp_itf_pair_t *lip = lcp_itf_pair_get (lipi);

	      context = LCP_MATCH_CTX_L2_DIRECT;
	      if (lip)
		{
		  word len = (u8 *) vlib_buffer_get_current (b) -
			     (u8 *) ethernet_buffer_get_header (b);
		  if (lcp_packet_matches_egress_copp (
			vm, b, LCP_MATCH_CTX_L2_DIRECT, NULL))
		    lcp_set_max_tc (b);
		  vnet_buffer (b)->sw_if_index[VLIB_TX] =
		    lip->lip_phy_sw_if_index;
		  vlib_buffer_advance (b, -len);
		  next = LCP_L2_DIRECT_NEXT_IO;
		  goto enqueue;
		}
	    }

	  if (!vrrp_only)
	    vnet_buffer2 (b)->trap_id = LCP_TRAP_INVALID;
	  if (lcp_packet_parse_for_match (vm, b, context, NULL, false, &view) &&
	      lcp_match_select (&view, &result) &&
	      (!vrrp_only ||
	       lcp_l2_vrrp_needs_punt (b, result.trap_type)) &&
	      !lcp_l2_dhcp_is_bvi_bound (b, result.trap_type))
	    {
	      if (!is_feature && result.trap_type == LCP_TRAP_STP &&
		  view.rx_sw_if_index < vec_len (bpdu_drop) &&
		  bpdu_drop[view.rx_sw_if_index])
		goto enqueue;
	      if (!lcp_buffer_set_trap_id (b, result.trap_type))
		next = drop_next;
	      else
		{
		  action_result = lcp_punt_process_with_default (
		    vm, b, lcp_legacy_action (result.trap_type));
		  switch (action_result.disposition)
		    {
		    case LCP_DISPOSITION_DROP:
		      next = drop_next;
		      break;
		    case LCP_DISPOSITION_FORWARD:
		    case LCP_DISPOSITION_COPY:
		      next = original_next;
		      /* The CPU copy carries the trap id; the original must continue
		       * through the L2 feature arc without a stale punt marker. */
		      lcp_buffer_mark_copp_processed (b);
		      break;
		    case LCP_DISPOSITION_TRAP:
		      next = punt_next;
		      break;
		    }
		  if (action_result.cpu_bi != LCP_PUNT_BUFFER_INVALID)
		    {
		      /* NDP is classified on the L2 IPv6 feature arc.  Once its
		       * Linux copy exists, suppress duplicate VPP replies/punts. */
		      if (lcp_trap_is_ndp (result.trap_type))
			vnet_buffer2 (b)->lcp_host_copy_done = 1;
		      copies[n_copies++] = action_result.cpu_bi;
		    }
		}
	    }
	  else if (!is_feature && !fail_closed)
	    next = punt_next;

	enqueue:
	  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
	    {
	      lcp_producer_trace_t *t =
		vlib_add_trace (vm, node, b, sizeof (*t));

	      t->sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
	      t->trap_id = result.trap_type;
	  t->rule_id = result.evidence_rule_id;
	      t->context = context;
	      t->llc_dsap = view.llc_dsap;
	      t->llc_ssap = view.llc_ssap;
	      t->llc_control = view.llc_control;
	      t->osi_protocol = view.osi_protocol;
	      t->isis_pdu_type = view.isis_pdu_type;
	      t->valid_fields = view.valid_fields;
	    }
	  to_next[0] = bi;
	  from++;
	  to_next++;
	  n_left--;
	  n_left_to_next--;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi, next);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (n_copies)
    vlib_buffer_enqueue_to_single_next (vm, node, copies, punt_next,
					n_copies);
  return frame->n_vectors;
}

VLIB_NODE_FN (lcp_l2_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_l2_producer_inline (vm, node, frame, true, false, false);
}

VLIB_NODE_FN (lcp_l2_vrrp_producer_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_l2_producer_inline (vm, node, frame, true, false, true);
}

VLIB_NODE_FN (lcp_l2_direct_adapter_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_l2_producer_inline (vm, node, frame, false, false, false);
}

VLIB_NODE_FN (lcp_isis_direct_adapter_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  return lcp_l2_producer_inline (vm, node, frame, false, true, false);
}

VLIB_REGISTER_NODE (lcp_l2_producer_node) = {
  .name = "linux-cp-l2-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_L2_FEATURE_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_L2_FEATURE_NEXT_##sym] = node,
    foreach_lcp_l2_feature_next
#undef _
  },
};

VLIB_REGISTER_NODE (lcp_l2_vrrp_producer_node) = {
  .name = "linux-cp-l2-vrrp-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_L2_FEATURE_N_NEXT,
  .next_nodes = {
    [LCP_L2_FEATURE_NEXT_DROP] = "error-drop",
    [LCP_L2_FEATURE_NEXT_PUNT] = "linux-cp-l2-delivery",
  },
};

#define foreach_lcp_l2_nonip_punt_next                                   \
  _ (DROP, "error-drop")                                                \
  _ (PUNT, "linux-cp-l2-delivery")

typedef enum
{
#define _(sym, node) LCP_L2_NONIP_PUNT_NEXT_##sym,
  foreach_lcp_l2_nonip_punt_next
#undef _
  LCP_L2_NONIP_PUNT_N_NEXT,
} lcp_l2_nonip_punt_next_t;

/*
 * CoPP producer for non-IP traffic on the l2-input-nonip feature arc.
 *
 * The arc carries every non-IP frame received on bridge-domain ports
 * (ARP, tagged LLDP, LACP, PTP, EAPOL, STP, ...).  Untagged LLDP/BPDU are
 * diverted to the direct adapters at ethernet-input and never land here.
 *
 * Link-local control protocols are classified through the L2_DIRECT rules
 * and are TRAPped to Linux by default.  ARP is classified by opcode into
 * ARP_REQUEST/ARP_RESPONSE whose default CoPP action is COPY: a copy is
 * delivered to Linux while the original keeps walking the feature arc
 * (ACL, DAI, l2-flood) untouched.
 *
 * This node is ordered before acl-plugin-in-sai-nonip-l2 so that control
 * protocols reach the CPU even when an ACL bound to the port would drop
 * them.
 */
/*
 * Per-buffer worker for lcp_l2_nonip_punt_node.  Classifies the frame,
 * applies the CoPP action, appends any CPU copy to @copies, and returns
 * the next-node index for the original buffer.
 */
always_inline u32
lcp_l2_nonip_punt_buffer (vlib_main_t *vm, vlib_node_runtime_t *node,
                          vlib_buffer_t *b, u32 *copies, u32 *n_copies)
{
  lcp_action_result_t action_result;
  lcp_packet_view_t view = { 0 };
  lcp_match_result_t result = { 0 };
  vl_api_lcp_trap_type_t trap_id = LCP_TRAP_INVALID;
  u32 next, original_next;
  u32 l2_len;

  vnet_feature_next (&original_next, b);
  next = original_next;

  vnet_buffer2 (b)->trap_id = LCP_TRAP_INVALID;

  l2_len = vnet_buffer (b)->l2.l2_len;

  if (l2_len < b->current_length)
    {
      const u8 *current = vlib_buffer_get_current (b);
      u16 ethertype = clib_net_to_host_u16 (*(u16 *) (current + l2_len - 2));

      if (ethertype == ETHERNET_TYPE_ARP)
        {
          /* Classify ARP by opcode; the L2_DIRECT rules do not
           * cover ARP.  lcp_packet_parse (LCP_MATCH_CTX_ARP) expects
           * buffer current at the ARP header, while on this feature arc
           * current points at the L2 header; advance it temporarily. */
          if (b->current_length - l2_len >= sizeof (ethernet_arp_header_t))
            {
              vlib_buffer_advance (b, l2_len);
              if (lcp_packet_parse (vm, b, LCP_MATCH_CTX_ARP, NULL, &view) &&
                  lcp_match_select (&view, &result))
                trap_id = result.trap_type;
              vlib_buffer_advance (b, -(word) l2_len);
            }
        }
      else if (lcp_packet_parse_for_match (vm, b, LCP_MATCH_CTX_L2_DIRECT, NULL, false,
                                 &view) &&
               lcp_match_select (&view, &result))
        trap_id = result.trap_type;
    }

  if (trap_id != LCP_TRAP_INVALID && lcp_buffer_set_trap_id (b, trap_id))
    {
      action_result =
        lcp_punt_process_with_default (vm, b, lcp_legacy_action (trap_id));
      switch (action_result.disposition)
        {
        case LCP_DISPOSITION_DROP:
          next = LCP_L2_NONIP_PUNT_NEXT_DROP;
          break;
        case LCP_DISPOSITION_FORWARD:
          next = original_next;
          break;
        case LCP_DISPOSITION_COPY:
          next = original_next;
          /* The CPU copy carries the trap id; the original must
           * continue through the feature arc (ACL, DAI, l2-flood)
           * without a stale punt marker. */
          lcp_buffer_mark_copp_processed (b);
          break;
        case LCP_DISPOSITION_TRAP:
          next = LCP_L2_NONIP_PUNT_NEXT_PUNT;
          break;
        }
      if (action_result.cpu_bi != LCP_PUNT_BUFFER_INVALID)
        copies[(*n_copies)++] = action_result.cpu_bi;
    }

  if (PREDICT_FALSE (b->flags & VLIB_BUFFER_IS_TRACED))
    {
      lcp_producer_trace_t *t = vlib_add_trace (vm, node, b, sizeof (*t));

      t->sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
      t->trap_id = trap_id;
      t->rule_id = result.evidence_rule_id;
      t->context =
        view.context ? view.context : LCP_MATCH_CTX_L2_DIRECT;
      t->metadata_source = 0;
      t->llc_dsap = view.llc_dsap;
      t->llc_ssap = view.llc_ssap;
      t->llc_control = view.llc_control;
      t->osi_protocol = view.osi_protocol;
      t->isis_pdu_type = view.isis_pdu_type;
      t->valid_fields = view.valid_fields;
    }

  return next;
}

VLIB_NODE_FN (lcp_l2_nonip_punt_node) (vlib_main_t *vm,
              vlib_node_runtime_t *node,
              vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u32 next_index = node->cached_next_index;
  u32 copies[VLIB_FRAME_SIZE];
  u32 n_copies = 0;

  while (n_left)
    {
      u32 *to_next, n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left >= 8 && n_left_to_next >= 4)
        {
          u32 bi0, bi1, bi2, bi3;
          vlib_buffer_t *b0, *b1, *b2, *b3;
          u32 next0, next1, next2, next3;

          /* Prefetch the next quad of buffer headers. */
          vlib_prefetch_buffer_header (vlib_get_buffer (vm, from[4]), LOAD);
          vlib_prefetch_buffer_header (vlib_get_buffer (vm, from[5]), LOAD);
          vlib_prefetch_buffer_header (vlib_get_buffer (vm, from[6]), LOAD);
          vlib_prefetch_buffer_header (vlib_get_buffer (vm, from[7]), LOAD);

          bi0 = to_next[0] = from[0];
          bi1 = to_next[1] = from[1];
          bi2 = to_next[2] = from[2];
          bi3 = to_next[3] = from[3];

          b0 = vlib_get_buffer (vm, bi0);
          b1 = vlib_get_buffer (vm, bi1);
          b2 = vlib_get_buffer (vm, bi2);
          b3 = vlib_get_buffer (vm, bi3);

          next0 = lcp_l2_nonip_punt_buffer (vm, node, b0, copies, &n_copies);
          next1 = lcp_l2_nonip_punt_buffer (vm, node, b1, copies, &n_copies);
          next2 = lcp_l2_nonip_punt_buffer (vm, node, b2, copies, &n_copies);
          next3 = lcp_l2_nonip_punt_buffer (vm, node, b3, copies, &n_copies);

          from += 4;
          to_next += 4;
          n_left -= 4;
          n_left_to_next -= 4;

          vlib_validate_buffer_enqueue_x4 (vm, node, next_index, to_next,
                                           n_left_to_next, bi0, bi1, bi2,
                                           bi3, next0, next1, next2, next3);
        }

      while (n_left >= 4 && n_left_to_next >= 2)
        {
          u32 bi0, bi1;
          vlib_buffer_t *b0, *b1;
          u32 next0, next1;

          /* Prefetch the next pair of buffer headers. */
          vlib_prefetch_buffer_header (vlib_get_buffer (vm, from[2]), LOAD);
          vlib_prefetch_buffer_header (vlib_get_buffer (vm, from[3]), LOAD);

          bi0 = to_next[0] = from[0];
          bi1 = to_next[1] = from[1];

          b0 = vlib_get_buffer (vm, bi0);
          b1 = vlib_get_buffer (vm, bi1);

          next0 = lcp_l2_nonip_punt_buffer (vm, node, b0, copies, &n_copies);
          next1 = lcp_l2_nonip_punt_buffer (vm, node, b1, copies, &n_copies);

          from += 2;
          to_next += 2;
          n_left -= 2;
          n_left_to_next -= 2;

          vlib_validate_buffer_enqueue_x2 (vm, node, next_index, to_next,
                                           n_left_to_next, bi0, bi1, next0, next1);
        }

      while (n_left && n_left_to_next)
        {
          u32 bi0 = to_next[0] = from[0];
          vlib_buffer_t *b0 = vlib_get_buffer (vm, bi0);
          u32 next0 =
            lcp_l2_nonip_punt_buffer (vm, node, b0, copies, &n_copies);

          from++;
          to_next++;
          n_left--;
          n_left_to_next--;
          vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
                                           n_left_to_next, bi0, next0);
        }
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }

  if (n_copies)
    vlib_buffer_enqueue_to_single_next (vm, node, copies,
                                       LCP_L2_NONIP_PUNT_NEXT_PUNT, n_copies);
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (lcp_l2_nonip_punt_node) = {
  .name = "linux-cp-l2-nonip-punt",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_L2_NONIP_PUNT_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_L2_NONIP_PUNT_NEXT_##sym] = node,
    foreach_lcp_l2_nonip_punt_next
#undef _
  },
};

VNET_FEATURE_INIT (lcp_l2_nonip_punt_feat, static) = {
  .arc_name = "l2-input-nonip",
  .node_name = "linux-cp-l2-nonip-punt",
  .runs_before = VNET_FEATURES ("acl-plugin-in-sai-nonip-l2"),
};

VLIB_REGISTER_NODE (lcp_l2_direct_adapter_node) = {
  .name = "linux-cp-l2-direct-adapter",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_L2_DIRECT_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_L2_DIRECT_NEXT_##sym] = node,
    foreach_lcp_l2_direct_next
#undef _
  },
};

VLIB_REGISTER_NODE (lcp_isis_direct_adapter_node) = {
  .name = "linux-cp-isis-adapter",
  .vector_size = sizeof (u32),
  .format_trace = format_lcp_producer_trace,
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = LCP_L2_DIRECT_N_NEXT,
  .next_nodes = {
#define _(sym, node) [LCP_L2_DIRECT_NEXT_##sym] = node,
    foreach_lcp_l2_direct_next
#undef _
  },
};

VNET_FEATURE_INIT (lcp_l2_ip4_feature, static) = {
  .arc_name = "l2-input-ip4",
  .node_name = "linux-cp-l2-punt",
  .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),
};
VNET_FEATURE_INIT (lcp_l2_ip6_feature, static) = {
  .arc_name = "l2-input-ip6",
  .node_name = "linux-cp-l2-punt",
  .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),
};

VNET_FEATURE_INIT (lcp_l2_vrrp_ip4_feature, static) = {
  .arc_name = "l2-input-ip4",
  .node_name = "linux-cp-l2-vrrp-punt",
  .runs_after = VNET_FEATURES ("linux-cp-l2-punt"),
  .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),
};

VNET_FEATURE_INIT (lcp_l2_vrrp_ip6_feature, static) = {
  .arc_name = "l2-input-ip6",
  .node_name = "linux-cp-l2-vrrp-punt",
  .runs_after = VNET_FEATURES ("linux-cp-l2-punt"),
  .runs_before = VNET_FEATURES ("l2-input-feat-arc-end"),
};

static clib_error_t *
lcp_producer_init (vlib_main_t *vm)
{
  ethernet_register_input_type (vm, ETHERNET_TYPE_802_1_LLDP,
				lcp_l2_direct_adapter_node.index);
  ethernet_register_input_type (vm, ETHERNET_TYPE_SLOW_PROTOCOLS,
				lcp_l2_direct_adapter_node.index);
  ethernet_register_input_type (vm, ETHERNET_TYPE_802_1X_AUTHENTICATION,
				lcp_l2_direct_adapter_node.index);
  ethernet_register_input_type (vm, ETHERNET_TYPE_PTP,
				lcp_l2_direct_adapter_node.index);
  llc_register_input_protocol (vm, LLC_PROTOCOL_bpdu,
			       lcp_l2_direct_adapter_node.index);
  osi_register_input_protocol (OSI_PROTOCOL_isis,
			       lcp_isis_direct_adapter_node.index);
  return 0;
}

VLIB_INIT_FUNCTION (lcp_producer_init) = {
  .runs_after = VLIB_INITS ("lcp_interface_init"),
};

VLIB_NODE_FN (lcp_igmp_xc_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  u32 *from = vlib_frame_vector_args (frame);
  u32 n_left = frame->n_vectors;
  u32 next_index = node->cached_next_index;

  while (n_left)
    {
      u32 *to_next, n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);
      while (n_left && n_left_to_next)
	{
	  u32 bi = from[0], next;
	  vlib_buffer_t *b = vlib_get_buffer (vm, bi);
	  ip4_header_t *ip4 = vlib_buffer_get_current (b);

	  vnet_feature_next (&next, b);
	  if (ip4->protocol == IP_PROTOCOL_IGMP)
	    {
	      index_t lipi = lcp_itf_pair_find_by_host (
		vnet_buffer (b)->sw_if_index[VLIB_RX]);
	      lcp_itf_pair_t *lip = lcp_itf_pair_get (lipi);

	      if (lip)
		{
		  word len = (u8 *) vlib_buffer_get_current (b) -
			     (u8 *) ethernet_buffer_get_header (b);
		  if (lcp_packet_matches_egress_copp (
			vm, b, LCP_MATCH_CTX_IP4, NULL))
		    lcp_set_max_tc (b);
		  vnet_buffer (b)->sw_if_index[VLIB_TX] =
		    lip->lip_phy_sw_if_index;
		  vlib_buffer_advance (b, -len);
		  next = 0;
		}
	    }

	  to_next[0] = bi;
	  from++;
	  to_next++;
	  n_left--;
	  n_left_to_next--;
	  vlib_validate_buffer_enqueue_x1 (vm, node, next_index, to_next,
					   n_left_to_next, bi, next);
	}
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
    }
  return frame->n_vectors;
}

VLIB_REGISTER_NODE (lcp_igmp_xc_node) = {
  .name = "linux-cp-igmp-xc",
  .vector_size = sizeof (u32),
  .type = VLIB_NODE_TYPE_INTERNAL,
  .n_next_nodes = 1,
  .next_nodes = { [0] = "interface-output" },
};
VNET_FEATURE_INIT (lcp_igmp_xc_feature, static) = {
  .arc_name = "ip4-local",
  .node_name = "linux-cp-igmp-xc",
};

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
