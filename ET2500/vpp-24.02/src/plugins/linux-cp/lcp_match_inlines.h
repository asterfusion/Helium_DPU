/* SPDX-License-Identifier: Apache-2.0 */

#ifndef included_lcp_match_inlines_h
#define included_lcp_match_inlines_h

#include <vlib/vlib.h>
#include <vnet/buffer.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <linux-cp/lcp_match.h>

/* Only plain on-wire TCP/UDP packets use this filter. Rules with no known
 * transport prerequisite keep the entire protocol eligible. */
typedef struct
{
  bool unrestricted;
  u8 *ports; /* bit 0: source, bit 1: destination */
} lcp_transport_filter_t;

typedef struct
{
  u16 *common;
  u16 *protocol[256];
  lcp_transport_filter_t transport[2]; /* TCP, UDP */
} lcp_rule_index_t;

extern lcp_rule_index_t *lcp_context_index[256];
extern lcp_transport_filter_t lcp_ip4_multicast_udp;

/* For a negative decision the current bytes must establish a plain,
 * nonfragmented packet. Uncertain, traced or partially parsed packets use
 * the same parser and arbitration as before. */
static_always_inline bool
lcp_transport_can_skip (vlib_buffer_t *b, u32 context, bool host_egress,
			bool multicast_arc, const lcp_ip_metadata_t *metadata)
{
  u32 key = context;
  if (host_egress && context == LCP_MATCH_CTX_IP4)
    key |= LCP_MATCH_CTX_LOCAL4;
  if (host_egress && context == LCP_MATCH_CTX_IP6)
    key |= LCP_MATCH_CTX_LOCAL6;
  if (key >= ARRAY_LEN (lcp_context_index) || !lcp_context_index[key])
    return false;

  const u8 *ip = vlib_buffer_get_current (b);
  u32 len = b->current_length;
  if (context == LCP_MATCH_CTX_L2_IP4 || context == LCP_MATCH_CTX_L2_IP6)
    {
      u32 l2 = vnet_buffer (b)->l2.l2_len;
      if (l2 >= len)
	return false;
      ip += l2;
      len -= l2;
    }

  u8 proto;
  bool ip4_group = false;
  u32 offset;
  if (context == LCP_MATCH_CTX_IP4 || context == LCP_MATCH_CTX_L2_IP4 ||
      context == LCP_MATCH_CTX_LOCAL4)
    {
      const ip4_header_t *h = (const void *) ip;
      if (len < sizeof (*h) || h->ip_version_and_header_length != 0x45 ||
	  ip4_get_fragment_offset (h) || ip4_get_fragment_more (h))
	return false;
      offset = sizeof (*h);
      len = clib_min (len, clib_net_to_host_u16 (h->length));
      proto = h->protocol;
      ip4_group = multicast_arc && ip4_address_is_multicast (&h->dst_address);
    }
  else if (context == LCP_MATCH_CTX_IP6 || context == LCP_MATCH_CTX_L2_IP6 ||
	   context == LCP_MATCH_CTX_LOCAL6)
    {
      const ip6_header_t *h = (const void *) ip;
      if (len < sizeof (*h) || (ip[0] >> 4) != 6)
	return false;
      offset = sizeof (*h);
      len = clib_min (len, offset + clib_net_to_host_u16 (h->payload_length));
      proto = h->protocol;
    }
  else
    return false;

  if ((proto != IP_PROTOCOL_TCP && proto != IP_PROTOCOL_UDP) ||
      len < offset + (proto == IP_PROTOCOL_TCP ? sizeof (tcp_header_t) :
						 sizeof (udp_header_t)) ||
      (metadata &&
       (metadata->ip_protocol != proto || !metadata->l4_ports_valid)))
    return false;
  const lcp_transport_filter_t *f =
    ip4_group && proto == IP_PROTOCOL_UDP ?
      &lcp_ip4_multicast_udp :
      &lcp_context_index[key]->transport[proto == IP_PROTOCOL_UDP];
  if (f->unrestricted)
    return false;
  if (!f->ports)
    return true;

  const udp_header_t *l4 = (const void *) (ip + offset);
  u16 src =
    metadata ? metadata->l4_src_port : clib_net_to_host_u16 (l4->src_port);
  u16 dst =
    metadata ? metadata->l4_dst_port : clib_net_to_host_u16 (l4->dst_port);
  u8 src_bits = src < vec_len (f->ports) ? f->ports[src] : 0;
  u8 dst_bits = dst < vec_len (f->ports) ? f->ports[dst] : 0;
  /* Outgoing replies are classified with both port orientations. */
  return host_egress ? !(src_bits | dst_bits) :
		       !((src_bits & 1) | (dst_bits & 2));
}

#endif /* included_lcp_match_inlines_h */
