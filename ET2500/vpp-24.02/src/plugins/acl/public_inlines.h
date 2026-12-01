/*
 * Copyright (c) 2018 Cisco and/or its affiliates.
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

#ifndef included_acl_inlines_h
#define included_acl_inlines_h

#include <stdint.h>

#include <vlib/unix/plugin.h>
#include <plugins/acl/acl.h>
#include <plugins/acl/fa_node.h>
#include <plugins/acl/hash_lookup_private.h>
#include <vppinfra/bihash_72_8.h>
#include <vppinfra/bihash_template.h>

#include <plugins/acl/exported_types.h>

#define LOAD_SYMBOL_FROM_PLUGIN_TO(p, s, st)                              \
({                                                                        \
    st = vlib_get_plugin_symbol(p, #s);                                    \
    if (!st)                                                               \
        return clib_error_return(0,                                       \
                "Plugin %s and/or symbol %s not found.", p, #s);          \
})

#define LOAD_SYMBOL(s) LOAD_SYMBOL_FROM_PLUGIN_TO("acl_plugin.so", s, s)

#define ACL_BIND_MAX_COUNTER    128

static inline clib_error_t * acl_plugin_exports_init (acl_plugin_methods_t *m)
{
    acl_plugin_methods_vtable_init_fn_t mvi;

    LOAD_SYMBOL_FROM_PLUGIN_TO("acl_plugin.so", acl_plugin_methods_vtable_init, mvi);
    return (mvi(m));
}

always_inline void *
get_ptr_to_offset (vlib_buffer_t * b0, int offset)
{
  u8 *p = vlib_buffer_get_current (b0) + offset;
  return p;
}

always_inline int
offset_within_packet (vlib_buffer_t * b0, int offset)
{
  /* For the purposes of this code, "within" means we have at least 8 bytes after it */
  return (offset <= (b0->current_length - 8));
}

always_inline int
offset_beyond_packet (vlib_buffer_t * b0, int offset)
{
  /* For the purposes of this code, "within" means we have at least 8 bytes after it */
  return (offset > (b0->current_length - 8));
}

always_inline void
acl_fill_5tuple_l2_data (acl_main_t * am, vlib_buffer_t * b0, int is_ip6,
		 int l2_offset, fa_5tuple_t * p5tuple_pkt)
{
    ethernet_header_t *mac_addr = vlib_buffer_get_current (b0) + l2_offset;

    if (is_ip6)
    {
        int ii;
        for(ii = 0; ii < 3; ii++)
        {
            p5tuple_pkt->l3_zero_pad_1[ii] = 0;
        }

        p5tuple_pkt->dscp_v6 = 0;
        clib_memcpy(&p5tuple_pkt->mac6_addr[0], mac_addr->src_address, 6);
        clib_memcpy(&p5tuple_pkt->mac6_addr[1], mac_addr->dst_address, 6);
    }
    else
    {
        int ii;
        for(ii = 0; ii < 27; ii++)
        {
            p5tuple_pkt->l3_zero_pad[ii] = 0;
        }

        p5tuple_pkt->dscp_v4 = 0;
        clib_memcpy(&p5tuple_pkt->mac4_addr[0], mac_addr->src_address, 6);
        clib_memcpy(&p5tuple_pkt->mac4_addr[1], mac_addr->dst_address, 6);
    }
}

always_inline void
acl_fill_5tuple_l3_data (acl_main_t * am, vlib_buffer_t * b0, int is_ip6,
		 int l3_offset, fa_5tuple_t * p5tuple_pkt)
{
  if (is_ip6)
    {
      ip6_header_t *ip6 = vlib_buffer_get_current (b0) + l3_offset;
      u32 ip_version_traffic_class_and_flow_label = ntohl(ip6->ip_version_traffic_class_and_flow_label);
      p5tuple_pkt->ip6_addr[0] = ip6->src_address;
      p5tuple_pkt->ip6_addr[1] = ip6->dst_address;
      p5tuple_pkt->dscp_v6 = (ip_version_traffic_class_and_flow_label & 0x0ff00000) >> 22;
    }
  else
    {
      ip4_header_t *ip4 = vlib_buffer_get_current (b0) + l3_offset;
      p5tuple_pkt->ip4_addr[0] = ip4->src_address;
      p5tuple_pkt->ip4_addr[1] = ip4->dst_address;
      p5tuple_pkt->dscp_v4 = (ip4->tos >> 2) & 0x3f;
    }
}

always_inline void
acl_fill_5tuple_l4_and_pkt_data (acl_main_t * am, u32 sw_if_index0, vlib_buffer_t * b0, int is_ip6, int is_input,
		 int l3_offset, fa_session_l4_key_t *p5tuple_l4, fa_packet_info_t *p5tuple_pkt)
{
  /* IP4 and IP6 protocol numbers of ICMP */
  static u8 icmp_protos_v4v6[] = { IP_PROTOCOL_ICMP, IP_PROTOCOL_ICMP6 };

  int l4_offset;
  u16 ports[2] = { 0 };
  u8 proto;

  u8 tmp_l4_flags = 0;
  fa_packet_info_t tmp_pkt = { .is_ip6 = is_ip6, .mask_type_index_lsb = ~0 };

  if (is_ip6)
    {
      ip6_header_t *ip6 = vlib_buffer_get_current (b0) + l3_offset;
      proto = ip6->protocol;

      l4_offset = l3_offset + sizeof (ip6_header_t);

      /* IP6 EH handling is here, increment l4_offset if needs to, update the proto */
      int need_skip_eh = clib_bitmap_get (am->fa_ipv6_known_eh_bitmap, proto);
      if (PREDICT_FALSE (need_skip_eh))
	{
	  while (need_skip_eh && offset_within_packet (b0, l4_offset))
	    {
	      /* Fragment header needs special handling */
	      if (PREDICT_FALSE(ACL_EH_FRAGMENT == proto))
	        {
	          proto = *(u8 *) get_ptr_to_offset (b0, l4_offset);
		  u16 frag_offset = *(u16 *) get_ptr_to_offset (b0, 2 + l4_offset);
		  frag_offset = clib_net_to_host_u16(frag_offset) >> 3;
		  if (frag_offset)
		    {
                      tmp_pkt.is_nonfirst_fragment = 1;
                      /* invalidate L4 offset so we don't try to find L4 info */
                      l4_offset += b0->current_length;
		    }
		  else
		    {
		      /* First fragment: skip the frag header and move on. */
		      l4_offset += 8;
		    }
		}
              else
                {
	          u8 nwords = *(u8 *) get_ptr_to_offset (b0, 1 + l4_offset);
	          proto = *(u8 *) get_ptr_to_offset (b0, l4_offset);
	          l4_offset += 8 * (1 + (u16) nwords);
                }
	      need_skip_eh =
		clib_bitmap_get (am->fa_ipv6_known_eh_bitmap, proto);
	    }
	}
    }
  else
    {
      ip4_header_t *ip4 = vlib_buffer_get_current (b0) + l3_offset;
      proto = ip4->protocol;
      l4_offset = l3_offset + ip4_header_bytes(ip4);

      /* non-initial fragments have non-zero offset */
      if (PREDICT_FALSE(ip4_get_fragment_offset(ip4)))
        {
          tmp_pkt.is_nonfirst_fragment = 1;
          /* invalidate L4 offset so we don't try to find L4 info */
          l4_offset += b0->current_length;
        }

    }
  tmp_l4_flags |= is_input ? FA_SK_L4_FLAG_IS_INPUT : 0;

  if (PREDICT_TRUE (offset_within_packet (b0, l4_offset)))
    {
      tcp_header_t *tcph = vlib_buffer_get_current (b0) + l4_offset;
      udp_header_t *udph = vlib_buffer_get_current (b0) + l4_offset;
      tmp_pkt.l4_valid = 1;

      if (PREDICT_FALSE(icmp_protos_v4v6[is_ip6] == proto))
	{
          icmp46_header_t *icmph = vlib_buffer_get_current (b0) + l4_offset;
	  ports[0] = icmph->type;
	  ports[1] = icmph->code;
          /* ICMP needs special handling */
          tmp_l4_flags |= FA_SK_L4_FLAG_IS_SLOWPATH;
	}
      else if (IP_PROTOCOL_TCP == proto)
	{
          ports[0] = clib_net_to_host_u16(tcph->src_port);
          ports[1] = clib_net_to_host_u16(tcph->dst_port);
	  tmp_pkt.tcp_flags = tcph->flags;
	  tmp_pkt.tcp_flags_valid = 1;
	}
      else if (IP_PROTOCOL_UDP == proto)
	{
          ports[0] = clib_net_to_host_u16(udph->src_port);
          ports[1] = clib_net_to_host_u16(udph->dst_port);
        }
      else
        {
          tmp_l4_flags |= FA_SK_L4_FLAG_IS_SLOWPATH;
        }
    }

  p5tuple_pkt->as_u64 = tmp_pkt.as_u64;

  fa_session_l4_key_t tmp_l4 = { .port = { ports[0], ports[1] },
                                 .proto = proto,
                                 .l4_flags = tmp_l4_flags,
                                 .lsb_of_sw_if_index = sw_if_index0 & 0xffff };

  p5tuple_l4->as_u64 = tmp_l4.as_u64;
}

always_inline void
acl_fill_5tuple (acl_main_t * am, u32 sw_if_index0, vlib_buffer_t * b0, int is_ip6,
		 int is_input, int is_l2_path, fa_5tuple_t * p5tuple_pkt)
{
  int l3_offset;
  int l2_offset;
  int no_l3_l4_flag = 0;

  if (is_l2_path)
    {
      l2_offset = 0;
      l3_offset = ethernet_buffer_header_size(b0);

      u16 ethertype = 0;
      ethernet_header_t *h0 = vlib_buffer_get_current (b0);
      u8 *l3h0 = (u8 *) h0 + vnet_buffer (b0)->l2.l2_len;
      ethertype = clib_net_to_host_u16(*((u16 *)(l3h0 - 2)));
      if ((ETHERNET_TYPE_IP6 != ethertype) && (ETHERNET_TYPE_IP4 != ethertype))
      {
          no_l3_l4_flag = 1;
      }
    }
  else
    {
      if (is_input)
      {
        l3_offset = 0;
        l2_offset = 0 - (vnet_buffer(b0)->l3_hdr_offset - vnet_buffer(b0)->l2_hdr_offset);
      }
      else
      {
        l2_offset = vnet_buffer(b0)->ip.save_rewrite_length - (vnet_buffer(b0)->l3_hdr_offset - vnet_buffer(b0)->l2_hdr_offset);
        l3_offset = vnet_buffer(b0)->ip.save_rewrite_length;
      }
    }

  /* key[0..3] contains src/dst address and is cleared/set below */
  /* Remainder of the key and per-packet non-key data */
  acl_fill_5tuple_l2_data(am, b0, is_ip6, l2_offset, p5tuple_pkt);
  if (0 == no_l3_l4_flag)
  {
      acl_fill_5tuple_l3_data(am, b0, is_ip6, l3_offset, p5tuple_pkt);
      acl_fill_5tuple_l4_and_pkt_data(am, sw_if_index0, b0, is_ip6, is_input, l3_offset, &p5tuple_pkt->l4, &p5tuple_pkt->pkt);
  }
}

always_inline void
acl_plugin_fill_5tuple_inline (void *p_acl_main, u32 lc_index, vlib_buffer_t * b0, int is_ip6,
		 int is_input, int is_l2_path, fa_5tuple_opaque_t * p5tuple_pkt)
{
  acl_main_t *am = p_acl_main;
  acl_fill_5tuple(am, 0, b0, is_ip6, is_input, is_l2_path, (fa_5tuple_t *)p5tuple_pkt);
}

always_inline int
fa_acl_match_mac_addr (mac_address_t *addr1, u8 *addr2, int prefixlen)
{
  if (prefixlen == 0)
    {
      return 1;
    }
    if (clib_memcmp (addr1, addr2, prefixlen))
	{
	  /* If the starting full bytes do not match, no point in bittwidling the thumbs further */
	  return 0;
	}

    return 1;
}


always_inline int
fa_acl_match_ip4_addr (ip4_address_t * addr1, ip4_address_t * addr2,
		   int prefixlen)
{
  if (prefixlen == 0)
    {
      /* match any always succeeds */
      return 1;
    }
      uint32_t a1 = clib_net_to_host_u32 (addr1->as_u32);
      uint32_t a2 = clib_net_to_host_u32 (addr2->as_u32);
      uint32_t mask0 = 0xffffffff - ((1 << (32 - prefixlen)) - 1);
      return (a1 & mask0) == a2;
}

always_inline int
fa_acl_match_ip6_addr (ip6_address_t * addr1, ip6_address_t * addr2,
		   int prefixlen)
{
  if (prefixlen == 0)
    {
      /* match any always succeeds */
      return 1;
    }
      if (memcmp (addr1, addr2, prefixlen / 8))
	{
	  /* If the starting full bytes do not match, no point in bittwidling the thumbs further */
	  return 0;
	}
      if (prefixlen % 8)
	{
	  u8 b1 = *((u8 *) addr1 + 1 + prefixlen / 8);
	  u8 b2 = *((u8 *) addr2 + 1 + prefixlen / 8);
	  u8 mask0 = (0xff - ((1 << (8 - (prefixlen % 8))) - 1));
	  return (b1 & mask0) == b2;
	}
      else
	{
	  /* The prefix fits into integer number of bytes, so nothing left to do */
	  return 1;
	}
}

always_inline int
fa_acl_match_port (u16 port, u16 port_first, u16 port_last, int is_ip6)
{
  return ((port >= port_first) && (port <= port_last));
}

always_inline int
single_acl_match_5tuple (acl_main_t * am, u32 acl_index, fa_5tuple_t * pkt_5tuple,
		  int is_ip6, u8 * r_action, u32 * r_acl_match_p,
		  u32 * r_rule_match_p, u32 * trace_bitmap)
{
  int i;
  acl_rule_t *r;
  acl_rule_t *acl_rules;

  if (pool_is_free_index (am->acls, acl_index))
    {
      if (r_acl_match_p)
	*r_acl_match_p = acl_index;
      if (r_rule_match_p)
	*r_rule_match_p = -1;
      /* the ACL does not exist but is used for policy. Block traffic. */
      return 0;
    }
  acl_rules = am->acls[acl_index].rules;
  for (i = 0; i < vec_len(acl_rules); i++)
    {
      r = &acl_rules[i];
      if (acl_rule_geo_resolution_failed (r))
	{
	  continue;
	}
      if (is_ip6 != r->is_ipv6)
	{
	  continue;
	}

      if (is_ip6) {
	if (!fa_acl_match_mac_addr(&pkt_5tuple->mac6_addr[1], r->dst_mac, r->dst_mac_len))
        {
  	      continue;
        }
  
        if (!fa_acl_match_mac_addr(&pkt_5tuple->mac6_addr[0], r->src_mac, r->src_mac_len))
        {
  	      continue;
        }
        if (!fa_acl_match_ip6_addr
	  (&pkt_5tuple->ip6_addr[1], &r->dst.ip6, r->dst_prefixlen))
	continue;
        if (!fa_acl_match_ip6_addr
	  (&pkt_5tuple->ip6_addr[0], &r->src.ip6, r->src_prefixlen))
	continue;
      } else {
	if (!fa_acl_match_mac_addr(&pkt_5tuple->mac4_addr[1], r->dst_mac, r->dst_mac_len))
        {
  	      continue;
        }
  
        if (!fa_acl_match_mac_addr(&pkt_5tuple->mac4_addr[0], r->src_mac, r->src_mac_len))
        {
  	      continue;
        }
        if (!fa_acl_match_ip4_addr
	  (&pkt_5tuple->ip4_addr[1], &r->dst.ip4, r->dst_prefixlen))
	continue;
        if (!fa_acl_match_ip4_addr
	  (&pkt_5tuple->ip4_addr[0], &r->src.ip4, r->src_prefixlen))
		continue;
	      }

	      if (r->geoip_cc_index != GEO_CFG &&
		  pkt_5tuple->geoip_cc_index != r->geoip_cc_index)
		continue;

	      if (r->geosite_cc_index != GEO_CFG &&
		  pkt_5tuple->geosite_cc_index != r->geosite_cc_index)
		continue;

	      if (r->proto)
		{
	  if (pkt_5tuple->l4.proto != r->proto)
	    continue;

          if (PREDICT_FALSE (pkt_5tuple->pkt.is_nonfirst_fragment &&
                     am->l4_match_nonfirst_fragment))
          {
            /* non-initial fragment with frag match configured - match this rule */
            *trace_bitmap |= 0x80000000;
            *r_action = r->is_permit;
            if (r_acl_match_p)
	      *r_acl_match_p = acl_index;
            if (r_rule_match_p)
	      *r_rule_match_p = i;
            return 1;
          }

	  /* A sanity check just to ensure we are about to match the ports extracted from the packet */
	  if (PREDICT_FALSE (!pkt_5tuple->pkt.l4_valid))
	    continue;

#ifdef FA_NODE_VERBOSE_DEBUG
	  clib_warning
	    ("ACL_FA_NODE_DBG acl %d rule %d pkt proto %d match rule %d",
	     acl_index, i, pkt_5tuple->l4.proto, r->proto);
#endif

	  if (!fa_acl_match_port
	      (pkt_5tuple->l4.port[0], r->src_port_or_type_first,
	       r->src_port_or_type_last, is_ip6))
	    continue;

#ifdef FA_NODE_VERBOSE_DEBUG
	  clib_warning
	    ("ACL_FA_NODE_DBG acl %d rule %d pkt sport %d match rule [%d..%d]",
	     acl_index, i, pkt_5tuple->l4.port[0], r->src_port_or_type_first,
	     r->src_port_or_type_last);
#endif

	  if (!fa_acl_match_port
	      (pkt_5tuple->l4.port[1], r->dst_port_or_code_first,
	       r->dst_port_or_code_last, is_ip6))
	    continue;

#ifdef FA_NODE_VERBOSE_DEBUG
	  clib_warning
	    ("ACL_FA_NODE_DBG acl %d rule %d pkt dport %d match rule [%d..%d]",
	     acl_index, i, pkt_5tuple->l4.port[1], r->dst_port_or_code_first,
	     r->dst_port_or_code_last);
#endif
	  if (pkt_5tuple->pkt.tcp_flags_valid
	      && ((pkt_5tuple->pkt.tcp_flags & r->tcp_flags_mask) !=
		  r->tcp_flags_value))
	    continue;
	}
      /* everything matches! */
#ifdef FA_NODE_VERBOSE_DEBUG
      clib_warning ("ACL_FA_NODE_DBG acl %d rule %d FULL-MATCH, action %d",
		    acl_index, i, r->is_permit);
#endif
      *r_action = r->is_permit;
      if (r_acl_match_p)
	*r_acl_match_p = acl_index;
      if (r_rule_match_p)
	*r_rule_match_p = i;
      return 1;
    }
  return 0;
}

always_inline int
single_acl_match_5tuple_sai (acl_main_t * am, u32 acl_index, fa_5tuple_t * pkt_5tuple,
		  int is_ip6, u8 * r_action, u32 * r_acl_match_p,
		  u32 * r_rule_match_p, u32 * trace_bitmap, match_rule_expand_t *r_expand)
{
  int i;
  acl_rule_t *r;
  acl_rule_t *acl_rules;

  if (pool_is_free_index (am->acls, acl_index))
    {
      if (r_acl_match_p)
	*r_acl_match_p = acl_index;
      if (r_rule_match_p)
	*r_rule_match_p = -1;
      /* the ACL does not exist but is used for policy. Block traffic. */
      return 0;
    }
  acl_rules = am->acls[acl_index].rules;
  for (i = 0; i < vec_len(acl_rules); i++)
    {
      r = &acl_rules[i];
      if (acl_rule_geo_resolution_failed (r))
	{
	  continue;
	}
      if (is_ip6 != r->is_ipv6)
	{
	  continue;
	}

      if (is_ip6) {
	if (!fa_acl_match_mac_addr(&pkt_5tuple->mac6_addr[1], r->dst_mac, r->dst_mac_len))
        {
          continue;
        }

        if (!fa_acl_match_mac_addr(&pkt_5tuple->mac6_addr[0], r->src_mac, r->src_mac_len))
        {
          continue;
        }
        if (!fa_acl_match_ip6_addr
	  (&pkt_5tuple->ip6_addr[1], &r->dst.ip6, r->dst_prefixlen))
	continue;
        if (!fa_acl_match_ip6_addr
	  (&pkt_5tuple->ip6_addr[0], &r->src.ip6, r->src_prefixlen))
	continue;
      } else {
	if (!fa_acl_match_mac_addr(&pkt_5tuple->mac4_addr[1], r->dst_mac, r->dst_mac_len))
        {
          continue;
        }

        if (!fa_acl_match_mac_addr(&pkt_5tuple->mac4_addr[0], r->src_mac, r->src_mac_len))
        {
          continue;
        }
        if (!fa_acl_match_ip4_addr
	  (&pkt_5tuple->ip4_addr[1], &r->dst.ip4, r->dst_prefixlen))
	continue;
        if (!fa_acl_match_ip4_addr
	  (&pkt_5tuple->ip4_addr[0], &r->src.ip4, r->src_prefixlen))
	continue;
      }

      if (r->proto)
	{
	  if (pkt_5tuple->l4.proto != r->proto)
	    continue;

          if (PREDICT_FALSE (pkt_5tuple->pkt.is_nonfirst_fragment &&
                     am->l4_match_nonfirst_fragment))
          {
            /* non-initial fragment with frag match configured - match this rule */
            *trace_bitmap |= 0x80000000;
            *r_action = r->is_permit;
            if (r_acl_match_p)
	      *r_acl_match_p = acl_index;
            if (r_rule_match_p)
	      *r_rule_match_p = i;
	            if (r_expand)
	            {
	                r_expand->action_expand_bitmap = r->action_expand_bitmap;
	                r_expand->policer_index = r->policer_index;
	                r_expand->set_tc_value = r->set_tc_value;
                r_expand->set_hqos_user_id = r->set_hqos_user_id;
                r_expand->set_hqos_guser_id = r->set_hqos_guser_id;
            }
            return 1;
          }

	  /* A sanity check just to ensure we are about to match the ports extracted from the packet */
	  if (PREDICT_FALSE (!pkt_5tuple->pkt.l4_valid))
	    continue;

#ifdef FA_NODE_VERBOSE_DEBUG
	  clib_warning
	    ("ACL_FA_NODE_DBG acl %d rule %d pkt proto %d match rule %d",
	     acl_index, i, pkt_5tuple->l4.proto, r->proto);
#endif

	  if (!fa_acl_match_port
	      (pkt_5tuple->l4.port[0], r->src_port_or_type_first,
	       r->src_port_or_type_last, is_ip6))
	    continue;

#ifdef FA_NODE_VERBOSE_DEBUG
	  clib_warning
	    ("ACL_FA_NODE_DBG acl %d rule %d pkt sport %d match rule [%d..%d]",
	     acl_index, i, pkt_5tuple->l4.port[0], r->src_port_or_type_first,
	     r->src_port_or_type_last);
#endif

	  if (!fa_acl_match_port
	      (pkt_5tuple->l4.port[1], r->dst_port_or_code_first,
	       r->dst_port_or_code_last, is_ip6))
	    continue;

#ifdef FA_NODE_VERBOSE_DEBUG
	  clib_warning
	    ("ACL_FA_NODE_DBG acl %d rule %d pkt dport %d match rule [%d..%d]",
	     acl_index, i, pkt_5tuple->l4.port[1], r->dst_port_or_code_first,
	     r->dst_port_or_code_last);
#endif
	  if (pkt_5tuple->pkt.tcp_flags_valid
	      && ((pkt_5tuple->pkt.tcp_flags & r->tcp_flags_mask) !=
		  r->tcp_flags_value))
	    continue;
	}
      /* everything matches! */
#ifdef FA_NODE_VERBOSE_DEBUG
      clib_warning ("ACL_FA_NODE_DBG acl %d rule %d FULL-MATCH, action %d",
		    acl_index, i, r->is_permit);
#endif
      *r_action = r->is_permit;
      if (r_acl_match_p)
	*r_acl_match_p = acl_index;
      if (r_rule_match_p)
	*r_rule_match_p = i;
	      if (r_expand)
	      {
	        r_expand->action_expand_bitmap = r->action_expand_bitmap;
	        r_expand->policer_index = r->policer_index;
        r_expand->set_tc_value = r->set_tc_value;
        r_expand->set_hqos_user_id = r->set_hqos_user_id;
        r_expand->set_hqos_guser_id = r->set_hqos_guser_id;
      }
      return 1;
    }
  return 0;
}

always_inline int
acl_plugin_single_acl_match_5tuple (void *p_acl_main, u32 acl_index, fa_5tuple_t * pkt_5tuple,
		  int is_ip6, u8 * r_action, u32 * r_acl_match_p,
		  u32 * r_rule_match_p, u32 * trace_bitmap)
{
  acl_main_t * am = p_acl_main;
  pkt_5tuple->geosite_cc_index = GEO_CFG;
  pkt_5tuple->geoip_cc_index = GEO_CFG;
  return single_acl_match_5tuple(am, acl_index, pkt_5tuple, is_ip6, r_action,
	                                 r_acl_match_p, r_rule_match_p, trace_bitmap);
}

always_inline int
linear_multi_acl_match_5tuple (void *p_acl_main, u32 lc_index, fa_5tuple_t * pkt_5tuple,
		       int is_ip6, u8 *r_action, u32 *acl_pos_p, u32 * acl_match_p,
		       u32 * rule_match_p, u32 * trace_bitmap)
{
  acl_main_t *am = p_acl_main;
  int i;
  u32 *acl_vector;
  u8 action = 0;
  acl_lookup_context_t *acontext = pool_elt_at_index(am->acl_lookup_contexts, lc_index);

  acl_vector = acontext->acl_indices;

  for (i = 0; i < vec_len (acl_vector); i++)
    {
#ifdef FA_NODE_VERBOSE_DEBUG
      clib_warning ("ACL_FA_NODE_DBG: Trying to match ACL: %d",
		    acl_vector[i]);
#endif
      if (single_acl_match_5tuple
	  (am, acl_vector[i], pkt_5tuple, is_ip6, &action,
	   acl_match_p, rule_match_p, trace_bitmap))
	{
	  *r_action = action;
          *acl_pos_p = i;
	  return 1;
	}
    }
  if (vec_len (acl_vector) > 0)
    {
      return 0;
    }
#ifdef FA_NODE_VERBOSE_DEBUG
  clib_warning ("ACL_FA_NODE_DBG: No ACL on lc_index %d", lc_index);
#endif
  /* If there are no ACLs defined we should not be here. */
  return 0;
}

typedef struct match_acl{
    u8  acl_match_count;
    u8  action[ACL_BIND_MAX_COUNTER];
    u64 action_expand_bitmap[ACL_BIND_MAX_COUNTER];
    u32 set_hqos_user_id[ACL_BIND_MAX_COUNTER];
    u32 set_hqos_guser_id[ACL_BIND_MAX_COUNTER];
    u8  set_tc_value[ACL_BIND_MAX_COUNTER];
    u32 acl_index[ACL_BIND_MAX_COUNTER];
    u32 rule_index[ACL_BIND_MAX_COUNTER];
    u32 acl_pos[ACL_BIND_MAX_COUNTER];
    u32 curr_match_index[ACL_BIND_MAX_COUNTER];
    u32 policer_index[ACL_BIND_MAX_COUNTER];
    u16 acl_priority[ACL_BIND_MAX_COUNTER];
} match_acl_t;

always_inline int
acl_sai_linear_multi_match_geo (void *p_acl_main, u32 lc_index,
				fa_5tuple_t *pkt_5tuple, int is_ip6,
				u32 *trace_bitmap, match_acl_t *match_acl_info,
				u8 get_cc_code, u32 *dns_req_geosite_indices,
				u32 *resolved_geosite_indices,
				u32 *geoip_indices);

always_inline int
linear_multi_acl_match_5tuple_sai (void *p_acl_main, u32 lc_index, fa_5tuple_t * pkt_5tuple,
		       int is_ip6, u32 * trace_bitmap, match_acl_t *match_acl_info,
		       u8 get_cc_code, u32 *dns_req_geosite_indices,
		       u32 *resolved_geosite_indices, u32 *geoip_indices)
{
    return acl_sai_linear_multi_match_geo (p_acl_main, lc_index, pkt_5tuple,
					   is_ip6, trace_bitmap,
					   match_acl_info, get_cc_code,
					   dns_req_geosite_indices,
					   resolved_geosite_indices,
					   geoip_indices);

	}

/*
 * Helpers for the fixed-size applied ACE table (see hash_lookup.c).
 * The bihash values are positions within am->applied_hash_ace_table, whose
 * layout is acl_index*ACL_APPLIED_HASH_ACE_STRIDE + ace_index.
 */
always_inline applied_hash_ace_entry_t *
ahace_get_entry (acl_main_t * am, u32 entry_index)
{
  applied_hash_ace_entry_t *slot;
  applied_hash_ace_entry_t *pae;

  if (entry_index >= ACL_APPLIED_HASH_ACE_TABLE_SIZE)
    return 0;
  if (am->applied_hash_ace_table == 0)
    return 0;
  slot = am->applied_hash_ace_table[entry_index / ACL_APPLIED_HASH_ACE_STRIDE];
  if (!slot)
    return 0;
  pae = &slot[entry_index % ACL_APPLIED_HASH_ACE_STRIDE];
  /* the entries are active iff they are linked into a collision chain */
  if (pae->collision_head_ae_index == ~0)
    return 0;
  return pae;
}

always_inline u16
ahace_get_acl_priority (acl_main_t * am, u32 lc_index, u32 acl_index)
{
  u64 prio_index = (u64) lc_index *ACL_APPLIED_HASH_MAX_ACLS + acl_index;
  if (prio_index >= vec_len (am->acl_priority_by_lc))
    return 0;
  return am->acl_priority_by_lc[prio_index];
}

/* the bihash entries are shared across the lcs, so we need to check
   that the ACL of the matched entry is actually bound to this lc */
always_inline int
ahace_acl_applied_on_lc (acl_main_t * am, u32 lc_index, u32 acl_index)
{
  if (acl_index >= vec_len (am->hash_acl_infos))
    return 0;
  hash_acl_info_t *ha = vec_elt_at_index (am->hash_acl_infos, acl_index);
  return vec_search (ha->lc_index_list, lc_index) != ~0;
}

/* the live position of the ACL within the lc's applied ACL list */
always_inline u32
ahace_acl_position_on_lc (acl_main_t * am, u32 lc_index, u32 acl_index)
{
  if (lc_index >= vec_len (am->applied_hash_acl_info_by_lc_index))
    return ~0;
  applied_hash_acl_info_t *pal =
    vec_elt_at_index (am->applied_hash_acl_info_by_lc_index, lc_index);
  return vec_search (pal->applied_acls, acl_index);
}

/*
 * Decide whether the candidate entry is a better match than the current
 * best. Larger (lc,acl) priority wins; on a tie the ACL earlier in the
 * lc's applied ACL list wins; on a further tie the earlier rule wins.
 */
always_inline u8
ahace_candidate_better (acl_main_t * am, u32 lc_index, u32 cand_index,
			u32 best_index)
{
  applied_hash_ace_entry_t *cand_pae;
  applied_hash_ace_entry_t *best_pae;
  u16 cand_prio, best_prio;
  u32 cand_pos, best_pos;

  if (best_index == ~0)
    return 1;
  cand_pae = ahace_get_entry (am, cand_index);
  if (!cand_pae)
    return 0;
  best_pae = ahace_get_entry (am, best_index);
  if (!best_pae)
    return 1;

  cand_prio = ahace_get_acl_priority (am, lc_index, cand_pae->acl_index);
  best_prio = ahace_get_acl_priority (am, lc_index, best_pae->acl_index);
  if (cand_prio != best_prio)
    return cand_prio > best_prio;

  cand_pos = ahace_acl_position_on_lc (am, lc_index, cand_pae->acl_index);
  best_pos = ahace_acl_position_on_lc (am, lc_index, best_pae->acl_index);
  if (cand_pos != best_pos)
    return cand_pos < best_pos;

  return cand_pae->ace_index < best_pae->ace_index;
}


/*
 * This returns true if there is indeed a match on the portranges.
 * With all these levels of indirections, this is not going to be very fast,
 * so, best use the individual ports or wildcard ports for performance.
 */
always_inline int
match_portranges(acl_main_t *am, fa_5tuple_t *match, u32 index)
{

  applied_hash_ace_entry_t *pae = ahace_get_entry(am, index);
  if (!pae)
    return 0;

  acl_rule_t *r = &(am->acls[pae->acl_index].rules[pae->ace_index]);

#ifdef FA_NODE_VERBOSE_DEBUG
  clib_warning("PORTMATCH: %d <= %d <= %d && %d <= %d <= %d ?",
		r->src_port_or_type_first, match->l4.port[0], r->src_port_or_type_last,
		r->dst_port_or_code_first, match->l4.port[1], r->dst_port_or_code_last);
#endif

  return ( ((r->src_port_or_type_first <= match->l4.port[0]) && r->src_port_or_type_last >= match->l4.port[0]) &&
           ((r->dst_port_or_code_first <= match->l4.port[1]) && r->dst_port_or_code_last >= match->l4.port[1]) );
}

always_inline int
single_rule_match_5tuple (acl_rule_t * r, int is_ip6, fa_5tuple_t * pkt_5tuple)
{
  if (acl_rule_geo_resolution_failed (r))
    return 0;

  if(r->src_sw_if_index)
  {
      if(pkt_5tuple->src_sw_if_index != r->src_sw_if_index)
          return 0;
  }
  if (is_ip6 != r->is_ipv6)
    {
      return 0;
    }

  if (is_ip6)
    {
      if (!fa_acl_match_mac_addr(&pkt_5tuple->mac6_addr[0], r->src_mac, r->src_mac_len))
      {
          return 0;
      }

      if (!fa_acl_match_mac_addr(&pkt_5tuple->mac6_addr[1], r->dst_mac, r->dst_mac_len))
      {
          return 0;
      }

      if (!fa_acl_match_ip6_addr
	  (&pkt_5tuple->ip6_addr[1], &r->dst.ip6, r->dst_prefixlen))
	return 0;
      if (!fa_acl_match_ip6_addr
	  (&pkt_5tuple->ip6_addr[0], &r->src.ip6, r->src_prefixlen))
	return 0;
      if (0xff != r->dscp && pkt_5tuple->dscp_v6 != r->dscp)
      {
          return 0;
      }
    }
  else
    {
      if (!fa_acl_match_mac_addr(&pkt_5tuple->mac4_addr[0], r->src_mac, r->src_mac_len))
      {
          return 0;
      }

      if (!fa_acl_match_mac_addr(&pkt_5tuple->mac4_addr[1], r->dst_mac, r->dst_mac_len))
      {
          return 0;
      }

      if (!fa_acl_match_ip4_addr
	  (&pkt_5tuple->ip4_addr[1], &r->dst.ip4, r->dst_prefixlen))
	return 0;
      if (!fa_acl_match_ip4_addr
	  (&pkt_5tuple->ip4_addr[0], &r->src.ip4, r->src_prefixlen))
	return 0;
      if (0xff != r->dscp && pkt_5tuple->dscp_v4 != r->dscp)
      {
          return 0;
      }
    }

  if (0xffff != r->geoip_cc_index && pkt_5tuple->geoip_cc_index != r->geoip_cc_index)
  {
      return 0;
  }

  if (0xffff != r->geosite_cc_index && pkt_5tuple->geosite_cc_index != r->geosite_cc_index)
  {
      return 0;
  }

  if (r->proto)
    {
      if (pkt_5tuple->l4.proto != r->proto)
	return 0;

      /* A sanity check just to ensure we are about to match the ports extracted from the packet */
      if (PREDICT_FALSE (!pkt_5tuple->pkt.l4_valid))
	return 0;


      if (!fa_acl_match_port
	  (pkt_5tuple->l4.port[0], r->src_port_or_type_first,
	   r->src_port_or_type_last, pkt_5tuple->pkt.is_ip6))
	return 0;


      if (!fa_acl_match_port
	  (pkt_5tuple->l4.port[1], r->dst_port_or_code_first,
	   r->dst_port_or_code_last, pkt_5tuple->pkt.is_ip6))
	return 0;

      if (pkt_5tuple->pkt.tcp_flags_valid
	  && ((pkt_5tuple->pkt.tcp_flags & r->tcp_flags_mask) !=
	      r->tcp_flags_value))
	return 0;
    }

  /* everything matches! */
  return 1;
}

always_inline u32
multi_acl_match_get_applied_ace_index (acl_main_t * am, int is_ip6, fa_5tuple_t * match)
{
  clib_bihash_kv_72_8_t kv;
  clib_bihash_kv_72_8_t result;
  fa_5tuple_t *kv_key = (fa_5tuple_t *) kv.key;
  hash_acl_lookup_value_t *result_val =
    (hash_acl_lookup_value_t *) & result.value;
  u64 *pmatch = (u64 *) match;
  u64 *pmask;
  u64 *pkey;
  int mask_type_index, order_index;
  u32 curr_match_index = ~0;



  u32 lc_index = match->pkt.lc_index;

  if (lc_index >= vec_len (am->hash_applied_mask_info_vec_by_lc_index))
    return ~0;
  hash_applied_mask_info_t **hash_applied_mask_info_vec =
    vec_elt_at_index (am->hash_applied_mask_info_vec_by_lc_index, lc_index);

  hash_applied_mask_info_t *minfo;

  DBG ("TRYING TO MATCH: %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx",
       pmatch[0], pmatch[1], pmatch[2], pmatch[3], pmatch[4], pmatch[5], pmatch[6], pmatch[7], pmatch[8]);

  for (order_index = 0; order_index < vec_len ((*hash_applied_mask_info_vec));
       order_index++)
    {
      minfo = vec_elt_at_index ((*hash_applied_mask_info_vec), order_index);
      mask_type_index = minfo->mask_type_index;
      ace_mask_type_entry_t *mte =
	vec_elt_at_index (am->ace_mask_type_pool, mask_type_index);
      pmatch = (u64 *) match;
      pmask = (u64 *) & mte->mask;
      pkey = (u64 *) kv.key;
      /*
       * unrolling the below loop results in a noticeable performance increase.
       int i;
       for(i=0; i<6; i++) {
       kv.key[i] = pmatch[i] & pmask[i];
       }
       */

      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;
      *pkey++ = *pmatch++ & *pmask++;

      /*
       * The use of temporary variable convinces the compiler
       * to make a u64 write, avoiding the stall on crc32 operation
       * just a bit later.
       */
      fa_packet_info_t tmp_pkt = kv_key->pkt;
      tmp_pkt.mask_type_index_lsb = mask_type_index;
      /* the entries are shared across the lcs: no lc in the key */
      tmp_pkt.lc_index = 0;
      kv_key->pkt.as_u64 = tmp_pkt.as_u64;

      //int res = 0;
      int res = clib_bihash_search_inline_2_72_8 (&am->acl_lookup_hash, &kv, &result);

      if (res == 0)
	{
	  /* There is a hit in the hash, so check the collision vector */
	  u32 head_index = result_val->applied_entry_index;
	  applied_hash_ace_entry_t *head_pae = ahace_get_entry (am, head_index);
	  if (head_pae)
	    {
	      collision_match_rule_t *crs = head_pae->colliding_rules;
	      int i;
	      for (i = 0; i < vec_len (crs); i++)
		{
		  u32 cand_index = crs[i].applied_entry_index;
		  applied_hash_ace_entry_t *cand_pae = ahace_get_entry (am, cand_index);
		  if (!cand_pae)
		    continue;
		  if (!ahace_acl_applied_on_lc (am, lc_index, cand_pae->acl_index))
		    continue;
		  if (single_rule_match_5tuple (&crs[i].rule, is_ip6, match))
		    {
		      if (ahace_candidate_better (am, lc_index, cand_index,
						  curr_match_index))
			curr_match_index = cand_index;
		    }
		}
	    }
	}
    }
  DBG ("MATCH-RESULT: %d", curr_match_index);
  return curr_match_index;
}

always_inline u32
multi_acl_match_get_applied_ace_index_sai (acl_main_t * am, int is_ip6,
                                           fa_5tuple_t * match, match_acl_t *match_acl_info)
{
    clib_bihash_kv_72_8_t kv;
    clib_bihash_kv_72_8_t result;
    fa_5tuple_t *kv_key = (fa_5tuple_t *) kv.key;
    hash_acl_lookup_value_t *result_val = (hash_acl_lookup_value_t *) & result.value;
    u64 *pmatch = (u64 *) match;
    u64 *pmask;
    u64 *pkey;
    int mask_type_index, order_index;
    u32 curr_match_index = ~0;

    u32 lc_index = match->pkt.lc_index;

    if (lc_index >= vec_len (am->hash_applied_mask_info_vec_by_lc_index))
        return ~0;
    hash_applied_mask_info_t **hash_applied_mask_info_vec = vec_elt_at_index (am->hash_applied_mask_info_vec_by_lc_index, lc_index);

    hash_applied_mask_info_t *minfo;

    for (order_index = 0; order_index < vec_len ((*hash_applied_mask_info_vec)); order_index++)
    {
        minfo = vec_elt_at_index ((*hash_applied_mask_info_vec), order_index);

        mask_type_index = minfo->mask_type_index;
        ace_mask_type_entry_t *mte = vec_elt_at_index (am->ace_mask_type_pool, mask_type_index);
        pmatch = (u64 *) match;
        pmask = (u64 *) & mte->mask;
        pkey = (u64 *) kv.key;

        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;
        *pkey++ = *pmatch++ & *pmask++;

        /*
         * The use of temporary variable convinces the compiler
         * to make a u64 write, avoiding the stall on crc32 operation
         * just a bit later.
         */
        fa_packet_info_t tmp_pkt = kv_key->pkt;
        tmp_pkt.mask_type_index_lsb = mask_type_index;
        /* the entries are shared across the lcs: no lc in the key */
        tmp_pkt.lc_index = 0;
        kv_key->pkt.as_u64 = tmp_pkt.as_u64;

        int res = clib_bihash_search_inline_2_72_8 (&am->acl_lookup_hash, &kv, &result);

        if (res == 0)
        {
            /* There is a hit in the hash, so check the collision vector */
            u32 head_index = result_val->applied_entry_index;
            applied_hash_ace_entry_t *head_pae = ahace_get_entry (am, head_index);
            if (head_pae)
            {
                collision_match_rule_t *crs = head_pae->colliding_rules;
                int i;
                applied_hash_ace_entry_t *tmp_pae = NULL;

                for (i = 0; i < vec_len (crs); i++)
                {
                    u32 cand_index = crs[i].applied_entry_index;
                    applied_hash_ace_entry_t *cand_pae = ahace_get_entry (am, cand_index);
                    if (!cand_pae)
                        continue;
                    /* the entries are shared across the lcs */
                    if (!ahace_acl_applied_on_lc (am, lc_index, cand_pae->acl_index))
                        continue;
                    if (single_rule_match_5tuple (&crs[i].rule, is_ip6, match))
                    {
                        if (ahace_candidate_better (am, lc_index, cand_index,
                                                    curr_match_index))
                            curr_match_index = cand_index;
                    }
                }

                if (~0 != curr_match_index)
                {
                    tmp_pae = ahace_get_entry (am, curr_match_index);
                    if (tmp_pae)
                    {
                        match_acl_info->acl_index[0] = tmp_pae->acl_index;
                        match_acl_info->rule_index[0] = tmp_pae->ace_index;
                        match_acl_info->action[0] = tmp_pae->action;
                        match_acl_info->acl_pos[0] = ahace_acl_position_on_lc (am, lc_index, tmp_pae->acl_index);
                        match_acl_info->curr_match_index[0] = curr_match_index;

                        match_acl_info->action_expand_bitmap[0] = tmp_pae->action_expand_bitmap;
                        match_acl_info->policer_index[0] = tmp_pae->policer_index;
                        match_acl_info->set_tc_value[0] = tmp_pae->set_tc_value;
                        match_acl_info->set_hqos_user_id[0] = tmp_pae->set_hqos_user_id;
                        match_acl_info->set_hqos_guser_id[0] = tmp_pae->set_hqos_guser_id;
                        match_acl_info->acl_priority[0] = ahace_get_acl_priority (am, lc_index, tmp_pae->acl_index);
                        tmp_pae->hitcount++;
                        match_acl_info->acl_match_count = 1;
                        return 1;
                    }
                }
            }
        }
    }

    return 0;
}

always_inline int
hash_acl_match_index_has_geo_mask (acl_main_t *am,
                                   u32 match_index, int check_geosite,
                                   int check_geoip)
{
  applied_hash_ace_entry_t *pae;
  ace_mask_type_entry_t *mte;

  pae = ahace_get_entry (am, match_index);
  if (!pae)
    return 0;

  mte = vec_elt_at_index (am->ace_mask_type_pool, pae->mask_type_index);

  if (check_geosite && mte->mask.geosite_cc_index == 0)
    return 0;

  if (check_geoip && mte->mask.geoip_cc_index == 0)
    return 0;

  return 1;
}


always_inline int
hash_multi_acl_match_5tuple (void *p_acl_main, u32 lc_index, fa_5tuple_t * pkt_5tuple,
                       int is_ip6, u8 *action, u32 *acl_pos_p, u32 * acl_match_p,
                       u32 * rule_match_p, u32 * trace_bitmap, u8 get_cc_code,
		       u32 *cc_indices)
{
  acl_main_t *am = p_acl_main;
  u32 match_index = ~0;
  u32 best_match_index = ~0;
    if(get_cc_code & (ACL_PKT_GET_DNS_REQ | ACL_PKT_GET_GEOSITE_INDEX)){
      u32 *cc = 0;
      u32 tmp_match_index = ~0;
      vec_foreach(cc, cc_indices) {
        u8 accepted;
        pkt_5tuple->geosite_cc_index = *cc;
        pkt_5tuple->geoip_cc_index = GEO_CFG;
         match_index = multi_acl_match_get_applied_ace_index(am, is_ip6, pkt_5tuple);
        accepted = hash_acl_match_index_has_geo_mask(am, match_index, 1, 0);
        if(accepted && ahace_candidate_better(am, lc_index, match_index, tmp_match_index)){
            tmp_match_index = match_index;
        }

      }
      if (tmp_match_index != ~0){
        best_match_index = tmp_match_index;
      }

      pkt_5tuple->geosite_cc_index = GEO_CFG;
      pkt_5tuple->geoip_cc_index = GEO_CFG;
      match_index = multi_acl_match_get_applied_ace_index(am, is_ip6, pkt_5tuple);
      if (ahace_candidate_better(am, lc_index, match_index, best_match_index))
        best_match_index = match_index;
    }
    else if(get_cc_code & ACL_PKT_GET_GEOIP_INDEX){
      u32 *cc = 0;
      u32 tmp_match_index = ~0;
      vec_foreach(cc, cc_indices) {
        pkt_5tuple->geosite_cc_index = GEO_CFG;
        pkt_5tuple->geoip_cc_index = *cc;
        match_index = multi_acl_match_get_applied_ace_index(am, is_ip6, pkt_5tuple);
        if(ahace_candidate_better(am, lc_index, match_index, tmp_match_index)){
          tmp_match_index = match_index;
        }
      }

      best_match_index = tmp_match_index;
    
    }
    
    else
    {
        pkt_5tuple->geosite_cc_index = GEO_CFG;
        pkt_5tuple->geoip_cc_index = GEO_CFG;
        best_match_index = multi_acl_match_get_applied_ace_index(am, is_ip6, pkt_5tuple);
    }

  match_index = best_match_index;
  vec_free(cc_indices);
  
  if (match_index != ~0) {
    applied_hash_ace_entry_t *pae = ahace_get_entry(am, match_index);
    if (pae) {
      pae->hitcount++;
      *acl_pos_p = ahace_acl_position_on_lc(am, lc_index, pae->acl_index);
      *acl_match_p = pae->acl_index;
      *rule_match_p = pae->ace_index;
      *action = pae->action;
      return 1;
    }
  }
  return 0;
}

always_inline void
get_single_match_acl_info(match_acl_t *match_acl_info, match_acl_t **tmp_match_acl_info)
{

  if (*tmp_match_acl_info == NULL)
  {
    *tmp_match_acl_info = clib_mem_alloc(sizeof(match_acl_t));
    for (int j = 0; j < match_acl_info->acl_match_count; j++)
    {
      (*tmp_match_acl_info)->acl_index[j] = match_acl_info->acl_index[j];
      (*tmp_match_acl_info)->action[j] = match_acl_info->action[j];
      (*tmp_match_acl_info)->rule_index[j] = match_acl_info->rule_index[j];
      (*tmp_match_acl_info)->acl_pos[j] = match_acl_info->acl_pos[j];
      (*tmp_match_acl_info)->curr_match_index[j] = match_acl_info->curr_match_index[j];

      (*tmp_match_acl_info)->action_expand_bitmap[j] = match_acl_info->action_expand_bitmap[j];
      (*tmp_match_acl_info)->policer_index[j] = match_acl_info->policer_index[j];
      (*tmp_match_acl_info)->set_tc_value[j] = match_acl_info->set_tc_value[j];
      (*tmp_match_acl_info)->set_hqos_user_id[j] = match_acl_info->set_hqos_user_id[j];
      (*tmp_match_acl_info)->set_hqos_guser_id[j] = match_acl_info->set_hqos_guser_id[j];
      (*tmp_match_acl_info)->acl_priority[j] = match_acl_info->acl_priority[j];
      
    }
    (*tmp_match_acl_info)->acl_match_count = match_acl_info->acl_match_count;
  }
  else
  {
    bool found[match_acl_info->acl_match_count];
    for (int j = 0; j < match_acl_info->acl_match_count; j++)
    {
      found[j] = false;
     
      for (int k = 0; k < (*tmp_match_acl_info)->acl_match_count; k++)
      {
        if (match_acl_info->acl_index[j] == (*tmp_match_acl_info)->acl_index[k])
        {
          found[j] = true;
          if ((*tmp_match_acl_info)->rule_index[k] > match_acl_info->rule_index[j])
          {
            (*tmp_match_acl_info)->rule_index[k] = match_acl_info->rule_index[j];
            (*tmp_match_acl_info)->action[k] = match_acl_info->action[j];
            (*tmp_match_acl_info)->acl_pos[k] = match_acl_info->acl_pos[j];
            (*tmp_match_acl_info)->curr_match_index[k] = match_acl_info->curr_match_index[j];

            (*tmp_match_acl_info)->action_expand_bitmap[k] = match_acl_info->action_expand_bitmap[j];
            (*tmp_match_acl_info)->policer_index[k] = match_acl_info->policer_index[j];
            (*tmp_match_acl_info)->set_tc_value[k] = match_acl_info->set_tc_value[j];
            (*tmp_match_acl_info)->set_hqos_user_id[k] = match_acl_info->set_hqos_user_id[j];
            (*tmp_match_acl_info)->set_hqos_guser_id[k] = match_acl_info->set_hqos_guser_id[j];
            (*tmp_match_acl_info)->acl_priority[k] = match_acl_info->acl_priority[j];
          }
          break;
        }
      }
      if (!found[j])
      {
        int tmp_index = (*tmp_match_acl_info)->acl_match_count;
        (*tmp_match_acl_info)->rule_index[tmp_index] = match_acl_info->rule_index[j];
        (*tmp_match_acl_info)->action[tmp_index] = match_acl_info->action[j];
        (*tmp_match_acl_info)->acl_index[tmp_index] = match_acl_info->acl_index[j];
        (*tmp_match_acl_info)->acl_pos[tmp_index] = match_acl_info->acl_pos[j];
        (*tmp_match_acl_info)->curr_match_index[tmp_index] = match_acl_info->curr_match_index[j];

        (*tmp_match_acl_info)->action_expand_bitmap[tmp_index] = match_acl_info->action_expand_bitmap[j];
        (*tmp_match_acl_info)->policer_index[tmp_index] = match_acl_info->policer_index[j];
        (*tmp_match_acl_info)->set_tc_value[tmp_index] = match_acl_info->set_tc_value[j];
        (*tmp_match_acl_info)->set_hqos_user_id[tmp_index] = match_acl_info->set_hqos_user_id[j];
        (*tmp_match_acl_info)->set_hqos_guser_id[tmp_index] = match_acl_info->set_hqos_guser_id[j];
        (*tmp_match_acl_info)->acl_priority[tmp_index] = match_acl_info->acl_priority[j];
        (*tmp_match_acl_info)->acl_match_count++;
      }
    }
  }

}



always_inline void
get_last_match_acl_info(match_acl_t *match_acl_info, match_acl_t *tmp_match_acl_info,match_acl_t  *tmp_dns_match_acl_info)
{
    int i, j;
    int match_count = 0;
    memset(match_acl_info, 0, sizeof(match_acl_t));

    for (i = 0; i < tmp_match_acl_info->acl_match_count ; i++) {
        u32 acl_index1 = tmp_match_acl_info->acl_index[i];
        
        
        int found_match = 0;
        
       
        for (j = 0; j < tmp_dns_match_acl_info->acl_match_count; j++) {
            u32 acl_index2 = tmp_dns_match_acl_info->acl_index[j];
            
            
            if (acl_index1 == acl_index2) {
                
                found_match = 1;
                
                if (tmp_match_acl_info->rule_index[i] <= tmp_dns_match_acl_info->rule_index[j]) {
                  
                    match_acl_info->action[match_count] = tmp_match_acl_info->action[i];
                    match_acl_info->action_expand_bitmap[match_count] = tmp_match_acl_info->action_expand_bitmap[i];
                    match_acl_info->set_tc_value[match_count] = tmp_match_acl_info->set_tc_value[i];
                    match_acl_info->set_hqos_user_id[match_count] = tmp_match_acl_info->set_hqos_user_id[i];
                    match_acl_info->set_hqos_guser_id[match_count] = tmp_match_acl_info->set_hqos_guser_id[i];
                    match_acl_info->acl_index[match_count] = tmp_match_acl_info->acl_index[i];
                    match_acl_info->rule_index[match_count] = tmp_match_acl_info->rule_index[i];
                    match_acl_info->acl_pos[match_count] = tmp_match_acl_info->acl_pos[i];
                    match_acl_info->curr_match_index[match_count] = tmp_match_acl_info->curr_match_index[i];
                    match_acl_info->policer_index[match_count] = tmp_match_acl_info->policer_index[i];
                    match_acl_info->acl_priority[match_count] = tmp_match_acl_info->acl_priority[i];
                } else {
                    
                    match_acl_info->action[match_count] = tmp_dns_match_acl_info->action[j];
                    match_acl_info->action_expand_bitmap[match_count] = tmp_dns_match_acl_info->action_expand_bitmap[j];
                    match_acl_info->set_tc_value[match_count] = tmp_dns_match_acl_info->set_tc_value[j];
                    match_acl_info->set_hqos_user_id[match_count] = tmp_dns_match_acl_info->set_hqos_user_id[j];
                    match_acl_info->set_hqos_guser_id[match_count] = tmp_dns_match_acl_info->set_hqos_guser_id[j];
                    match_acl_info->acl_index[match_count] = tmp_dns_match_acl_info->acl_index[j];
                    match_acl_info->rule_index[match_count] = tmp_dns_match_acl_info->rule_index[j];
                    match_acl_info->acl_pos[match_count] = tmp_dns_match_acl_info->acl_pos[j];
                    match_acl_info->curr_match_index[match_count] = tmp_dns_match_acl_info->curr_match_index[j];
                    match_acl_info->policer_index[match_count] = tmp_dns_match_acl_info->policer_index[j];
                    match_acl_info->acl_priority[match_count] = tmp_dns_match_acl_info->acl_priority[j];
                }
                match_count++;
                break;
            }
        }
        

        if (!found_match) {
            match_acl_info->action[match_count] = tmp_match_acl_info->action[i];
            match_acl_info->action_expand_bitmap[match_count] = tmp_match_acl_info->action_expand_bitmap[i];
            match_acl_info->set_tc_value[match_count] = tmp_match_acl_info->set_tc_value[i];
            match_acl_info->set_hqos_user_id[match_count] = tmp_match_acl_info->set_hqos_user_id[i];
            match_acl_info->set_hqos_guser_id[match_count] = tmp_match_acl_info->set_hqos_guser_id[i];
            match_acl_info->acl_index[match_count] = tmp_match_acl_info->acl_index[i];
            match_acl_info->rule_index[match_count] = tmp_match_acl_info->rule_index[i];
            match_acl_info->acl_pos[match_count] = tmp_match_acl_info->acl_pos[i];
            match_acl_info->curr_match_index[match_count] = tmp_match_acl_info->curr_match_index[i];
            match_acl_info->policer_index[match_count] = tmp_match_acl_info->policer_index[i];
            match_acl_info->acl_priority[match_count] = tmp_match_acl_info->acl_priority[i];
            match_count++;
        }
    }
    
   
    for (j = 0; j < tmp_dns_match_acl_info->acl_match_count ; j++) {
        u32 acl_index2 = tmp_dns_match_acl_info->acl_index[j];
       
        
        int already_added = 0;
        
   
        for (i = 0; i < match_count; i++) {
            if (match_acl_info->acl_index[i] == acl_index2) {
                already_added = 1;
                break;
            }
        }
        
       
        if (!already_added ) {
            match_acl_info->action[match_count] = tmp_dns_match_acl_info->action[j];
            match_acl_info->action_expand_bitmap[match_count] = tmp_dns_match_acl_info->action_expand_bitmap[j];
            match_acl_info->set_tc_value[match_count] = tmp_dns_match_acl_info->set_tc_value[j];
            match_acl_info->set_hqos_user_id[match_count] = tmp_dns_match_acl_info->set_hqos_user_id[j];
            match_acl_info->set_hqos_guser_id[match_count] = tmp_dns_match_acl_info->set_hqos_guser_id[j];
            match_acl_info->acl_index[match_count] = tmp_dns_match_acl_info->acl_index[j];
            match_acl_info->rule_index[match_count] = tmp_dns_match_acl_info->rule_index[j];
            match_acl_info->acl_pos[match_count] = tmp_dns_match_acl_info->acl_pos[j];
            match_acl_info->curr_match_index[match_count] = tmp_dns_match_acl_info->curr_match_index[j];
            match_acl_info->policer_index[match_count] = tmp_dns_match_acl_info->policer_index[j];
            match_acl_info->acl_priority[match_count] = tmp_dns_match_acl_info->acl_priority[j];
            match_count++;
        }
    }
    
    
    match_acl_info->acl_match_count = match_count;
}

#define ACL_SAI_RULE_NORMAL 0
#define ACL_SAI_RULE_GEOSITE 1
#define ACL_SAI_RULE_GEOIP 2

always_inline void
acl_sai_copy_match0 (match_acl_t *dst, match_acl_t *src)
{
  clib_memcpy (dst, src, sizeof (*dst));
  dst->acl_match_count = src->acl_match_count ? 1 : 0;
}

always_inline u8
acl_sai_match_better (match_acl_t *candidate, match_acl_t *best)
{
  if (candidate->acl_match_count == 0)
    return 0;

  if (best->acl_match_count == 0)
    return 1;

  if (candidate->acl_priority[0] > best->acl_priority[0])
    return 1;

  if (candidate->acl_priority[0] < best->acl_priority[0])
    return 0;

  return candidate->rule_index[0] < best->rule_index[0];
}

always_inline u8
acl_sai_rule_type_match (acl_rule_t *r, u8 rule_type)
{
  if (rule_type == ACL_SAI_RULE_GEOSITE)
    return r->geosite_cc_index != GEO_CFG;

  if (rule_type == ACL_SAI_RULE_GEOIP)
    return r->geoip_cc_index != GEO_CFG;

  return r->geosite_cc_index == GEO_CFG && r->geoip_cc_index == GEO_CFG;
}

always_inline u8
acl_sai_match_info_rule_type_match (acl_main_t *am, match_acl_t *m,
				    u8 rule_type)
{
  acl_list_t *a;
  acl_rule_t *r;

  if (m->acl_match_count == 0)
    return 0;

  if (pool_is_free_index (am->acls, m->acl_index[0]))
    return 0;

  a = pool_elt_at_index (am->acls, m->acl_index[0]);
  if (m->rule_index[0] >= vec_len (a->rules))
    return 0;

  r = &a->rules[m->rule_index[0]];
  return acl_sai_rule_type_match (r, rule_type);
}

always_inline void
acl_sai_fill_match0 (match_acl_t *m, u32 acl_index, u32 rule_index,
		     u32 acl_pos, u16 priority, acl_rule_t *r)
{
  clib_memset (m, 0, sizeof (*m));
  m->acl_match_count = 1;
  m->acl_index[0] = acl_index;
  m->rule_index[0] = rule_index;
  m->acl_pos[0] = acl_pos;
  m->curr_match_index[0] = ~0;
  m->action[0] = r->is_permit;
  m->action_expand_bitmap[0] = r->action_expand_bitmap;
  m->policer_index[0] = r->policer_index;
  m->set_tc_value[0] = r->set_tc_value;
  m->set_hqos_user_id[0] = r->set_hqos_user_id;
  m->set_hqos_guser_id[0] = r->set_hqos_guser_id;
  m->acl_priority[0] = priority;
}

always_inline u16
acl_sai_get_acl_priority (acl_main_t *am, u32 lc_index, u32 acl_index)
{
  clib_bihash_kv_8_8_t key;
  clib_bihash_kv_8_8_t kv_result;

  clib_memset (&key, 0, sizeof (key));
  clib_memset (&kv_result, 0, sizeof (kv_result));
  key.key = ((u64) lc_index << 32) | acl_index;
  if (clib_bihash_search_inline_2_8_8 (&am->sw_acl_index_priority_hash,
				       &key, &kv_result))
    return 0;

  return (u16) kv_result.value;
}

always_inline void
acl_sai_match_one_acl_typed (acl_main_t *am, u32 lc_index, u32 acl_index,
			     u32 acl_pos, fa_5tuple_t *pkt_5tuple,
			     int is_ip6, u8 rule_type,
			     match_acl_t *branch_best)
{
  acl_rule_t *acl_rules;
  u16 priority;
  u32 i;

  if (pool_is_free_index (am->acls, acl_index))
    return;

  acl_rules = am->acls[acl_index].rules;
  priority = acl_sai_get_acl_priority (am, lc_index, acl_index);

  for (i = 0; i < vec_len (acl_rules); i++)
    {
      match_acl_t tmp;
      acl_rule_t *r = &acl_rules[i];

      if (!acl_sai_rule_type_match (r, rule_type))
	continue;

      if (!single_rule_match_5tuple (r, is_ip6, pkt_5tuple))
	continue;

      acl_sai_fill_match0 (&tmp, acl_index, i, acl_pos, priority, r);
      if (acl_sai_match_better (&tmp, branch_best))
	{
	  acl_sai_copy_match0 (branch_best, &tmp);
	}
    }
}

always_inline void
acl_sai_match_index_vec_branch (acl_main_t *am, u32 lc_index,
				fa_5tuple_t *pkt_5tuple, int is_ip6,
				u32 *indices, u8 rule_type,
				match_acl_t *branch_best)
{
  u32 *cc;

  vec_foreach (cc, indices)
    {
      match_acl_t tmp;

      clib_memset (&tmp, 0, sizeof (tmp));
      if (rule_type == ACL_SAI_RULE_GEOSITE)
	{
	  pkt_5tuple->geosite_cc_index = (u16) *cc;
	  pkt_5tuple->geoip_cc_index = GEO_CFG;
	}
      else
	{
	  pkt_5tuple->geosite_cc_index = GEO_CFG;
	  pkt_5tuple->geoip_cc_index = (u16) *cc;
	}

      multi_acl_match_get_applied_ace_index_sai (am, is_ip6, pkt_5tuple,
						 &tmp);
      if (!acl_sai_match_info_rule_type_match (am, &tmp, rule_type))
	{
	  if (tmp.acl_match_count)
	    {
	    }
	  continue;
	}

      if (acl_sai_match_better (&tmp, branch_best))
	{
	  acl_sai_copy_match0 (branch_best, &tmp);
	}
    }
}

always_inline void
acl_sai_match_normal_branch (acl_main_t *am, u32 lc_index,
			     fa_5tuple_t *pkt_5tuple, int is_ip6,
			     match_acl_t *branch_best)
{
  match_acl_t tmp;

  clib_memset (&tmp, 0, sizeof (tmp));
  pkt_5tuple->geosite_cc_index = GEO_CFG;
  pkt_5tuple->geoip_cc_index = GEO_CFG;

  multi_acl_match_get_applied_ace_index_sai (am, is_ip6, pkt_5tuple, &tmp);
  if (!acl_sai_match_info_rule_type_match (am, &tmp, ACL_SAI_RULE_NORMAL))
    {
      if (tmp.acl_match_count)
	{
	}
      return;
    }

  if (acl_sai_match_better (&tmp, branch_best))
    {
      acl_sai_copy_match0 (branch_best, &tmp);
    }
}

always_inline void
acl_sai_linear_match_one_acl (acl_main_t *am, u32 lc_index, u32 acl_index,
			      u32 acl_pos, fa_5tuple_t *pkt_5tuple,
			      int is_ip6, u32 *trace_bitmap, u8 rule_type,
			      match_acl_t *branch_best)
{
  match_acl_t tmp;
  match_rule_expand_t expand;
  u8 action = 0;
  u32 acl_match = 0;
  u32 rule_match = 0;

  clib_memset (&tmp, 0, sizeof (tmp));
  clib_memset (&expand, 0, sizeof (expand));

  if (!single_acl_match_5tuple_sai (am, acl_index, pkt_5tuple, is_ip6,
				    &action, &acl_match, &rule_match,
				    trace_bitmap, &expand))
    return;

  tmp.acl_match_count = 1;
  tmp.acl_index[0] = acl_match;
  tmp.rule_index[0] = rule_match;
  tmp.acl_pos[0] = acl_pos;
  tmp.curr_match_index[0] = ~0;
  tmp.action[0] = action;
  tmp.action_expand_bitmap[0] = expand.action_expand_bitmap;
  tmp.policer_index[0] = expand.policer_index;
  tmp.set_tc_value[0] = expand.set_tc_value;
  tmp.set_hqos_user_id[0] = expand.set_hqos_user_id;
  tmp.set_hqos_guser_id[0] = expand.set_hqos_guser_id;
  tmp.acl_priority[0] = acl_sai_get_acl_priority (am, lc_index, acl_index);

  if (!acl_sai_match_info_rule_type_match (am, &tmp, rule_type))
    {
      return;
    }

  if (acl_sai_match_better (&tmp, branch_best))
    {
      acl_sai_copy_match0 (branch_best, &tmp);
    }
}

always_inline void
acl_sai_linear_match_index_vec_branch (acl_main_t *am, u32 lc_index,
				       fa_5tuple_t *pkt_5tuple, int is_ip6,
				       u32 *trace_bitmap, u32 *indices,
				       u8 rule_type, match_acl_t *branch_best)
{
  acl_lookup_context_t *acontext;
  u32 *acl_vector;
  u32 *cc;
  u32 i;

  if (pool_is_free_index (am->acl_lookup_contexts, lc_index))
    return;

  acontext = pool_elt_at_index (am->acl_lookup_contexts, lc_index);
  acl_vector = acontext->acl_indices;

  vec_foreach (cc, indices)
    {
      if (rule_type == ACL_SAI_RULE_GEOSITE)
	{
	  pkt_5tuple->geosite_cc_index = (u16) *cc;
	  pkt_5tuple->geoip_cc_index = GEO_CFG;
	}
      else
	{
	  pkt_5tuple->geosite_cc_index = GEO_CFG;
	  pkt_5tuple->geoip_cc_index = (u16) *cc;
	}

      for (i = 0; i < vec_len (acl_vector); i++)
	acl_sai_linear_match_one_acl (am, lc_index, acl_vector[i], i,
				      pkt_5tuple, is_ip6, trace_bitmap,
				      rule_type, branch_best);
    }
}

always_inline void
acl_sai_linear_match_normal_branch (acl_main_t *am, u32 lc_index,
				    fa_5tuple_t *pkt_5tuple, int is_ip6,
				    u32 *trace_bitmap,
				    match_acl_t *branch_best)
{
  acl_lookup_context_t *acontext;
  u32 *acl_vector;
  u32 i;

  if (pool_is_free_index (am->acl_lookup_contexts, lc_index))
    return;

  acontext = pool_elt_at_index (am->acl_lookup_contexts, lc_index);
  acl_vector = acontext->acl_indices;
  pkt_5tuple->geosite_cc_index = GEO_CFG;
  pkt_5tuple->geoip_cc_index = GEO_CFG;

  for (i = 0; i < vec_len (acl_vector); i++)
    acl_sai_linear_match_one_acl (am, lc_index, acl_vector[i], i,
				  pkt_5tuple, is_ip6, trace_bitmap,
				  ACL_SAI_RULE_NORMAL, branch_best);
}

always_inline int
acl_sai_linear_multi_match_geo (void *p_acl_main, u32 lc_index,
				fa_5tuple_t *pkt_5tuple, int is_ip6,
				u32 *trace_bitmap, match_acl_t *match_acl_info,
				u8 get_cc_code, u32 *dns_req_geosite_indices,
				u32 *resolved_geosite_indices,
				u32 *geoip_indices)
{
  acl_main_t *am = p_acl_main;
  match_acl_t best;
  match_acl_t branch_best;

  clib_memset (&best, 0, sizeof (best));
  clib_memset (match_acl_info, 0, sizeof (*match_acl_info));

  if (get_cc_code & ACL_PKT_GET_DNS_REQ)
    {
      clib_memset (&branch_best, 0, sizeof (branch_best));
      acl_sai_linear_match_index_vec_branch (am, lc_index, pkt_5tuple,
					     is_ip6, trace_bitmap,
					     dns_req_geosite_indices,
					     ACL_SAI_RULE_GEOSITE,
					     &branch_best);
      if (acl_sai_match_better (&branch_best, &best))
	acl_sai_copy_match0 (&best, &branch_best);
    }

  if (get_cc_code & ACL_PKT_GET_GEOSITE_INDEX)
    {
      clib_memset (&branch_best, 0, sizeof (branch_best));
      acl_sai_linear_match_index_vec_branch (am, lc_index, pkt_5tuple,
					     is_ip6, trace_bitmap,
					     resolved_geosite_indices,
					     ACL_SAI_RULE_GEOSITE,
					     &branch_best);
      if (acl_sai_match_better (&branch_best, &best))
	acl_sai_copy_match0 (&best, &branch_best);
    }

  if (get_cc_code & ACL_PKT_GET_GEOIP_INDEX)
    {
      clib_memset (&branch_best, 0, sizeof (branch_best));
      acl_sai_linear_match_index_vec_branch (am, lc_index, pkt_5tuple,
					     is_ip6, trace_bitmap,
					     geoip_indices, ACL_SAI_RULE_GEOIP,
					     &branch_best);
      if (acl_sai_match_better (&branch_best, &best))
	acl_sai_copy_match0 (&best, &branch_best);
    }

  clib_memset (&branch_best, 0, sizeof (branch_best));
  acl_sai_linear_match_normal_branch (am, lc_index, pkt_5tuple, is_ip6,
				      trace_bitmap, &branch_best);
  if (acl_sai_match_better (&branch_best, &best))
    acl_sai_copy_match0 (&best, &branch_best);

  acl_sai_copy_match0 (match_acl_info, &best);
  return 0;
}

always_inline int
acl_sai_multi_match_geo (void *p_acl_main, u32 lc_index,
			 fa_5tuple_t *pkt_5tuple, int is_ip6,
			 u32 *trace_bitmap, match_acl_t *match_acl_info,
			 u8 get_cc_code, u32 *dns_req_geosite_indices,
			 u32 *resolved_geosite_indices, u32 *geoip_indices)
{
  acl_main_t *am = p_acl_main;
  match_acl_t best;
  match_acl_t branch_best;

  clib_memset (&best, 0, sizeof (best));
  clib_memset (match_acl_info, 0, sizeof (*match_acl_info));
  (void) trace_bitmap;

  if (get_cc_code & ACL_PKT_GET_DNS_REQ)
    {
      clib_memset (&branch_best, 0, sizeof (branch_best));
      acl_sai_match_index_vec_branch (am, lc_index, pkt_5tuple, is_ip6,
				      dns_req_geosite_indices,
				      ACL_SAI_RULE_GEOSITE,
				      &branch_best);
      if (acl_sai_match_better (&branch_best, &best))
	acl_sai_copy_match0 (&best, &branch_best);
    }

  if (get_cc_code & ACL_PKT_GET_GEOSITE_INDEX)
    {
      clib_memset (&branch_best, 0, sizeof (branch_best));
      acl_sai_match_index_vec_branch (am, lc_index, pkt_5tuple, is_ip6,
				      resolved_geosite_indices,
				      ACL_SAI_RULE_GEOSITE,
				      &branch_best);
      if (acl_sai_match_better (&branch_best, &best))
	acl_sai_copy_match0 (&best, &branch_best);
    }

  if (get_cc_code & ACL_PKT_GET_GEOIP_INDEX)
    {
      clib_memset (&branch_best, 0, sizeof (branch_best));
      acl_sai_match_index_vec_branch (am, lc_index, pkt_5tuple, is_ip6,
				      geoip_indices, ACL_SAI_RULE_GEOIP,
				      &branch_best);
      if (acl_sai_match_better (&branch_best, &best))
	acl_sai_copy_match0 (&best, &branch_best);
    }

  clib_memset (&branch_best, 0, sizeof (branch_best));
  acl_sai_match_normal_branch (am, lc_index, pkt_5tuple, is_ip6,
			       &branch_best);
  if (acl_sai_match_better (&branch_best, &best))
    acl_sai_copy_match0 (&best, &branch_best);

  acl_sai_copy_match0 (match_acl_info, &best);
  return 0;
}




always_inline int
hash_multi_acl_match_5tuple_sai (void *p_acl_main, u32 lc_index, fa_5tuple_t * pkt_5tuple,
                       int is_ip6, u32 * trace_bitmap, match_acl_t *match_acl_info,
                       u8 get_cc_code, u32 *dns_req_geosite_indices,
                       u32 *resolved_geosite_indices, u32 *geoip_indices)
{
    return acl_sai_multi_match_geo (p_acl_main, lc_index, pkt_5tuple, is_ip6,
				    trace_bitmap, match_acl_info, get_cc_code,
				    dns_req_geosite_indices,
				    resolved_geosite_indices, geoip_indices);

}


always_inline int
acl_plugin_match_5tuple_inline (void *p_acl_main, u32 lc_index,
                                           fa_5tuple_opaque_t * pkt_5tuple,
                                           int is_ip6, u8 * r_action,
                                           u32 * r_acl_pos_p,
                                           u32 * r_acl_match_p,
                                           u32 * r_rule_match_p,
                                           u32 * trace_bitmap,
                                          u8 get_cc_code,u32 *cc_indices)
{
  acl_main_t *am = p_acl_main;
  fa_5tuple_t * pkt_5tuple_internal = (fa_5tuple_t *)pkt_5tuple;
  pkt_5tuple_internal->pkt.lc_index = lc_index;
  if (get_cc_code == 0)
    {
      pkt_5tuple_internal->geosite_cc_index = GEO_CFG;
      pkt_5tuple_internal->geoip_cc_index = GEO_CFG;
    }
  if (PREDICT_TRUE(am->use_hash_acl_matching)) {
    if (PREDICT_FALSE(pkt_5tuple_internal->pkt.is_nonfirst_fragment)) {
      /*
       * tuplemerge does not take fragments into account,
       * and in general making fragments first class citizens has
       * proved more overhead than it's worth - so just fall back to linear
       * matching in that case.
       */
      return linear_multi_acl_match_5tuple(p_acl_main, lc_index, pkt_5tuple_internal, is_ip6, r_action,
                                 r_acl_pos_p, r_acl_match_p, r_rule_match_p, trace_bitmap);
    } else {
      return hash_multi_acl_match_5tuple(p_acl_main, lc_index, pkt_5tuple_internal, is_ip6, r_action,
                                 r_acl_pos_p, r_acl_match_p, r_rule_match_p,
				 trace_bitmap,get_cc_code,cc_indices);
    }
  } else {
    return linear_multi_acl_match_5tuple(p_acl_main, lc_index, pkt_5tuple_internal, is_ip6, r_action,
                                 r_acl_pos_p, r_acl_match_p, r_rule_match_p, trace_bitmap);
  }
}

always_inline int
acl_plugin_match_5tuple_inline_sai (void *p_acl_main, u32 lc_index,
                                           fa_5tuple_opaque_t * pkt_5tuple,
                                           int is_ip6, u32 * trace_bitmap, match_acl_t *match_acl_info,
                                          u8 get_cc_code,
                                          u32 *dns_req_geosite_indices,
                                          u32 *resolved_geosite_indices,
                                          u32 *geoip_indices)
{
  acl_main_t *am = p_acl_main;
  fa_5tuple_t * pkt_5tuple_internal = (fa_5tuple_t *)pkt_5tuple;
  pkt_5tuple_internal->pkt.lc_index = lc_index;

  if (PREDICT_TRUE(am->use_hash_acl_matching)) {
    if (PREDICT_FALSE(pkt_5tuple_internal->pkt.is_nonfirst_fragment)) {
      return linear_multi_acl_match_5tuple_sai(p_acl_main, lc_index,
					       pkt_5tuple_internal, is_ip6,
					       trace_bitmap, match_acl_info,
					       get_cc_code,
					       dns_req_geosite_indices,
					       resolved_geosite_indices,
					       geoip_indices);
    } else {
      return hash_multi_acl_match_5tuple_sai(p_acl_main, lc_index,
					     pkt_5tuple_internal, is_ip6,
					     trace_bitmap, match_acl_info,
					     get_cc_code,
					     dns_req_geosite_indices,
					     resolved_geosite_indices,
					     geoip_indices);
    }
  } else {
    return linear_multi_acl_match_5tuple_sai(p_acl_main, lc_index,
					     pkt_5tuple_internal, is_ip6,
					     trace_bitmap, match_acl_info,
					     get_cc_code,
					     dns_req_geosite_indices,
					     resolved_geosite_indices,
					     geoip_indices);
  }

}


always_inline int
acl_plugin_match_5tuple_inline_and_count (void *p_acl_main, u32 lc_index,
                                           fa_5tuple_opaque_t * pkt_5tuple,
                                           int is_ip6, u8 * r_action,
                                           u32 * r_acl_pos_p,
                                           u32 * r_acl_match_p,
                                           u32 * r_rule_match_p,
                                           u32 * trace_bitmap,
					   u32 packet_size)
{
  acl_main_t *am = p_acl_main;
  int ret = 0;
  fa_5tuple_t * pkt_5tuple_internal = (fa_5tuple_t *)pkt_5tuple;
  pkt_5tuple_internal->pkt.lc_index = lc_index;
  pkt_5tuple_internal->geosite_cc_index = GEO_CFG;
  pkt_5tuple_internal->geoip_cc_index = GEO_CFG;
  if (PREDICT_TRUE(am->use_hash_acl_matching)) {
    if (PREDICT_FALSE(pkt_5tuple_internal->pkt.is_nonfirst_fragment)) {
      /*
       * tuplemerge does not take fragments into account,
       * and in general making fragments first class citizens has
       * proved more overhead than it's worth - so just fall back to linear
       * matching in that case.
       */
      ret = linear_multi_acl_match_5tuple(p_acl_main, lc_index, pkt_5tuple_internal, is_ip6, r_action,
                                 r_acl_pos_p, r_acl_match_p, r_rule_match_p, trace_bitmap);
    } else {
      ret = hash_multi_acl_match_5tuple(p_acl_main, lc_index, pkt_5tuple_internal, is_ip6, r_action,
                                 r_acl_pos_p, r_acl_match_p, r_rule_match_p,
				 trace_bitmap,0,NULL);
    }
  } else {
    ret = linear_multi_acl_match_5tuple(p_acl_main, lc_index, pkt_5tuple_internal, is_ip6, r_action,
                                 r_acl_pos_p, r_acl_match_p, r_rule_match_p, trace_bitmap);
  }
  if (PREDICT_TRUE(ret)) {
	  u16 thread_index = os_get_thread_index ();
	  vlib_increment_combined_counter(am->combined_acl_counters + *r_acl_match_p, thread_index, *r_rule_match_p, 1, packet_size);
  }
  return ret;
}




#endif
