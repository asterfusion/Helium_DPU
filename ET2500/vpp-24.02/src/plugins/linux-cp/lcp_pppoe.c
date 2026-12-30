/*
 * lcp_pppoe.c - pppoe CP packet punt handling node definitions
 *
 * Copyright 2024-2027 Asterfusion Network
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
#include <vlib/vlib.h>
#include <vlibmemory/api.h>
#include <vnet/vnet.h>
#include <vnet/qos/qos_record.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_link.h>
#include <vnet/ethernet/arp_packet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ethernet/qinq.h>
#include <vnet/fib/fib_entry.h>
#include <vnet/fib/fib_table.h>
#include <vnet/dpo/interface_tx_dpo.h>
#include <vnet/adj/adj_midchain.h>
#include <vnet/adj/adj_mcast.h>
#include <vnet/bonding/node.h>
#include <vnet/fib/fib_sas.h>
#include <vppinfra/error.h>
#include <linux-cp/lcp.api_enum.h>
#include <linux-cp/lcp_punt.h>
#include <plugins/linux-cp/lcp_interface.h>
#include <plugins/linux-cp/pppoe.h>

#include <vnet/ppp/packet.h>
#include <vnet/policer/policer.h>
#include <vnet/policer/police_inlines.h>

pppoe_main_t pppoe_main;

fib_source_t pppoe_fib_src;

bool
lcp_pppoe_session_get_carrier (u32 session_sw_if_index,
			       u32 *carrier_sw_if_index)
{
  pppoe_main_t *pem = &pppoe_main;
  u32 session_index;

  if (session_sw_if_index >= vec_len (pem->session_index_by_sw_if_index))
    return false;

  session_index = pem->session_index_by_sw_if_index[session_sw_if_index];
  if (session_index == ~0 || pool_is_free_index (pem->sessions, session_index))
    return false;

  *carrier_sw_if_index =
    pool_elt_at_index (pem->sessions, session_index)->encap_if_index;
  return true;
}

int
lcp_pppoe_hqos_user_set (u32 sw_if_index, u32 user_id, bool enable)
{
  pppoe_main_t *pm = &pppoe_main;
  pppoe_session_t *session;
  u32 session_index;

  if (sw_if_index >= vec_len (pm->session_index_by_sw_if_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;
  session_index = pm->session_index_by_sw_if_index[sw_if_index];
  if (session_index == ~0 || pool_is_free_index (pm->sessions, session_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  session = pool_elt_at_index (pm->sessions, session_index);
  session->hqos_user_id = enable ? user_id : UINT32_MAX;
  return 0;
}

static_always_inline void
lcp_pppoe_session_key_carrier (vnet_main_t *vnm, u32 encap_sw_if_index,
                               u32 *key_sw_if_index, u16 *key_vlan_id);

int
lcp_pppoe_session_clear_qos (u8 *server_mac, u16 ppp_session_id,
                             u32 encap_sw_if_index)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  pppoe_entry_key_t key;
  pppoe_entry_result_t result;
  pppoe_session_t *session;
  u32 bucket;
  u32 encap_key_sw_if_index;
  u16 encap_vlan_id = 0;
  int rv;

  cached_key.raw[0] = ~0;
  cached_key.raw[1] = ~0;
  cached_result.raw = ~0;
  lcp_pppoe_session_key_carrier (pem->vnet_main, encap_sw_if_index,
                                 &encap_key_sw_if_index, &encap_vlan_id);
  pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
                  server_mac, clib_host_to_net_u16 (ppp_session_id),
                  encap_key_sw_if_index, encap_vlan_id,
                  &key, &bucket, &result);
  if (result.fields.session_index == ~0)
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  session = pool_elt_at_index (pem->sessions, result.fields.session_index);
  rv = lcp_pppoe_policer_input_set (session->sw_if_index, 0, false);
  if (rv)
    return rv;
  rv = lcp_pppoe_policer_output_set (session->sw_if_index, 0, false);
  if (rv)
    return rv;
  return lcp_pppoe_hqos_user_set (session->sw_if_index, 0, false);
}

static_always_inline void
pppoe_session_set_lcp_magic (pppoe_session_t *t, u32 lcp_magic)
{
  if (lcp_magic != 0)
    {
      t->lcp_magic = lcp_magic;
      t->lcp_magic_valid = 1;
    }
}

/* Scheme A: install (is_add=1) or remove (is_add=0) a subscriber host
 * route via the PPPoE session interface — /32 for FIB_PROTOCOL_IP4,
 * /128 for FIB_PROTOCOL_IP6 (dual-stack v1.1.0).  Reuses the per-AF
 * client address and decap FIB index fields from pppoe_session_t — no
 * extra storage needed.
 *
 * The via address is left as all-zeros (zero_addr) so VPP creates an
 * "attached" FIB path (type NORMAL, nh=0.0.0.0/::, sw_if_index=session),
 * matching the semantics of connectRouteAddRemove in sairedis which also
 * sends via=0.0.0.0 through the binary API.  Both produce identical
 * forwarding: packets to the client host route are sent out the PPPoE
 * session interface without any ARP/neighbor resolution. */
static fib_node_index_t
lcp_pppoe_client_route_add (fib_protocol_t fp, u32 fib_index,
			    const ip46_address_t *client_ip, u32 pfx_len,
			    u32 sw_if_index)
{
  fib_prefix_t pfx;
  const ip46_address_t zero_addr = { };

  if (fib_index == ~0 || client_ip == NULL || sw_if_index == ~0)
    return FIB_NODE_INDEX_INVALID;
  if (fp == FIB_PROTOCOL_IP4 && client_ip->ip4.as_u32 == 0)
    return FIB_NODE_INDEX_INVALID;
  if (fp == FIB_PROTOCOL_IP6 && ip6_address_is_zero (&client_ip->ip6))
    return FIB_NODE_INDEX_INVALID;

  clib_memset (&pfx, 0, sizeof (pfx));
  pfx.fp_proto = fp;
  pfx.fp_len = pfx_len;
  pfx.fp_addr = *client_ip;

  return fib_table_entry_path_add (fib_index, &pfx, pppoe_fib_src,
				   FIB_ENTRY_FLAG_NONE,
				   fib_proto_to_dpo (pfx.fp_proto), &zero_addr,
				   sw_if_index, ~0, 1, NULL,
				   FIB_ROUTE_PATH_FLAG_NONE);
}

static void
lcp_pppoe_client_route_del (fib_protocol_t fp, u32 fib_index,
			    const ip46_address_t *client_ip, u32 pfx_len,
			    u32 sw_if_index)
{
  fib_prefix_t pfx;
  const ip46_address_t zero_addr = { };

  if (fib_index == ~0 || client_ip == NULL || sw_if_index == ~0)
    return;
  if (fp == FIB_PROTOCOL_IP4 && client_ip->ip4.as_u32 == 0)
    return;
  if (fp == FIB_PROTOCOL_IP6 && ip6_address_is_zero (&client_ip->ip6))
    return;

  clib_memset (&pfx, 0, sizeof (pfx));
  pfx.fp_proto = fp;
  pfx.fp_len = pfx_len;
  pfx.fp_addr = *client_ip;

  fib_table_entry_path_remove (fib_index, &pfx, pppoe_fib_src,
			       fib_proto_to_dpo (pfx.fp_proto), &zero_addr,
			       sw_if_index, ~0, 1,
			       FIB_ROUTE_PATH_FLAG_NONE);
}

static void
lcp_pppoe_client_route_add_del (fib_protocol_t fp, u32 fib_index,
				const ip46_address_t *client_ip, u32 pfx_len,
				u32 sw_if_index, u8 is_add)
{
  if (is_add)
    (void) lcp_pppoe_client_route_add (fp, fib_index, client_ip, pfx_len,
				       sw_if_index);
  else
    lcp_pppoe_client_route_del (fp, fib_index, client_ip, pfx_len,
				sw_if_index);
}

int
lcp_pppoe_update_client_ip6 (u32 sw_if_index,
			     const ip46_address_t *client_ip6,
			     u32 client_table_id6, u8 is_add)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *session;
  u32 session_index;
  u32 new_fib_index;
  ip46_address_t old_ip6;
  u32 old_fib_index;
  u8 old_route_valid;

  if (sw_if_index >= vec_len (pem->session_index_by_sw_if_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  session_index = pem->session_index_by_sw_if_index[sw_if_index];
  if (session_index == ~0 || pool_is_free_index (pem->sessions, session_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  session = pool_elt_at_index (pem->sessions, session_index);
  old_ip6 = session->client_ip6;
  old_fib_index = session->decap_fib_index6;
  old_route_valid = session->client_route_valid6;

  if (!is_add)
    {
      if (old_route_valid)
	lcp_pppoe_client_route_del (FIB_PROTOCOL_IP6, old_fib_index,
				    &old_ip6, 128, sw_if_index);
      clib_memset (&session->client_ip6, 0, sizeof (session->client_ip6));
      session->decap_fib_index6 = ~0;
      session->client_route_valid6 = 0;
      return 0;
    }

  if (!client_ip6 || ip6_address_is_zero (&client_ip6->ip6))
    return VNET_API_ERROR_INVALID_VALUE;

  new_fib_index = fib_table_find (FIB_PROTOCOL_IP6, client_table_id6);
  if (new_fib_index == ~0)
    return VNET_API_ERROR_INVALID_VALUE;

  if (old_route_valid && old_fib_index == new_fib_index &&
      ip46_address_cmp (&old_ip6, client_ip6) == 0)
    return 0;

  if (lcp_pppoe_client_route_add (FIB_PROTOCOL_IP6, new_fib_index,
				  client_ip6, 128, sw_if_index) ==
      FIB_NODE_INDEX_INVALID)
    return VNET_API_ERROR_INVALID_VALUE;

  if (old_route_valid)
    lcp_pppoe_client_route_del (FIB_PROTOCOL_IP6, old_fib_index,
				&old_ip6, 128, sw_if_index);

  session->client_ip6 = *client_ip6;
  session->decap_fib_index6 = new_fib_index;
  session->client_route_valid6 = 1;
  return 0;
}

__clib_export bool
lcp_pppoe_session_get_peer_ip4 (u32 sw_if_index, ip4_address_t *peer_ip)
{
  pppoe_main_t *pem = &pppoe_main;
  u32 session_index;
  pppoe_session_t *session;

  if (sw_if_index >= vec_len (pem->session_index_by_sw_if_index))
    return false;

  session_index = pem->session_index_by_sw_if_index[sw_if_index];
  if (session_index == ~0 || pool_is_free_index (pem->sessions, session_index))
    return false;

  session = pool_elt_at_index (pem->sessions, session_index);
  if (!session->client_route_valid || session->client_ip.ip4.as_u32 == 0)
    return false;

  *peer_ip = session->client_ip.ip4;
  return true;
}

int
lcp_pppoe_update_client_ip4 (u32 sw_if_index,
			     const ip46_address_t *client_ip,
			     u32 client_table_id, u8 is_add)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *session;
  u32 session_index;
  u32 new_fib_index;
  ip46_address_t old_ip;
  u32 old_fib_index;
  u8 old_route_valid;

  if (sw_if_index >= vec_len (pem->session_index_by_sw_if_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  session_index = pem->session_index_by_sw_if_index[sw_if_index];
  if (session_index == ~0 || pool_is_free_index (pem->sessions, session_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  session = pool_elt_at_index (pem->sessions, session_index);
  old_ip = session->client_ip;
  old_fib_index = session->decap_fib_index;
  old_route_valid = session->client_route_valid;

  if (!is_add)
    {
      if (old_route_valid)
	lcp_pppoe_client_route_del (FIB_PROTOCOL_IP4, old_fib_index,
				    &old_ip, 32, sw_if_index);
      clib_memset (&session->client_ip, 0, sizeof (session->client_ip));
      session->decap_fib_index = ~0;
      session->client_route_valid = 0;
      return 0;
    }

  if (!client_ip || client_ip->ip4.as_u32 == 0)
    return VNET_API_ERROR_INVALID_VALUE;

  new_fib_index = fib_table_find (FIB_PROTOCOL_IP4, client_table_id);
  if (new_fib_index == ~0)
    return VNET_API_ERROR_INVALID_VALUE;

  if (old_route_valid && old_fib_index == new_fib_index &&
      ip46_address_cmp (&old_ip, client_ip) == 0)
    return 0;

  if (lcp_pppoe_client_route_add (FIB_PROTOCOL_IP4, new_fib_index,
				  client_ip, 32, sw_if_index) ==
      FIB_NODE_INDEX_INVALID)
    return VNET_API_ERROR_INVALID_VALUE;

  if (old_route_valid)
    lcp_pppoe_client_route_del (FIB_PROTOCOL_IP4, old_fib_index,
				&old_ip, 32, sw_if_index);

  session->client_ip = *client_ip;
  session->decap_fib_index = new_fib_index;
  session->client_route_valid = 1;
  return 0;
}

static u8 *
format_pppoe_name (u8 * s, va_list * args)
{
  u32 dev_instance = va_arg (*args, u32);
  return format (s, "ppp%d", dev_instance);
}

static clib_error_t *
pppoe_interface_admin_up_down (vnet_main_t * vnm, u32 hw_if_index, u32 flags)
{
  u32 hw_flags = (flags & VNET_SW_INTERFACE_FLAG_ADMIN_UP) ?
    VNET_HW_INTERFACE_FLAG_LINK_UP : 0;
  vnet_hw_interface_set_flags (vnm, hw_if_index, hw_flags);

  return /* no error */ 0;
}

/* *INDENT-OFF* */
VNET_DEVICE_CLASS (pppoe_device_class,static) = {
  .name = "PPPoE",
  .format_device_name = format_pppoe_name,
  .admin_up_down_function = pppoe_interface_admin_up_down,
};
/* *INDENT-ON* */

static u8 *
format_pppoe_header_with_length (u8 * s, va_list * args)
{
  u32 dev_instance = va_arg (*args, u32);
  s = format (s, "unimplemented dev %u", dev_instance);
  return s;
}

static u8 *
pppoe_build_rewrite (vnet_main_t * vnm,
		     u32 sw_if_index,
		     vnet_link_t link_type, const void *dst_address)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;
  pppoe_header_t *pppoe;
  u32 session_id;
  u8 *rw = 0;

  session_id = pem->session_index_by_sw_if_index[sw_if_index];
  t = pool_elt_at_index (pem->sessions, session_id);

  int len = sizeof (pppoe_header_t) + sizeof (ethernet_header_t);
  si = vnet_get_sw_interface (vnm, t->encap_if_index);
  if (t->has_qinq)
    len += 2 * sizeof (ethernet_vlan_header_t);
  else if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      if (si->sub.eth.flags.one_tag == 1)
	{
	  len += sizeof (ethernet_vlan_header_t);
	}
    }

  vec_validate_aligned (rw, len - 1, CLIB_CACHE_LINE_BYTES);

  ethernet_header_t *eth_hdr = (ethernet_header_t *) rw;
  eth_hdr->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
  pppoe = (pppoe_header_t *) (eth_hdr + 1);

  if (t->has_qinq)
    {
      ethernet_vlan_header_t *outer =
	(ethernet_vlan_header_t *) (eth_hdr + 1);
      ethernet_vlan_header_t *inner = outer + 1;

      eth_hdr->type = clib_host_to_net_u16 (t->outer_tpid);
      outer->priority_cfi_and_id = clib_host_to_net_u16 (t->outer_vlan);
      outer->type = clib_host_to_net_u16 (t->inner_tpid);
      inner->priority_cfi_and_id = clib_host_to_net_u16 (t->inner_vlan);
      inner->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
      pppoe = (pppoe_header_t *) (inner + 1);
      si = vnet_get_sw_interface (vnm, t->parent_sw_if_index);
    }
  else if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      if (si->sub.eth.flags.one_tag == 1)
	{
	  eth_hdr->type = clib_host_to_net_u16 (ETHERNET_TYPE_VLAN);
	  ethernet_vlan_header_t *vlan =
	    (ethernet_vlan_header_t *) (eth_hdr + 1);
	  vlan->type = clib_host_to_net_u16 (ETHERNET_TYPE_PPPOE_SESSION);
	  vlan->priority_cfi_and_id =
	    clib_host_to_net_u16 (si->sub.eth.outer_vlan_id);
	  pppoe = (pppoe_header_t *) (vlan + 1);
	}
      si = vnet_get_sw_interface (vnm, si->sup_sw_if_index);
    }

  // set the right mac addresses
  hi = vnet_get_hw_interface (vnm, si->hw_if_index);
  clib_memcpy (eth_hdr->src_address, hi->hw_address, 6);
  clib_memcpy (eth_hdr->dst_address, t->server_mac, 6);

  pppoe->ver_type = PPPOE_VER_TYPE;
  pppoe->code = 0;
  pppoe->session_id = clib_host_to_net_u16 (t->session_id);
  pppoe->length = 0;		/* To be filled in at run-time */

  switch (link_type)
    {
    case VNET_LINK_IP4:
      pppoe->ppp_proto = clib_host_to_net_u16 (PPP_PROTOCOL_ip4);
      break;
    case VNET_LINK_IP6:
      pppoe->ppp_proto = clib_host_to_net_u16 (PPP_PROTOCOL_ip6);
      break;
    default:
      break;
    }

  return rw;
}

static_always_inline void
pppoe_record_ip_qos (const ip_adjacency_t *adj, vlib_buffer_t *b)
{
  const void *current = vlib_buffer_get_current (b);

  switch (adj->ia_link)
    {
    case VNET_LINK_IP4:
      qos_record_ip_buffer (
        b, DPO_PROTO_IP4, ((const ip4_header_t *) current)->tos);
      break;
    case VNET_LINK_IP6:
      qos_record_ip_buffer (
        b, DPO_PROTO_IP6,
        ip6_traffic_class_network_order ((const ip6_header_t *) current));
      break;
    default:
      break;
    }
}

static void
pppoe_mark_hqos (const ip_adjacency_t *adj, vlib_buffer_t *b)
{
  pppoe_main_t *pm = &pppoe_main;
  u32 sw_if_index = adj->rewrite_header.sw_if_index;
  pppoe_session_t *session;
  u32 session_index;

  if (sw_if_index >= vec_len (pm->session_index_by_sw_if_index))
    return;
  session_index = pm->session_index_by_sw_if_index[sw_if_index];
  if (session_index == ~0 || pool_is_free_index (pm->sessions, session_index))
    return;
  session = pool_elt_at_index (pm->sessions, session_index);
  if (session->hqos_user_id == UINT32_MAX)
    return;

  vnet_buffer2 (b)->hqos_user_id = session->hqos_user_id;
  b->flags |= VLIB_BUFFER_ACL_SET_USER_VALID;
  b->flags &= ~VLIB_BUFFER_ACL_SET_GUSER_IP_RANGE_VALID;
  pppoe_record_ip_qos (adj, b);
}

/**
 * @brief Fixup the adj rewrite post encap. Insert the packet's length
 */
static void
pppoe_fixup (vlib_main_t * vm,
	     const ip_adjacency_t * adj, vlib_buffer_t * b0, const void *data)
{
  //const pppoe_session_t *t;
  pppoe_header_t *pppoe0;
  uword len = (uword) data;

  /* update the rewrite string */
  pppoe0 = vlib_buffer_get_current (b0) + len;

  pppoe0->length = clib_host_to_net_u16 (vlib_buffer_length_in_chain (vm, b0)
					 - sizeof (pppoe_header_t)
					 + sizeof (pppoe0->ppp_proto) - len);
  pppoe_mark_hqos (adj, b0);
}

static void
pppoe_update_unicast_adj (vnet_main_t * vnm, u32 sw_if_index, adj_index_t ai)
{
  pppoe_main_t *pem = &pppoe_main;
  dpo_id_t dpo = DPO_INVALID;
  ip_adjacency_t *adj;
  pppoe_session_t *t;
  vnet_sw_interface_t *si;
  u32 session_id;

  ASSERT (ADJ_INDEX_INVALID != ai);

  adj = adj_get (ai);
  session_id = pem->session_index_by_sw_if_index[sw_if_index];
  t = pool_elt_at_index (pem->sessions, session_id);

  uword len = sizeof (ethernet_header_t);

  si = vnet_get_sw_interface (vnm, t->encap_if_index);
  if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      if (si->sub.eth.flags.one_tag == 1)
	{
	  len += sizeof (ethernet_vlan_header_t);
	}
    }

  adj_nbr_midchain_update_rewrite (ai, pppoe_fixup, (void *) len,
				   ADJ_FLAG_NONE,
				   pppoe_build_rewrite (vnm, sw_if_index,
							adj->ia_link, NULL));

  interface_tx_dpo_add_or_lock (vnet_link_to_dpo_proto (adj->ia_link),
				t->encap_if_index, &dpo);
  adj_nbr_midchain_stack (ai, &dpo);
  dpo_reset (&dpo);
}

static adj_walk_rc_t
pppoe_refresh_adj_walk (adj_index_t ai, void *arg)
{
  vnet_main_t *vnm = arg;

  pppoe_update_unicast_adj (vnm, adj_get_sw_if_index (ai), ai);
  return ADJ_WALK_RC_CONTINUE;
}

static void
lcp_pppoe_refresh_adjs (vnet_main_t *vnm, u32 sw_if_index)
{
  adj_nbr_walk (sw_if_index, FIB_PROTOCOL_IP4, pppoe_refresh_adj_walk, vnm);
  adj_nbr_walk (sw_if_index, FIB_PROTOCOL_IP6, pppoe_refresh_adj_walk, vnm);
}

static void
pppoe_update_adj (vnet_main_t * vnm, u32 sw_if_index, adj_index_t ai)
{
  pppoe_main_t *pem = &pppoe_main;
  dpo_id_t dpo = DPO_INVALID;
  ip_adjacency_t *adj;
  pppoe_session_t *t;
  vnet_sw_interface_t *si;
  u32 session_id;

  ASSERT (ADJ_INDEX_INVALID != ai);

  adj = adj_get (ai);
  session_id = pem->session_index_by_sw_if_index[sw_if_index];
  t = pool_elt_at_index (pem->sessions, session_id);

  uword len = sizeof (ethernet_header_t);

  si = vnet_get_sw_interface (vnm, t->encap_if_index);
  if (t->has_qinq)
    len += 2 * sizeof (ethernet_vlan_header_t);
  else if (si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      if (si->sub.eth.flags.one_tag == 1)
	{
	  len += sizeof (ethernet_vlan_header_t);
	}
    }

  switch (adj->lookup_next_index)
    {
    case IP_LOOKUP_NEXT_ARP:
    case IP_LOOKUP_NEXT_GLEAN:
    case IP_LOOKUP_NEXT_BCAST:
      adj_nbr_midchain_update_rewrite (ai, pppoe_fixup, (void *) len,
				       ADJ_FLAG_NONE,
				       pppoe_build_rewrite (vnm,
							    sw_if_index,
							    adj->ia_link,
							    NULL));
      break;
    case IP_LOOKUP_NEXT_MCAST:
      /*
       * Construct a partial rewrite from the known ethernet mcast dest MAC
       * There's no MAC fixup, so the last 2 parameters are 0
       */
      adj_mcast_midchain_update_rewrite (ai, pppoe_fixup, (void *) len,
					 ADJ_FLAG_NONE,
					 pppoe_build_rewrite (vnm,
							      sw_if_index,
							      adj->ia_link,
							      NULL), 0, 0);
      break;

    case IP_LOOKUP_NEXT_DROP:
    case IP_LOOKUP_NEXT_PUNT:
    case IP_LOOKUP_NEXT_LOCAL:
    case IP_LOOKUP_NEXT_REWRITE:
    case IP_LOOKUP_NEXT_MIDCHAIN:
    case IP_LOOKUP_NEXT_MCAST_MIDCHAIN:
    case IP_LOOKUP_NEXT_ICMP_ERROR:
    case IP_LOOKUP_N_NEXT:
      ASSERT (0);
      break;
    }

  interface_tx_dpo_add_or_lock (vnet_link_to_dpo_proto (adj->ia_link),
				t->encap_if_index, &dpo);

  adj_nbr_midchain_stack (ai, &dpo);

  dpo_reset (&dpo);
}

/* *INDENT-OFF* */
VNET_HW_INTERFACE_CLASS (pppoe_hw_class) =
{
  .name = "PPPoE",
  .format_header = format_pppoe_header_with_length,
  .build_rewrite = pppoe_build_rewrite,
  .update_adjacency = pppoe_update_adj,
  .flags = VNET_HW_INTERFACE_CLASS_FLAG_P2P,
};
/* *INDENT-ON* */

#define foreach_copy_field                      \
_(session_id)                                   \
_(encap_if_index)                               \
_(decap_fib_index)                              \
_(client_ip)                                    \
_(server_ip)                                    \
_(client_ip6)                                   \
_(decap_fib_index6)                             \
_(client_route_valid6)

#if 0
static bool
pppoe_decap_next_is_valid (pppoe_main_t * pem, u32 is_ip6,
			   u32 decap_fib_index)
{
  vlib_main_t *vm = pem->vlib_main;
  u32 input_idx = (!is_ip6) ? ip4_input_node.index : ip6_input_node.index;
  vlib_node_runtime_t *r = vlib_node_get_runtime (vm, input_idx);

  return decap_fib_index < r->n_next_nodes;
}
#endif

static_always_inline void
lcp_pppoe_clear_ip_not_enabled (u32 sw_if_index)
{
  vnet_feature_enable_disable ("ip4-unicast", "ip4-not-enabled",
			       sw_if_index, 0, NULL, 0);
  vnet_feature_enable_disable ("ip4-multicast", "ip4-not-enabled",
			       sw_if_index, 0, NULL, 0);
  vnet_feature_enable_disable ("ip6-unicast", "ip6-not-enabled",
			       sw_if_index, 0, NULL, 0);
  vnet_feature_enable_disable ("ip6-multicast", "ip6-not-enabled",
			       sw_if_index, 0, NULL, 0);
}

/* PPPoE sessions use only the IP CoPP arcs. */
void
lcp_pppoe_setup_new_if_features (u32 sw_if_index)
{
  lcp_copp_ip_features_set (sw_if_index, 1);
  lcp_pppoe_clear_ip_not_enabled (sw_if_index);
}

#define PPPOE_HW_IF_POOL_DEFAULT_BATCH 256
#define PPPOE_HW_IF_POOL_EVENT_GROW 1
#define PPPOE_HW_IF_POOL_SUSPEND_SEC 0.01

static void
lcp_pppoe_session_zero_counters (vnet_main_t *vnm, u32 sw_if_index)
{
  vnet_interface_main_t *im = &vnm->interface_main;

  vnet_interface_counter_lock (im);
  vlib_zero_combined_counter (&im->combined_sw_if_counters
			      [VNET_INTERFACE_COUNTER_TX], sw_if_index);
  vlib_zero_combined_counter (&im->combined_sw_if_counters
			      [VNET_INTERFACE_COUNTER_RX], sw_if_index);
  vlib_zero_simple_counter (&im->sw_if_counters[VNET_INTERFACE_COUNTER_DROP],
			    sw_if_index);
  vnet_interface_counter_unlock (im);
}

static void
lcp_pppoe_hw_if_setup_dataplane (vnet_main_t *vnm, u32 sw_if_index)
{
  lcp_pppoe_setup_new_if_features (sw_if_index);
  vnet_set_interface_l3_output_node (vnm->vlib_main, sw_if_index,
				     (u8 *) "tunnel-output");
}

/* Register a new PPPoE hw/sw if using next_pppoe_dev_instance for naming.
 * When push_to_free_pool is set the interface is left HIDDEN+down and pushed
 * to free_pppoe_session_hw_if_indices for later recycle. */
static int
lcp_pppoe_hw_if_create (u32 *hw_if_index_out, u8 push_to_free_pool)
{
  pppoe_main_t *pem = &pppoe_main;
  vnet_main_t *vnm = pem->vnet_main;
  u32 instance, hw_if_index, sw_if_index;
  vnet_hw_interface_t *hi;
  vnet_sw_interface_t *si;

  instance = pem->next_pppoe_dev_instance++;
  hw_if_index = vnet_register_interface (vnm, pppoe_device_class.index, instance,
				       pppoe_hw_class.index, instance);
  hi = vnet_get_hw_interface (vnm, hw_if_index);
  sw_if_index = hi->sw_if_index;

  lcp_pppoe_hw_if_setup_dataplane (vnm, sw_if_index);

  if (push_to_free_pool)
    {
      si = vnet_get_sw_interface (vnm, sw_if_index);
      si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;
      vec_add1 (pem->free_pppoe_session_hw_if_indices, hw_if_index);
    }

  if (hw_if_index_out)
    *hw_if_index_out = hw_if_index;

  return 0;
}

int
lcp_pppoe_hw_if_create_one (u32 *hw_if_index_out)
{
  return lcp_pppoe_hw_if_create (hw_if_index_out, 1 /* push_to_free_pool */);
}

static void
lcp_pppoe_session_acquire_hw_if (pppoe_session_t *t, u32 *hw_if_index_out,
				 u32 *sw_if_index_out, u8 *is_recycled_out)
{
  pppoe_main_t *pem = &pppoe_main;
  vnet_main_t *vnm = pem->vnet_main;
  u32 hw_if_index, sw_if_index;
  vnet_hw_interface_t *hi;

  if (is_recycled_out)
    *is_recycled_out = 0;

  if (vec_len (pem->free_pppoe_session_hw_if_indices) > 0)
    {
      hw_if_index = pem->free_pppoe_session_hw_if_indices
	[vec_len (pem->free_pppoe_session_hw_if_indices) - 1];
      vec_dec_len (pem->free_pppoe_session_hw_if_indices, 1);

      hi = vnet_get_hw_interface (vnm, hw_if_index);
      hi->dev_instance = t - pem->sessions;
      hi->hw_instance = hi->dev_instance;
      sw_if_index = hi->sw_if_index;
      lcp_pppoe_session_zero_counters (vnm, sw_if_index);
      lcp_pppoe_clear_ip_not_enabled (sw_if_index);
      if (is_recycled_out)
	*is_recycled_out = 1;
    }
  else
    {
      lcp_pppoe_hw_if_create (&hw_if_index, 0 /* bind immediately */);
      hi = vnet_get_hw_interface (vnm, hw_if_index);
      sw_if_index = hi->sw_if_index;
    }

  *hw_if_index_out = hw_if_index;
  *sw_if_index_out = sw_if_index;
}

int
lcp_pppoe_hw_if_pool_ensure (u32 target, u32 batch)
{
  pppoe_main_t *pem = &pppoe_main;
  vlib_main_t *vm = pem->vlib_main;

  if (batch != 0)
    pem->hw_if_pool_batch = batch;
  else if (pem->hw_if_pool_batch == 0)
    pem->hw_if_pool_batch = PPPOE_HW_IF_POOL_DEFAULT_BATCH;

  if (target > pem->hw_if_pool_target)
    pem->hw_if_pool_target = target;

  if (pem->next_pppoe_dev_instance >= pem->hw_if_pool_target)
    return 0;

  if (!pem->hw_if_pool_growing)
    {
      pem->hw_if_pool_growing = 1;
      vlib_process_signal_event (vm, pem->hw_if_pool_process_node_index,
				 PPPOE_HW_IF_POOL_EVENT_GROW, 0);
    }

  return 0;
}

static uword
pppoe_hw_if_pool_process (vlib_main_t *vm, vlib_node_runtime_t *rt,
			  vlib_frame_t *f)
{
  pppoe_main_t *pem = &pppoe_main;
  uword event_type;

  while (1)
    {
      vlib_process_wait_for_event (vm);
      event_type = vlib_process_get_events (vm, NULL);

      if (event_type != PPPOE_HW_IF_POOL_EVENT_GROW)
	continue;

      while (pem->next_pppoe_dev_instance < pem->hw_if_pool_target)
	{
	  u32 batch = pem->hw_if_pool_batch;
	  u32 remain = pem->hw_if_pool_target - pem->next_pppoe_dev_instance;
	  u32 n = (remain < batch) ? remain : batch;
	  u32 i;

	  for (i = 0; i < n; i++)
	    lcp_pppoe_hw_if_create_one (NULL);

	  vlib_process_suspend (vm, PPPOE_HW_IF_POOL_SUSPEND_SEC);
	}

      pem->hw_if_pool_growing = 0;
    }

  return 0;
}

VLIB_REGISTER_NODE (pppoe_hw_if_pool_process_node) = {
  .function = pppoe_hw_if_pool_process,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "pppoe-hw-if-pool-process",
  .n_next_nodes = 0,
};

static_always_inline void
lcp_pppoe_session_key_carrier (vnet_main_t *vnm, u32 encap_sw_if_index,
			       u32 *key_sw_if_index, u16 *key_vlan_id)
{
  vnet_sw_interface_t *encap_si;

  *key_sw_if_index = encap_sw_if_index;
  *key_vlan_id = 0;

  if (qinq_subport_get_by_sw_if_index (encap_sw_if_index))
    return;

  encap_si = vnet_get_sw_interface (vnm, encap_sw_if_index);
  if (encap_si && encap_si->type == VNET_SW_INTERFACE_TYPE_SUB)
    {
      *key_sw_if_index = encap_si->sup_sw_if_index;
      *key_vlan_id = encap_si->sub.eth.outer_vlan_id;
    }
}

static int
lcp_pppoe_session_apply_qinq (pppoe_session_t *session,
			      const lcp_pppoe_qinq_t *qinq)
{
  const qinq_subport_t *rule;

  if (!qinq || !qinq->has_qinq)
    return 0;

  rule = qinq_subport_get_by_sw_if_index (session->encap_if_index);
  if (!rule || rule->parent_sw_if_index != qinq->parent_sw_if_index ||
      rule->outer_tpid != qinq->outer_tpid ||
      rule->outer_vlan != qinq->outer_vlan ||
      rule->inner_tpid != qinq->inner_tpid ||
      qinq->inner_vlan < QINQ_VLAN_MIN ||
      qinq->inner_vlan > QINQ_VLAN_MAX ||
      (rule->match_type == QINQ_MATCH_EXACT &&
       qinq->inner_vlan != rule->inner_vlan_first) ||
      (rule->match_type == QINQ_MATCH_RANGE &&
       (qinq->inner_vlan < rule->inner_vlan_first ||
	qinq->inner_vlan > rule->inner_vlan_last)))
    return VNET_API_ERROR_INVALID_SW_IF_INDEX;

  session->parent_sw_if_index = qinq->parent_sw_if_index;
  session->outer_tpid = qinq->outer_tpid;
  session->outer_vlan = qinq->outer_vlan;
  session->inner_tpid = qinq->inner_tpid;
  session->inner_vlan = qinq->inner_vlan;
  session->has_qinq = 1;

  return 0;
}

int lcp_pppoe_session_add(u8 *server_mac, u16 ppp_session_id, u32 encap_sw_if_index,
			  u32 *p_sw_if_index, u8 *sw_if_name, u8 is_add,
			  u32 lcp_magic, u32 client_ip4, u32 client_table_id,
			  ip46_address_t *client_ip6, u32 client_table_id6,
			  const lcp_pppoe_qinq_t *qinq)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t = 0;
  vnet_main_t *vnm = pem->vnet_main;
  u32 hw_if_index = ~0;
  u32 sw_if_index = ~0;
  u8 is_recycled = 0;
  vnet_hw_interface_t *hi;
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  u32 bucket;
  pppoe_entry_key_t key;
  pppoe_entry_result_t result;

  cached_key.raw[0] = ~0;
  cached_key.raw[1] = ~0;
  cached_result.raw = ~0;	/* warning be gone */
  
  u32 encap_key_sw_if_index;
  u16 encap_vlan_id = 0;
  lcp_pppoe_session_key_carrier (vnm, encap_sw_if_index,
				 &encap_key_sw_if_index, &encap_vlan_id);
  /* lookup session_table */
  pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
		  server_mac, clib_host_to_net_u16 (ppp_session_id),
          encap_key_sw_if_index, encap_vlan_id,
		  &key, &bucket, &result);

  if(is_add)
  {
      /* adding a session: session must not already exist */
      if (result.fields.session_index != ~0)
      {
          t = pool_elt_at_index (pem->sessions, result.fields.session_index);
          pppoe_session_set_lcp_magic (t, lcp_magic);
          if(p_sw_if_index)
          {
              *p_sw_if_index = result.fields.sw_if_index;
          }
          if(sw_if_name)
          {
              if (t)
              {
                  hi = vnet_get_hw_interface (vnm, t->hw_if_index);
                  clib_memcpy(sw_if_name, hi->name, 16);
              }
          }
          return VNET_API_ERROR_TUNNEL_EXIST;
      }

      pool_get_aligned (pem->sessions, t, CLIB_CACHE_LINE_BYTES);
      clib_memset (t, 0, sizeof (*t));
      t->hqos_user_id = UINT32_MAX;

      t->session_id = ppp_session_id;
      t->encap_if_index = encap_sw_if_index;
      //t->decap_fib_index; //vrf others to do
      clib_memcpy (t->server_mac, server_mac, 6);
      pppoe_session_set_lcp_magic (t, lcp_magic);
      int qinq_rv = lcp_pppoe_session_apply_qinq (t, qinq);
      if (qinq_rv != 0)
	{
	  pool_put (pem->sessions, t);
	  return qinq_rv;
	}

      {
	lcp_pppoe_session_acquire_hw_if (t, &hw_if_index, &sw_if_index,
					 &is_recycled);
	hi = vnet_get_hw_interface (vnm, hw_if_index);
      }

      t->hw_if_index = hw_if_index;
      t->sw_if_index = sw_if_index = hi->sw_if_index;
      if(sw_if_name)
      {
	  clib_memcpy(sw_if_name, hi->name, 16);
      }

      vec_validate_init_empty (pem->session_index_by_sw_if_index, sw_if_index,
			       ~0);
      pem->session_index_by_sw_if_index[sw_if_index] = t - pem->sessions;

      /* update pppoe fib with session_index */
      result.fields.session_index = t - pem->sessions;
      result.fields.sw_if_index = sw_if_index;
      pppoe_update_1 (&pem->session_table,
		      server_mac, clib_host_to_net_u16 (ppp_session_id),
              encap_key_sw_if_index, encap_vlan_id,
              &key, &bucket, &result, 1);

      if (is_recycled)
	lcp_pppoe_refresh_adjs (vnm, sw_if_index);

      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
      si->flags &= ~VNET_SW_INTERFACE_FLAG_HIDDEN;
      vnet_sw_interface_set_flags (vnm, sw_if_index,
				   VNET_SW_INTERFACE_FLAG_ADMIN_UP);
      /* l3_output_node already set during warm pool create or cold create. */

      /* Scheme A: store client_ip and decap_fib_index in the session struct
       * (fields that already exist) so the route can be cleaned up on del. */
      if (client_ip4 != 0)
	{
	  t->client_ip.ip4.as_u32 = client_ip4;
	  t->decap_fib_index = fib_table_find (FIB_PROTOCOL_IP4, client_table_id);
	  lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP4, t->decap_fib_index,
					  &t->client_ip, 32, sw_if_index,
					  1 /* add */);
	  t->client_route_valid = (t->decap_fib_index != ~0);
	}

      /* Scheme A, IPv6 half (dual-stack v1.1.0): same host-route logic for
       * the client's IPv6 address — a /128 via the session interface in the
       * client_table_id6 IPv6 FIB.  As for IPv4 above, route_add_del is
       * still called when the table does not exist (fib_table_find ~0) and
       * no-ops there; client_route_valid6 records whether the table
       * existed so deletion cleans up only when appropriate. */
      if (client_ip6 && !ip6_address_is_zero (&client_ip6->ip6))
	{
	  t->client_ip6 = *client_ip6;
	  t->decap_fib_index6 = fib_table_find (FIB_PROTOCOL_IP6, client_table_id6);
	  lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP6, t->decap_fib_index6,
					  &t->client_ip6, 128, sw_if_index,
					  1 /* add */);
	  t->client_route_valid6 = (t->decap_fib_index6 != ~0);
	}

  }
  else
  {
      /* deleting a session: session must exist */
      if (result.fields.session_index == ~0)
          return VNET_API_ERROR_NO_SUCH_ENTRY;

      t = pool_elt_at_index (pem->sessions, result.fields.session_index);
      sw_if_index = t->sw_if_index;

      hi = vnet_get_hw_interface (vnm, t->hw_if_index);
      if(sw_if_name && hi)
      {
	  clib_memcpy(sw_if_name, hi->name, 16);
      }

      if (t->client_route_valid)
	lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP4, t->decap_fib_index,
					&t->client_ip, 32, t->sw_if_index,
					0 /* del */);
      if (t->client_route_valid6)
	lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP6, t->decap_fib_index6,
					&t->client_ip6, 128, t->sw_if_index,
					0 /* del */);

      vnet_sw_interface_set_flags (vnm, t->sw_if_index, 0 /* down */);
      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, t->sw_if_index);
      si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;

      vec_add1 (pem->free_pppoe_session_hw_if_indices, t->hw_if_index);

      pem->session_index_by_sw_if_index[t->sw_if_index] = ~0;

      /* update pppoe fib with session_inde=~0x */
      result.fields.session_index = ~0;
      pppoe_update_1 (&pem->session_table,
		      server_mac, clib_host_to_net_u16 (ppp_session_id),
              encap_key_sw_if_index, encap_vlan_id,
              &key, &bucket, &result, 0);
      pool_put (pem->sessions, t);

  }

  if(p_sw_if_index)
  {
     *p_sw_if_index = sw_if_index;
  }
  return 0;
}

int
lcp_pppoe_session_activate (u32 sw_if_index)
{
  pppoe_main_t *pem = &pppoe_main;
  vnet_main_t *vnm = pem->vnet_main;
  u32 session_index = ~0;

  if (sw_if_index < vec_len (pem->session_index_by_sw_if_index))
    session_index = pem->session_index_by_sw_if_index[sw_if_index];
  if (session_index == ~0 || pool_is_free_index (pem->sessions, session_index))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  pppoe_session_t *t = pool_elt_at_index (pem->sessions, session_index);
  if (t->client_ip.ip4.as_u32 != 0 && !t->client_route_valid)
    {
      lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP4, t->decap_fib_index,
                                      &t->client_ip, 32, sw_if_index, 1);
      t->client_route_valid = (t->decap_fib_index != ~0);
    }
  if (!ip6_address_is_zero (&t->client_ip6.ip6) && !t->client_route_valid6)
    {
      lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP6, t->decap_fib_index6,
                                      &t->client_ip6, 128, sw_if_index, 1);
      t->client_route_valid6 = (t->decap_fib_index6 != ~0);
    }

  vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
  si->flags &= ~VNET_SW_INTERFACE_FLAG_HIDDEN;
  vnet_sw_interface_set_flags (vnm, sw_if_index,
                               VNET_SW_INTERFACE_FLAG_ADMIN_UP);
  return 0;
}

/* Like lcp_pppoe_session_add() but adds an 'is_new_if' output so the bulk
 * handler can defer lcp_pppoe_setup_new_if_features() to after the loop,
 * eliminating per-session feature-arc lock acquisitions. */
int
lcp_pppoe_session_add_bulk (u8 *server_mac, u16 ppp_session_id,
			    u32 encap_sw_if_index, u32 *p_sw_if_index,
			    u8 *sw_if_name, u8 is_add, u8 *is_new_if,
			    u32 lcp_magic, u32 client_ip4, u32 client_table_id,
			    ip46_address_t *client_ip6, u32 client_table_id6,
			    const lcp_pppoe_qinq_t *qinq)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t = 0;
  vnet_main_t *vnm = pem->vnet_main;
  u32 hw_if_index = ~0;
  u32 sw_if_index = ~0;
  vnet_hw_interface_t *hi;
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  u32 bucket;
  pppoe_entry_key_t key;
  pppoe_entry_result_t result;
  u8 is_recycled = 0;

  if (is_new_if)
    *is_new_if = 0;

  cached_key.raw[0] = ~0;
  cached_key.raw[1] = ~0;
  cached_result.raw = ~0;

  u32 encap_key_sw_if_index;
  u16 encap_vlan_id = 0;
  lcp_pppoe_session_key_carrier (vnm, encap_sw_if_index,
				 &encap_key_sw_if_index, &encap_vlan_id);

  pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
		  server_mac, clib_host_to_net_u16 (ppp_session_id),
		  encap_key_sw_if_index, encap_vlan_id,
		  &key, &bucket, &result);

  if (is_add)
    {
      if (result.fields.session_index != ~0)
	{
	  t = pool_elt_at_index (pem->sessions, result.fields.session_index);
	  pppoe_session_set_lcp_magic (t, lcp_magic);
	  if (p_sw_if_index)
	    *p_sw_if_index = result.fields.sw_if_index;
	  if (sw_if_name)
	    {
	      if (t)
		{
		  hi = vnet_get_hw_interface (vnm, t->hw_if_index);
		  clib_memcpy (sw_if_name, hi->name, 16);
		}
	    }
	  return VNET_API_ERROR_TUNNEL_EXIST;
	}

      pool_get_aligned (pem->sessions, t, CLIB_CACHE_LINE_BYTES);
      clib_memset (t, 0, sizeof (*t));
      t->hqos_user_id = UINT32_MAX;
      t->session_id = ppp_session_id;
      t->encap_if_index = encap_sw_if_index;
      clib_memcpy (t->server_mac, server_mac, 6);
      pppoe_session_set_lcp_magic (t, lcp_magic);
      int qinq_rv = lcp_pppoe_session_apply_qinq (t, qinq);
      if (qinq_rv != 0)
	{
	  pool_put (pem->sessions, t);
	  return qinq_rv;
	}

      {
	lcp_pppoe_session_acquire_hw_if (t, &hw_if_index, &sw_if_index,
					 &is_recycled);
	hi = vnet_get_hw_interface (vnm, hw_if_index);
	(void) is_recycled;
      }

      t->hw_if_index = hw_if_index;
      t->sw_if_index = sw_if_index = hi->sw_if_index;
      if (sw_if_name)
	clib_memcpy (sw_if_name, hi->name, 16);

      vec_validate_init_empty (pem->session_index_by_sw_if_index, sw_if_index,
			       ~0);
      pem->session_index_by_sw_if_index[sw_if_index] = t - pem->sessions;

      result.fields.session_index = t - pem->sessions;
      result.fields.sw_if_index = sw_if_index;
      pppoe_update_1 (&pem->session_table,
		      server_mac, clib_host_to_net_u16 (ppp_session_id),
		      encap_key_sw_if_index, encap_vlan_id,
		      &key, &bucket, &result, 1);

      if (is_recycled)
	lcp_pppoe_refresh_adjs (vnm, sw_if_index);

      if (client_ip4 != 0)
	{
	  t->client_ip.ip4.as_u32 = client_ip4;
	  t->decap_fib_index = fib_table_find (FIB_PROTOCOL_IP4, client_table_id);
	}

      if (client_ip6 && !ip6_address_is_zero (&client_ip6->ip6))
	{
	  t->client_ip6 = *client_ip6;
	  t->decap_fib_index6 = fib_table_find (FIB_PROTOCOL_IP6, client_table_id6);
	}
    }
  else
    {
      if (result.fields.session_index == ~0)
	return VNET_API_ERROR_NO_SUCH_ENTRY;

      t = pool_elt_at_index (pem->sessions, result.fields.session_index);
      sw_if_index = t->sw_if_index;

      hi = vnet_get_hw_interface (vnm, t->hw_if_index);
      if (sw_if_name && hi)
	clib_memcpy (sw_if_name, hi->name, 16);

      if (t->client_route_valid)
	lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP4, t->decap_fib_index,
					&t->client_ip, 32, t->sw_if_index,
					0 /* del */);
      if (t->client_route_valid6)
	lcp_pppoe_client_route_add_del (FIB_PROTOCOL_IP6, t->decap_fib_index6,
					&t->client_ip6, 128, t->sw_if_index,
					0 /* del */);

      vnet_sw_interface_set_flags (vnm, t->sw_if_index, 0 /* down */);
      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, t->sw_if_index);
      si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;

      vec_add1 (pem->free_pppoe_session_hw_if_indices, t->hw_if_index);
      pem->session_index_by_sw_if_index[t->sw_if_index] = ~0;

      result.fields.session_index = ~0;
      pppoe_update_1 (&pem->session_table,
		      server_mac, clib_host_to_net_u16 (ppp_session_id),
		      encap_key_sw_if_index, encap_vlan_id,
		      &key, &bucket, &result, 0);
      pool_put (pem->sessions, t);
    }

  if (p_sw_if_index)
    *p_sw_if_index = sw_if_index;
  return 0;
}

int vnet_pppoe_add_del_session
  (vnet_pppoe_add_del_session_args_t * a, u32 * sw_if_indexp)
#if 1
{
  int ret = 0;

  ret = lcp_pppoe_session_add (a->server_mac, a->session_id, a->encap_if_index,
			       sw_if_indexp, NULL, a->is_add, 0,
			       0 /* client_ip4 */, 0 /* client_table_id */,
			       NULL /* client_ip6 */, 0 /* client_table_id6 */,
			       a->qinq.has_qinq ? &a->qinq : NULL);
  if(ret!=0)
  {
     return ret;
  }

  return ret;
}
#else
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t = 0;
  vnet_main_t *vnm = pem->vnet_main;
  u32 hw_if_index = ~0;
  u32 sw_if_index = ~0;
  u32 is_ip6 = a->is_ip6;
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  u32 bucket;
  pppoe_entry_key_t key;
  pppoe_entry_result_t result;
  fib_prefix_t pfx;

  cached_key.raw = ~0;
  cached_result.raw = ~0;	/* warning be gone */
  clib_memset (&pfx, 0, sizeof (pfx));

  if (!is_ip6)
    {
      pfx.fp_addr.ip4.as_u32 = a->server_ip.ip4.as_u32;
      pfx.fp_len = 32;
      pfx.fp_proto = FIB_PROTOCOL_IP4;
    }
  else
    {
      pfx.fp_addr.ip6.as_u64[0] = a->server_ip.ip6.as_u64[0];
      pfx.fp_addr.ip6.as_u64[1] = a->server_ip.ip6.as_u64[1];
      pfx.fp_len = 128;
      pfx.fp_proto = FIB_PROTOCOL_IP6;
    }


  /* lookup session_table */
  pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
		  a->server_mac, clib_host_to_net_u16 (a->session_id),
		  &key, &bucket, &result);


  if (a->is_add)
    {
      /* adding a session: session must not already exist */
      if (result.fields.session_index != ~0)
          return VNET_API_ERROR_TUNNEL_EXIST;

#if 0
      /*if not set explicitly, default to ip4 */
      if (!pppoe_decap_next_is_valid (pem, is_ip6, a->decap_fib_index))
	return VNET_API_ERROR_INVALID_DECAP_NEXT;
#endif

      pool_get_aligned (pem->sessions, t, CLIB_CACHE_LINE_BYTES);
      clib_memset (t, 0, sizeof (*t));
      t->hqos_user_id = UINT32_MAX;

      //clib_memcpy (t->local_mac, hi->hw_address, vec_len (hi->hw_address));

      /* copy from arg structure */
#define _(x) t->x = a->x;
      foreach_copy_field;
#undef _

      clib_memcpy (t->server_mac, a->server_mac, 6);

      vnet_hw_interface_t *hi;
      if (vec_len (pem->free_pppoe_session_hw_if_indices) > 0)
	{
	  vnet_interface_main_t *im = &vnm->interface_main;
	  hw_if_index = pem->free_pppoe_session_hw_if_indices
	    [vec_len (pem->free_pppoe_session_hw_if_indices) - 1];
	  vec_dec_len (pem->free_pppoe_session_hw_if_indices, 1);

	  hi = vnet_get_hw_interface (vnm, hw_if_index);
	  hi->dev_instance = t - pem->sessions;
	  hi->hw_instance = hi->dev_instance;

	  /* clear old stats of freed session before reuse */
	  sw_if_index = hi->sw_if_index;
	  vnet_interface_counter_lock (im);
	  vlib_zero_combined_counter
	    (&im->combined_sw_if_counters[VNET_INTERFACE_COUNTER_TX],
	     sw_if_index);
	  vlib_zero_combined_counter (&im->combined_sw_if_counters
				      [VNET_INTERFACE_COUNTER_RX],
				      sw_if_index);
	  vlib_zero_simple_counter (&im->sw_if_counters
				    [VNET_INTERFACE_COUNTER_DROP],
				    sw_if_index);
	  vnet_interface_counter_unlock (im);
	}
      else
	{
	  hw_if_index = vnet_register_interface
	    (vnm, pppoe_device_class.index, t - pem->sessions,
	     pppoe_hw_class.index, t - pem->sessions);
	  hi = vnet_get_hw_interface (vnm, hw_if_index);
	}

      t->hw_if_index = hw_if_index;
      t->sw_if_index = sw_if_index = hi->sw_if_index;

      vec_validate_init_empty (pem->session_index_by_sw_if_index, sw_if_index,
			       ~0);
      pem->session_index_by_sw_if_index[sw_if_index] = t - pem->sessions;

      /* update pppoe fib with session_index */
      result.fields.session_index = t - pem->sessions;
      result.fields.sw_if_index = sw_if_index;
      pppoe_update_1 (&pem->session_table,
		      a->server_mac, clib_host_to_net_u16 (a->session_id),
		      &key, &bucket, &result);

      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, sw_if_index);
      si->flags &= ~VNET_SW_INTERFACE_FLAG_HIDDEN;
      vnet_sw_interface_set_flags (vnm, sw_if_index,
				   VNET_SW_INTERFACE_FLAG_ADMIN_UP);
      vnet_set_interface_l3_output_node (vnm->vlib_main, sw_if_index,
					 (u8 *) "tunnel-output");

      if (!is_ip6)
      {
          ip4_add_del_interface_address(vnm->vlib_main, 
                  sw_if_index,
                  &a->client_ip.ip4, 32, 0);
      }
      else
      {
          ip6_add_del_interface_address (vnm->vlib_main,
                  sw_if_index,
                  &a->client_ip.ip6,
			       128, 0);
      }

      /* add reverse route for client ip */
      fib_table_entry_path_add (a->decap_fib_index, &pfx,
				pppoe_fib_src, FIB_ENTRY_FLAG_NONE,
				fib_proto_to_dpo (pfx.fp_proto),
				&pfx.fp_addr, sw_if_index, ~0,
				1, NULL, FIB_ROUTE_PATH_FLAG_NONE);

    }
  else
    {
      /* deleting a session: session must exist */
      if (result.fields.session_index == ~0)
          return VNET_API_ERROR_NO_SUCH_ENTRY;

      t = pool_elt_at_index (pem->sessions, result.fields.session_index);
      sw_if_index = t->sw_if_index;

      vnet_reset_interface_l3_output_node (vnm->vlib_main, sw_if_index);
      vnet_sw_interface_set_flags (vnm, t->sw_if_index, 0 /* down */ );
      vnet_sw_interface_t *si = vnet_get_sw_interface (vnm, t->sw_if_index);
      si->flags |= VNET_SW_INTERFACE_FLAG_HIDDEN;

      vec_add1 (pem->free_pppoe_session_hw_if_indices, t->hw_if_index);

      pem->session_index_by_sw_if_index[t->sw_if_index] = ~0;

      /* update pppoe fib with session_inde=~0x */
      result.fields.session_index = ~0;
      pppoe_update_1 (&pem->session_table,
		      a->server_mac, clib_host_to_net_u16 (a->session_id),
		      &key, &bucket, &result);

      if (!is_ip6)
      {
          ip4_add_del_interface_address(vnm->vlib_main, 
                  sw_if_index,
                  &a->client_ip.ip4, 32, 1);
      }
      else
      {
          ip6_add_del_interface_address (vnm->vlib_main,
                  sw_if_index,
                  &a->client_ip.ip6,
			       128, 1);
      }


      /* delete reverse route for client ip */
      fib_table_entry_path_remove (a->decap_fib_index, &pfx,
				   pppoe_fib_src,
				   fib_proto_to_dpo (pfx.fp_proto),
				   &pfx.fp_addr,
				   sw_if_index, ~0, 1,
				   FIB_ROUTE_PATH_FLAG_NONE);

      pool_put (pem->sessions, t);
    }

  if (sw_if_indexp)
    *sw_if_indexp = sw_if_index;

  return 0;
}
#endif

static clib_error_t *
pppoe_add_del_session_command_fn (vlib_main_t * vm,
				  unformat_input_t * input,
				  vlib_cli_command_t * cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  u16 session_id = 0;
  ip46_address_t client_ip;
  ip46_address_t server_ip;
  u8 is_add = 1;
  u8 client_ip_set = 0;
  u8 ipv4_set = 0;
  u8 ipv6_set = 0;
  u32 encap_if_index = ~0;
  u8 encap_set = 0;
  u32 parent_sw_if_index = ~0;
  u32 outer_tpid = 0;
  u32 outer_vlan = 0;
  u32 inner_tpid = 0;
  u32 inner_vlan = 0;
  u8 qinq_fields = 0;
  u32 decap_fib_index = 0;
  /* referenced by foreach_copy_field macro expansion below; keeps CLI
   * path zeroed (IPv6 unsupported on CLI) */
  ip46_address_t client_ip6;
  u32 decap_fib_index6 = 0;
  u8 client_route_valid6 = 0;
  u8 server_mac[6] = { 0 };
  u8 server_mac_set = 0;
  int rv;
  u32 tmp;
  vnet_pppoe_add_del_session_args_t _a, *a = &_a;
  u32 session_sw_if_index;
  clib_error_t *error = NULL;

  /* Cant "universally zero init" (={0}) due to GCC bug 53119 */
  clib_memset (&client_ip, 0, sizeof client_ip);
  clib_memset (&client_ip6, 0, sizeof client_ip6);

  /* Get a line of input. */
  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (line_input, "del"))
	{
	  is_add = 0;
	}
      else if (unformat (line_input, "session-id %d", &session_id))
	;
      else if (unformat (line_input, "encap-if-index %d", &encap_if_index))
      {
          encap_set = 1;
      }
      else if (unformat (line_input, "qinq-interface %U",
			 unformat_vnet_sw_interface, vnet_get_main (),
			 &encap_if_index))
	{
	  encap_set = 1;
	  qinq_fields |= 1 << 0;
	}
      else if (unformat (line_input, "parent %U",
			 unformat_vnet_sw_interface, vnet_get_main (),
			 &parent_sw_if_index))
	qinq_fields |= 1 << 1;
      else if (unformat (line_input, "outer-tpid %x", &outer_tpid))
	qinq_fields |= 1 << 2;
      else if (unformat (line_input, "outer-vlan %u", &outer_vlan))
	qinq_fields |= 1 << 3;
      else if (unformat (line_input, "inner-tpid %x", &inner_tpid))
	qinq_fields |= 1 << 4;
      else if (unformat (line_input, "inner-vlan %u", &inner_vlan))
	qinq_fields |= 1 << 5;
      else if (unformat (line_input, "client-ip %U",
			 unformat_ip4_address, &client_ip.ip4))
	{
	  client_ip_set = 1;
	  ipv4_set = 1;
	}
      else if (unformat (line_input, "client-ip %U",
			 unformat_ip6_address, &client_ip.ip6))
	{
	  client_ip_set = 1;
	  ipv6_set = 1;
	}
      else if (unformat (line_input, "server-ip %U",
			 unformat_ip4_address, &server_ip.ip4))
	{
	}
      else if (unformat (line_input, "server-ip %U",
			 unformat_ip6_address, &server_ip.ip6))
	{
	}
      else if (unformat (line_input, "decap-vrf-id %d", &tmp))
	{
	  if (ipv6_set)
	    decap_fib_index = fib_table_find (FIB_PROTOCOL_IP6, tmp);
	  else
	    decap_fib_index = fib_table_find (FIB_PROTOCOL_IP4, tmp);

	  if (decap_fib_index == ~0)
	    {
	      error =
		clib_error_return (0, "nonexistent decap fib id %d", tmp);
	      goto done;
	    }
	}
      else
	if (unformat
	    (line_input, "server-mac %U", unformat_ethernet_address,
	     server_mac))
        server_mac_set = 1;
    else
	{
	  error = clib_error_return (0, "parse error: '%U'",
				     format_unformat_error, line_input);
	  goto done;
	}
    }

  if (client_ip_set == 0)
    {
      error =
	clib_error_return (0, "session client ip address not specified");
      goto done;
    }

  if (encap_set == 0)
    {
      error =
	clib_error_return (0, "session encap if index not specified");
      goto done;
    }

  if (ipv4_set && ipv6_set)
    {
      error = clib_error_return (0, "both IPv4 and IPv6 addresses specified");
      goto done;
    }

  if (server_mac_set == 0)
    {
      error = clib_error_return (0, "session client mac not specified");
      goto done;
    }

  if (qinq_fields != 0 && qinq_fields != 0x3f)
    {
      error = clib_error_return (0, "incomplete QinQ session parameters");
      goto done;
    }

  if (qinq_fields &&
      (outer_tpid > 0xffff || inner_tpid > 0xffff ||
       outer_vlan < QINQ_VLAN_MIN || outer_vlan > QINQ_VLAN_MAX ||
       inner_vlan < QINQ_VLAN_MIN || inner_vlan > QINQ_VLAN_MAX))
    {
      error = clib_error_return (0, "invalid QinQ TPID or VLAN");
      goto done;
    }

  clib_memset (a, 0, sizeof (*a));

  a->is_add = is_add;
  a->is_ip6 = ipv6_set;

#define _(x) a->x = x;
  foreach_copy_field;
#undef _

  clib_memcpy (a->server_mac, server_mac, 6);

  if (qinq_fields)
    {
      a->qinq.has_qinq = 1;
      a->qinq.parent_sw_if_index = parent_sw_if_index;
      a->qinq.outer_tpid = (u16) outer_tpid;
      a->qinq.outer_vlan = (u16) outer_vlan;
      a->qinq.inner_tpid = (u16) inner_tpid;
      a->qinq.inner_vlan = (u16) inner_vlan;
    }

  rv = vnet_pppoe_add_del_session (a, &session_sw_if_index);

  switch (rv)
    {
    case 0:
      if (is_add)
	vlib_cli_output (vm, "%U\n", format_vnet_sw_if_index_name,
			 vnet_get_main (), session_sw_if_index);
      break;

    case VNET_API_ERROR_TUNNEL_EXIST:
      error = clib_error_return (0, "session already exists...");
      goto done;

    case VNET_API_ERROR_NO_SUCH_ENTRY:
      error = clib_error_return (0, "session does not exist...");
      goto done;

    default:
      error = clib_error_return
	(0, "vnet_pppoe_add_del_session returned %d", rv);
      goto done;
    }

done:
  unformat_free (line_input);

  return error;
}

/*?
 * Add or delete a PPPoE Session.
 *
 * @cliexpar
 * Example of how to create a PPPoE Session:
 * @cliexcmd{create pppoe session client-ip 10.0.3.1 session-id 13
 *             server-mac 00:01:02:03:04:05 }
 * Example of how to delete a PPPoE Session:
 * @cliexcmd{create pppoe session client-ip 10.0.3.1 session-id 13
 *             server-mac 00:01:02:03:04:05 del }
 ?*/
/* *INDENT-OFF* */
VLIB_CLI_COMMAND (create_pppoe_session_command, static) = {
  .path = "create lcp pppoe session",
  .short_help =
  "create pppoe session client-ip <client-ip> server-ip <server-ip> session-id <nn>"
  " server-mac <server-mac> [encap-if-index <nn> | qinq-interface <subport>"
  " parent <parent> outer-tpid <hex> outer-vlan <vid> inner-tpid <hex>"
  " inner-vlan <vid>] [decap-vrf-id <nn>] [del]",
  .function = pppoe_add_del_session_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
pppoe_vnet_ip_route_cmd (vlib_main_t * vm,
		   unformat_input_t * main_input, vlib_cli_command_t * cmd)
{
  unformat_input_t _line_input, *line_input = &_line_input;
  u32 table_id, is_del, fib_index, payload_proto;
  //dpo_id_t dpo = DPO_INVALID, 
  dpo_id_t *dpos = NULL;
  fib_route_path_t *rpaths = NULL, rpath;
  fib_prefix_t *prefixs = NULL, pfx;
  clib_error_t *error = NULL;
  f64 count;
  int i;

  is_del = 0;
  table_id = 0;
  count = 1;
  clib_memset (&pfx, 0, sizeof (pfx));

  /* Get a line of input. */
  if (!unformat_user (main_input, unformat_line_input, line_input))
    return 0;

  while (unformat_check_input (line_input) != UNFORMAT_END_OF_INPUT)
    {
      clib_memset (&rpath, 0, sizeof (rpath));

      if (unformat (line_input, "table %d", &table_id))
	;
      else if (unformat (line_input, "count %f", &count))
	;

      else if (unformat (line_input, "%U/%d",
			 unformat_ip4_address, &pfx.fp_addr.ip4, &pfx.fp_len))
	{
	  payload_proto = pfx.fp_proto = FIB_PROTOCOL_IP4;
	  vec_add1 (prefixs, pfx);
	}
      else if (unformat (line_input, "%U/%d",
			 unformat_ip6_address, &pfx.fp_addr.ip6, &pfx.fp_len))
	{
	  payload_proto = pfx.fp_proto = FIB_PROTOCOL_IP6;
	  vec_add1 (prefixs, pfx);
	}
      else if (unformat (line_input, "via %U",
			 unformat_fib_route_path, &rpath, &payload_proto))
	{
	  vec_add1 (rpaths, rpath);
	}
#if 0
      else if (vec_len (prefixs) > 0 &&
	       unformat (line_input, "via %U",
			 unformat_dpo, &dpo, prefixs[0].fp_proto))
	{
	  vec_add1 (dpos, dpo);
	}
#endif
      else if (unformat (line_input, "del"))
	is_del = 1;
      else if (unformat (line_input, "add"))
	is_del = 0;
      else
	{
	  error = unformat_parse_error (line_input);
	  goto done;
	}
    }

  if (vec_len (prefixs) == 0)
    {
      error =
	clib_error_return (0, "expected ip4/ip6 destination address/length.");
      goto done;
    }

  if (!is_del && vec_len (rpaths) + vec_len (dpos) == 0)
    {
      error = clib_error_return (0, "expected paths.");
      goto done;
    }

  if (~0 == table_id)
    {
      /*
       * if no table_id is passed we will manipulate the default
       */
      fib_index = 0;
    }
  else
    {
      fib_index = fib_table_find (prefixs[0].fp_proto, table_id);

      if (~0 == fib_index)
	{
	  error = clib_error_return (0, "Nonexistent table id %d", table_id);
	  goto done;
	}
    }

  for (i = 0; i < vec_len (prefixs); i++)
    {
      if (is_del && 0 == vec_len (rpaths))
	{
	  fib_table_entry_delete (fib_index, &prefixs[i], pppoe_fib_src);
	}
      else if (!is_del && 1 == vec_len (dpos))
	{
	  fib_table_entry_special_dpo_add (fib_index,
					   &prefixs[i],
					   pppoe_fib_src,
					   FIB_ENTRY_FLAG_EXCLUSIVE,
					   &dpos[0]);
	  dpo_reset (&dpos[0]);
	}
      else if (vec_len (dpos) > 0)
	{
	  error =
	    clib_error_return (0,
			       "Load-balancing over multiple special adjacencies is unsupported");
	  goto done;
	}
      else if (0 < vec_len (rpaths))
	{
	  u32 k, n;
	  f64 t[2];
	  n = count;
	  t[0] = vlib_time_now (vm);

	  for (k = 0; k < n; k++)
	    {
	      fib_prefix_t rpfx = {
		.fp_len = prefixs[i].fp_len,
		.fp_proto = prefixs[i].fp_proto,
		.fp_addr = prefixs[i].fp_addr,
	      };

	      if (!fib_prefix_validate (&rpfx))
		{
		  vlib_cli_output (vm, "Invalid prefix len: %d", rpfx.fp_len);
		  continue;
		}

	      if (is_del)
		fib_table_entry_path_remove2 (fib_index,
					      &rpfx, pppoe_fib_src, rpaths);
	      else
		fib_table_entry_path_add2 (fib_index,
					   &rpfx,
					   pppoe_fib_src,
					   FIB_ENTRY_FLAG_NONE, rpaths);

	      fib_prefix_increment (&prefixs[i]);
	    }

	  t[1] = vlib_time_now (vm);
	  if (count > 1)
	    vlib_cli_output (vm, "%.6e routes/sec", count / (t[1] - t[0]));
	}
      else
	{
	  error = clib_error_return (0, "Don't understand what you want...");
	  goto done;
	}
    }

done:
  vec_free (dpos);
  vec_free (prefixs);
  vec_free (rpaths);
  unformat_free (line_input);
  return error;
}

VLIB_CLI_COMMAND (pppoe_ip_route_command, static) = {
  .path = "pppoe ip route",
  .short_help = "pppoe ip route [add|del] [count <n>] <dst-ip-addr>/<width> [table "
		"<table-id>] via [next-hop-address] [next-hop-interface] "
		"[next-hop-table <value>] [weight <value>] [preference "
		"<value>] [udp-encap <value>] [ip4-lookup-in-table <value>] "
		"[ip6-lookup-in-table <value>] [mpls-lookup-in-table <value>] "
		"[resolve-via-host] [resolve-via-connected] [rx-ip4 "
		"<interface>] [out-labels <value value value>]",
  .function = pppoe_vnet_ip_route_cmd,
  .is_mp_safe = 1,
};

u8 *
format_pppoe_session (u8 * s, va_list * args)
{
  pppoe_session_t *t = va_arg (*args, pppoe_session_t *);
  pppoe_main_t *pem = &pppoe_main;

  s = format (s, "[%d] sw-if-index %d client-ip %U server-ip %U session-id %d ",
	      t - pem->sessions, t->sw_if_index,
	      format_ip46_address, &t->client_ip, IP46_TYPE_ANY,
	      format_ip46_address, &t->server_ip, IP46_TYPE_ANY,
	      t->session_id);

  s = format (s, "encap-if-index %d decap-fib-index %d\n",
	      t->encap_if_index, t->decap_fib_index);

  s = format (s, "    client-ip6 %U decap-fib-index6 %d route-valid %d route-valid6 %d\n",
	      format_ip46_address, &t->client_ip6, IP46_TYPE_ANY,
	      t->decap_fib_index6, t->client_route_valid,
	      t->client_route_valid6);

  s = format (s, "    local-mac %U  server-mac %U",
	      format_ethernet_address, t->local_mac,
	      format_ethernet_address, t->server_mac);

  if (t->has_qinq)
    s = format (s, "\n    qinq parent %U tags 0x%04x/%u 0x%04x/%u",
		format_vnet_sw_if_index_name, pem->vnet_main,
		t->parent_sw_if_index, t->outer_tpid, t->outer_vlan,
		t->inner_tpid, t->inner_vlan);

  return s;
}

/* *INDENT-OFF* */
static clib_error_t *
show_pppoe_session_command_fn (vlib_main_t * vm,
			       unformat_input_t * input,
			       vlib_cli_command_t * cmd)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_session_t *t;

  if (pool_elts (pem->sessions) == 0)
    vlib_cli_output (vm, "No pppoe sessions configured...");

  pool_foreach (t, pem->sessions)
		 {
		    vlib_cli_output (vm, "%U",format_pppoe_session, t);
		}

  return 0;
}
/*?
 * Display all the PPPoE Session entries.
 *
 * @cliexpar
 * Example of how to display the PPPoE Session entries:
 * @cliexstart{show pppoe session}
 * [0] client-ip 10.0.3.1 session_id 13 encap-if-index 0 decap-vrf-id 13 sw_if_index 5
 *     local-mac a0:b0:c0:d0:e0:f0 server-mac 00:01:02:03:04:05
 * @cliexend
 ?*/
/* *INDENT-OFF* */
VLIB_CLI_COMMAND (show_pppoe_session_command, static) = {
    .path = "show lcp pppoe session",
    .short_help = "show lcp pppoe session",
    .function = show_pppoe_session_command_fn,
};
/* *INDENT-ON* */

typedef struct pppoe_show_walk_ctx_t_
{
  vlib_main_t *vm;
  u8 first_entry;
  u32 total_entries;
} pppoe_show_walk_ctx_t;

static int
pppoe_show_walk_cb (BVT (clib_bihash_kv) * kvp, void *arg)
{
  pppoe_show_walk_ctx_t *ctx = arg;
  pppoe_entry_result_t result;
  pppoe_entry_key_t key;

  if (ctx->first_entry)
    {
      ctx->first_entry = 0;
      vlib_cli_output (ctx->vm,
		       "%=19s%=12s%=15s%=12s%=13s%=14s",
		       "Mac-Address", "session_id", "in_sw_if_index", "in_vlan_id", "sw_if_index",
		       "session_index");
    }

  key.raw[0] = kvp->key[0];
  key.raw[1] = kvp->key[1];
  result.raw = kvp->value;

  vlib_cli_output (ctx->vm,
		   "%=19U%=12d%=15d%=12d%=13d%=14d",
		   format_ethernet_address, key.fields.mac,
		   clib_net_to_host_u16 (key.fields.session_id),
           key.fields.sw_if_index,
           key.fields.vlan_id,
		   result.fields.sw_if_index == ~0
		   ? -1 : result.fields.sw_if_index,
		   result.fields.session_index == ~0
		   ? -1 : result.fields.session_index);
  ctx->total_entries++;

  return (BIHASH_WALK_CONTINUE);
}

/** Display the contents of the PPPoE Fib. */
static clib_error_t *
show_pppoe_fib_command_fn (vlib_main_t * vm,
			   unformat_input_t * input, vlib_cli_command_t * cmd)
{
  pppoe_main_t *pem = &pppoe_main;
  pppoe_show_walk_ctx_t ctx = {
    .first_entry = 1,
    .vm = vm,
  };

  BV (clib_bihash_foreach_key_value_pair)
    (&pem->session_table, pppoe_show_walk_cb, &ctx);

  if (ctx.total_entries == 0)
    vlib_cli_output (vm, "no pppoe fib entries");
  else
    vlib_cli_output (vm, "%lld pppoe fib entries", ctx.total_entries);

  return 0;
}

/*?
 * This command displays the MAC Address entries of the PPPoE FIB table.
 * Output can be filtered to just get the number of MAC Addresses or display
 * each MAC Address.
 *
 * @cliexpar
 * Example of how to display the number of MAC Address entries in the PPPoE
 * FIB table:
 * @cliexstart{show pppoe fib}
 *    Mac Address    session_id    Interface         sw_if_index session_index
 * 52:54:00:53:18:33   1        GigabitEthernet0/8/0      2          0
 * 52:54:00:53:18:55   2        GigabitEthernet0/8/1      3          1
 * @cliexend
?*/
/* *INDENT-OFF* */
VLIB_CLI_COMMAND (show_pppoe_fib_command, static) = {
    .path = "show lcp pppoe fib",
    .short_help = "show lcp pppoe fib",
    .function = show_pppoe_fib_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
pppoe_set_echo_proxy_command_fn (vlib_main_t * vm,
                                 unformat_input_t * input,
                                 vlib_cli_command_t * cmd)
{
  clib_error_t *error = NULL;
  unformat_input_t _line_input, *line_input = &_line_input;

  if (!unformat_user (input, unformat_line_input, line_input))
    return 0;

  if (unformat (line_input, "enable"))
    pppoe_main.echo_proxy_enable = 1;
  else if (unformat (line_input, "disable"))
    pppoe_main.echo_proxy_enable = 0;
  else
    error = clib_error_return (0, "usage: pppoe set echo-proxy [enable|disable]");

  unformat_free (line_input);
  return error;
}

/*?
 * Enable or disable stateless LCP Echo proxy replies.
 *
 * @cliexpar
 * Example:
 * @cliexcmd{pppoe set echo-proxy enable}
 * @cliexcmd{pppoe set echo-proxy disable}
?*/
/* *INDENT-OFF* */
VLIB_CLI_COMMAND (pppoe_set_echo_proxy_command, static) = {
  .path = "pppoe set echo-proxy",
  .short_help = "pppoe set echo-proxy [enable|disable]",
  .function = pppoe_set_echo_proxy_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
pppoe_interface_pool_ensure_command_fn (vlib_main_t *vm,
					unformat_input_t *input,
					vlib_cli_command_t *cmd)
{
  u32 target = 0, batch = 0;

  if (!unformat (input, "%u", &target))
    return clib_error_return (0, "expected target count, e.g. 50000");

  if (unformat (input, "batch %u", &batch))
    ;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'",
			      format_unformat_error, input);

  lcp_pppoe_hw_if_pool_ensure (target, batch);
  vlib_cli_output (vm,
		   "pppoe hw-if pool ensure %u accepted (created=%u free=%u growing=%u batch=%u)",
		   target, pppoe_main.next_pppoe_dev_instance,
		   vec_len (pppoe_main.free_pppoe_session_hw_if_indices),
		   pppoe_main.hw_if_pool_growing, pppoe_main.hw_if_pool_batch);
  return 0;
}

/*?
 * Pre-create PPPoE hw/sw interfaces into the free pool for fast recycle.
 *
 * @cliexcmd{pppoe interface pool ensure 50000}
 * @cliexcmd{pppoe interface pool ensure 50000 batch 256}
?*/
VLIB_CLI_COMMAND (pppoe_interface_pool_ensure_command, static) = {
  .path = "pppoe interface pool ensure",
  .short_help = "pppoe interface pool ensure <count> [batch <n>]",
  .function = pppoe_interface_pool_ensure_command_fn,
};

static clib_error_t *
pppoe_interface_pool_show_command_fn (vlib_main_t *vm,
				      unformat_input_t *input,
				      vlib_cli_command_t *cmd)
{
  pppoe_main_t *pem = &pppoe_main;

  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "unknown input `%U'",
			      format_unformat_error, input);

  vlib_cli_output (vm,
		   "pppoe hw-if pool: target=%u created=%u free=%u growing=%u batch=%u",
		   pem->hw_if_pool_target, pem->next_pppoe_dev_instance,
		   vec_len (pem->free_pppoe_session_hw_if_indices),
		   pem->hw_if_pool_growing, pem->hw_if_pool_batch);
  return 0;
}

/*?
 * Display PPPoE hw-interface warm pool status.
 *
 * @cliexcmd{pppoe interface pool show}
?*/
VLIB_CLI_COMMAND (pppoe_interface_pool_show_command, static) = {
  .path = "pppoe interface pool show",
  .short_help = "pppoe interface pool show",
  .function = pppoe_interface_pool_show_command_fn,
};


#define foreach_lcp_pppoe                                                       \
  _ (DROP, "error-drop")                                                      \
  _ (IO, "interface-output")                                                  \
  _ (COPP_PUNT, "linux-cp-copp-punt")

typedef enum
{
#define _(sym, str) LCP_PPPOE_NEXT_##sym,
  foreach_lcp_pppoe
#undef _
    LCP_PPPOE_N_NEXT,
} lcp_pppoe_next_t;

static_always_inline u32
lcp_pppoe_apply_copp (vlib_main_t *vm, vlib_buffer_t *b,
		      vl_api_lcp_trap_type_t trap_id, u8 default_action,
		      u32 original_next, u32 drop_next, u32 punt_next,
		      u32 *next)
{
  lcp_action_result_t result;

  if (!lcp_buffer_set_trap_id (b, trap_id))
    {
      *next = drop_next;
      return LCP_PUNT_BUFFER_INVALID;
    }

  result = lcp_punt_process_with_default (vm, b, default_action);
  switch (result.disposition)
    {
    case LCP_DISPOSITION_DROP:
      *next = drop_next;
      break;
    case LCP_DISPOSITION_FORWARD:
    case LCP_DISPOSITION_COPY:
      *next = original_next;
      break;
    case LCP_DISPOSITION_TRAP:
      *next = punt_next;
      break;
    }

  return result.cpu_bi;
}

typedef struct lcp_pppoe_trace_t_
{
  u32 sw_if_index;
  u32 qinq_sw_if_index;
  u32 rule_id;
  u16 outer_vlan;
  u16 inner_vlan;
  u8 is_host;
  u8 qinq_valid;
} lcp_pppoe_trace_t;

/* packet trace format function */
static u8 *
format_lcp_pppoe_trace (u8 *s, va_list *args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  lcp_pppoe_trace_t *t = va_arg (*args, lcp_pppoe_trace_t *);

  s = format (s, "pppoe: sw_if_index %d direction %s\n", t->sw_if_index,
              t->is_host ? "host-to-phy" : "phy-to-host");

  if (t->qinq_valid)
    s = format (s, " qinq subport %u rule %u vlan %u/%u",
		t->qinq_sw_if_index, t->rule_id, t->outer_vlan,
		t->inner_vlan);

  return s;
}

static_always_inline void
lcp_pppoe_trace_set (lcp_pppoe_trace_t *t, vlib_buffer_t *b,
		     u32 sw_if_index, u8 is_host)
{
  const qinq_subport_t *subport = qinq_subport_get_by_sw_if_index (
    vnet_buffer (b)->sw_if_index[VLIB_RX]);

  t->sw_if_index = sw_if_index;
  t->is_host = is_host;
  t->qinq_valid = subport != 0;
  if (subport)
    {
      ethernet_header_t *ethernet = ethernet_buffer_get_header (b);
      ethernet_vlan_header_t *outer =
	(ethernet_vlan_header_t *) (ethernet + 1);
      ethernet_vlan_header_t *inner = outer + 1;

      t->qinq_sw_if_index = subport->sw_if_index;
      t->rule_id = subport->rule_id;
      t->outer_vlan =
	clib_net_to_host_u16 (outer->priority_cfi_and_id) & 0x0fff;
      t->inner_vlan =
	clib_net_to_host_u16 (inner->priority_cfi_and_id) & 0x0fff;
    }
}
VLIB_NODE_FN (lcp_pppoe_punt_node) (vlib_main_t * vm,
             vlib_node_runtime_t * node,
             vlib_frame_t * frame)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index = node->cached_next_index;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  u32 copies[VLIB_FRAME_SIZE];
  u32 n_copies = 0;

  while (n_left_from > 0)
  {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from >= 2 && n_left_to_next >= 2)
      {
          u32 bi0, bi1;
          vlib_buffer_t *b0, *b1;
          u32 next0, next1;
          u32 sw_if_index0, sw_if_index1;
          lcp_itf_pair_t *lip0 = NULL;
          lcp_itf_pair_t *lip1 = NULL;
          u32 lipi0 = 0;
          u32 lipi1 = 0;
          u32 is_host0 = 0;
          u32 is_host1 = 0;
          u8 len0, len1;
          u32 copy_bi;

          bi0 = from[0];
          bi1 = from[1];

          to_next[0] = bi0;
          to_next[1] = bi1;

          b0 = vlib_get_buffer (vm, bi0);
          b1 = vlib_get_buffer (vm, bi1);

          next0 = next1 = LCP_PPPOE_NEXT_DROP;

          sw_if_index0 = qinq_buffer_rx_parent (b0);
          sw_if_index1 = qinq_buffer_rx_parent (b1);

          vnet_feature_next (&next0, b0);
          vnet_feature_next (&next1, b1);

	      lipi0 = lcp_itf_pair_find_by_phy (sw_if_index0); 
          if (lipi0 == INDEX_INVALID)
          {
              if ((b0->flags & VLIB_BUFFER_NOT_PHY_INTF) && vnet_buffer2(b0)->l2_rx_sw_if_index != ~0)
              {
                  u32 l2_rx_sw_if_index0 = vnet_buffer2(b0)->l2_rx_sw_if_index;

                  vnet_sw_interface_t *si0 = vnet_get_sw_interface(vnet_get_main (), l2_rx_sw_if_index0);
                  if( si0 && si0->type == VNET_SW_INTERFACE_TYPE_SUB ) {
                      l2_rx_sw_if_index0 = si0->sup_sw_if_index;
                  }
                  lipi0 = lcp_itf_pair_find_by_phy (l2_rx_sw_if_index0);
                  /* CoPP delivery resolves the BVI ingress again. Keep the
                   * physical/subinterface index until that CPU branch uses it. */
              }
              if (lipi0 == INDEX_INVALID)
              {
                  lipi0 = lcp_itf_pair_find_by_host (sw_if_index0);
                  if (lipi0 != INDEX_INVALID)
                  {
                      is_host0 = 1;
                      /* PPPoE control-plane traffic from Linux uses the
                       * control traffic class. */
                      lcp_set_max_tc (b0);
                  }
              }
          }
          lip0 = lcp_itf_pair_get (lipi0);

          if (lip0)
          {
              next0 = LCP_PPPOE_NEXT_IO;
              vnet_buffer (b0)->sw_if_index[VLIB_TX] = is_host0 ? lip0->lip_phy_sw_if_index : lip0->lip_host_sw_if_index;
              /*
               * rewind to eth header, copy, advance back to current
               */
              len0 = ((u8 *) vlib_buffer_get_current (b0) -
                      (u8 *) ethernet_buffer_get_header (b0));
              vlib_buffer_advance (b0, -len0);
          }

          /* CoPP applies only to packets entering from the dataplane.  A
           * packet injected by Linux must continue to the paired physical
           * interface and must never be punted back to Linux. */
          if (!is_host0)
            {
              copy_bi = lcp_pppoe_apply_copp (
                vm, b0, LCP_TRAP_PPPOE_DISCOVERY, LCP_COPP_ACTION_TRAP,
                next0, LCP_PPPOE_NEXT_DROP, LCP_PPPOE_NEXT_COPP_PUNT,
                &next0);
              if (copy_bi != LCP_PUNT_BUFFER_INVALID)
                copies[n_copies++] = copy_bi;
            }

	      lipi1 = lcp_itf_pair_find_by_phy ( sw_if_index1);
          if (lipi1 == INDEX_INVALID)
          {
              if ((b1->flags & VLIB_BUFFER_NOT_PHY_INTF) && vnet_buffer2(b1)->l2_rx_sw_if_index != ~0)
              {
                  u32 l2_rx_sw_if_index1 = vnet_buffer2(b1)->l2_rx_sw_if_index;

                  vnet_sw_interface_t *si1 = vnet_get_sw_interface(vnet_get_main (), l2_rx_sw_if_index1);
                  if( si1 && si1->type == VNET_SW_INTERFACE_TYPE_SUB ) {
                      l2_rx_sw_if_index1 = si1->sup_sw_if_index;
                  }
                  lipi1 = lcp_itf_pair_find_by_phy (l2_rx_sw_if_index1);
                  /* CoPP delivery resolves the BVI ingress again. Keep the
                   * physical/subinterface index until that CPU branch uses it. */
              }
              if (lipi1 == INDEX_INVALID)
              {
                  lipi1 = lcp_itf_pair_find_by_host (sw_if_index1);
                  if (lipi1 != INDEX_INVALID)
                  {
                      is_host1 = 1;
                      /* PPPoE control-plane traffic from Linux uses the
                       * control traffic class. */
                      lcp_set_max_tc (b1);
                  }
              }
          }
          lip1 = lcp_itf_pair_get (lipi1);

          if (lip1)
          {
              next1 = LCP_PPPOE_NEXT_IO;
              vnet_buffer (b1)->sw_if_index[VLIB_TX] = is_host1 ? lip1->lip_phy_sw_if_index : lip1->lip_host_sw_if_index;
              /*
               * rewind to eth header, copy, advance back to current
               */
              len1 = ((u8 *) vlib_buffer_get_current (b1) -
                      (u8 *) ethernet_buffer_get_header (b1));
              vlib_buffer_advance (b1, -len1);
          }

          if (!is_host1)
            {
              copy_bi = lcp_pppoe_apply_copp (
                vm, b1, LCP_TRAP_PPPOE_DISCOVERY, LCP_COPP_ACTION_TRAP,
                next1, LCP_PPPOE_NEXT_DROP, LCP_PPPOE_NEXT_COPP_PUNT,
                &next1);
              if (copy_bi != LCP_PUNT_BUFFER_INVALID)
                copies[n_copies++] = copy_bi;
            }

          if (b0->flags & VLIB_BUFFER_IS_TRACED)
          {
              lcp_pppoe_trace_t *t =
                  vlib_add_trace (vm, node, b0, sizeof (*t));

              lcp_pppoe_trace_set (t, b0, sw_if_index0, is_host0);
          }

          if (b1->flags & VLIB_BUFFER_IS_TRACED)
          {
              lcp_pppoe_trace_t *t =
                  vlib_add_trace (vm, node, b1, sizeof (*t));

              lcp_pppoe_trace_set (t, b1, sw_if_index1, is_host1);
          }

          from += 2;
          n_left_from -= 2;
          to_next += 2;
          n_left_to_next -= 2;

          vlib_validate_buffer_enqueue_x2 (vm, node, next_index,
                  to_next, n_left_to_next,
                  bi0, bi1, next0, next1);
      }

      while (n_left_from > 0 && n_left_to_next > 0)
      {
          u32 bi0;
          vlib_buffer_t *b0;
          u32 next0;
          u32 sw_if_index0;
	      lcp_itf_pair_t *lip0 = NULL;
	      u32 lipi0 = 0;
          u32 is_host0 = 0;
          u32 copy_bi;
	  u8 len0;

          bi0 = from[0];
          to_next[0] = bi0;

          b0 = vlib_get_buffer (vm, bi0);

          next0 = LCP_PPPOE_NEXT_DROP;

          /* most packets will follow feature arc */
          vnet_feature_next (&next0, b0);

          sw_if_index0 = qinq_buffer_rx_parent (b0);

	      lipi0 = lcp_itf_pair_find_by_phy (sw_if_index0); 
          if (lipi0 == INDEX_INVALID)
          {
              if ((b0->flags & VLIB_BUFFER_NOT_PHY_INTF) && vnet_buffer2(b0)->l2_rx_sw_if_index != ~0)
              {
                  u32 l2_rx_sw_if_index0 = vnet_buffer2(b0)->l2_rx_sw_if_index;

                  vnet_sw_interface_t *si0 = vnet_get_sw_interface(vnet_get_main (), l2_rx_sw_if_index0);
                  if( si0 && si0->type == VNET_SW_INTERFACE_TYPE_SUB ) {
                      l2_rx_sw_if_index0 = si0->sup_sw_if_index;
                  }
                  lipi0 = lcp_itf_pair_find_by_phy (l2_rx_sw_if_index0);
                  /* CoPP delivery resolves the BVI ingress again. Keep the
                   * physical/subinterface index until that CPU branch uses it. */
              }
              if (lipi0 == INDEX_INVALID)
              {
                  lipi0 = lcp_itf_pair_find_by_host (sw_if_index0);
                  if (lipi0 != INDEX_INVALID)
                  {
                      is_host0 = 1;
                      /* PPPoE control-plane traffic from Linux uses the
                       * control traffic class. */
                      lcp_set_max_tc (b0);
                  }
              }
          }
          lip0 = lcp_itf_pair_get (lipi0);

          if (lip0)
          {
              next0 = LCP_PPPOE_NEXT_IO;
              vnet_buffer (b0)->sw_if_index[VLIB_TX] = is_host0 ? lip0->lip_phy_sw_if_index : lip0->lip_host_sw_if_index;
              /*
               * rewind to eth header, copy, advance back to current
               */
              len0 = ((u8 *) vlib_buffer_get_current (b0) -
                      (u8 *) ethernet_buffer_get_header (b0));
              vlib_buffer_advance (b0, -len0);
          }

          if (!is_host0)
            {
              copy_bi = lcp_pppoe_apply_copp (
                vm, b0, LCP_TRAP_PPPOE_DISCOVERY, LCP_COPP_ACTION_TRAP,
                next0, LCP_PPPOE_NEXT_DROP, LCP_PPPOE_NEXT_COPP_PUNT,
                &next0);
              if (copy_bi != LCP_PUNT_BUFFER_INVALID)
                copies[n_copies++] = copy_bi;
            }

          if (b0->flags & VLIB_BUFFER_IS_TRACED)
          {
              lcp_pppoe_trace_t *t =
                  vlib_add_trace (vm, node, b0, sizeof (*t));

              lcp_pppoe_trace_set (t, b0, sw_if_index0, is_host0);
          }

          from += 1;
          n_left_from -= 1;
          to_next += 1;
          n_left_to_next -= 1;

          vlib_validate_buffer_enqueue_x1 (vm, node, next_index,
                  to_next, n_left_to_next,
                  bi0, next0);
      }

      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
  }

  if (n_copies)
    vlib_buffer_enqueue_to_single_next (vm, node, copies,
                                        LCP_PPPOE_NEXT_COPP_PUNT, n_copies);

  return frame->n_vectors;
}

/*
 * pppoe input graph node declaration
 */
/* *INDENT-OFF* */
VLIB_REGISTER_NODE(lcp_pppoe_punt_node) = {
  .name = "lcp-pppoe-punt",
  .vector_size = sizeof(u32),
  .type = VLIB_NODE_TYPE_INTERNAL,

  .n_errors = LINUXCP_N_ERROR,
  .error_counters = linuxcp_error_counters,

  .format_trace = format_lcp_pppoe_trace,

  .n_next_nodes = LCP_PPPOE_N_NEXT,
  .next_nodes =
  {
#define _(sym, node) [LCP_PPPOE_NEXT_##sym] = node,
    foreach_lcp_pppoe
#undef _
  },
};


#ifndef CLIB_MARCH_VARIANT
char * pppoe_error_strings[] = {
#define pppoe_error(n,s) s,
    pppoe_error (DECAPSULATED, "good packets decapsulated")
    pppoe_error (POLICER_DROP, "subscriber policer drop")
    pppoe_error (CONTROL_PLANE, "control plane packet")
    pppoe_error (NO_SUCH_SESSION, "no such sessions")
    pppoe_error (BAD_VER_TYPE, "bad version and type in pppoe header")
    pppoe_error (ECHO_REPLIED, "LCP echo-request answered locally")
    pppoe_error (ECHO_PROXY_NO_SESSION, "LCP echo-proxy: no session")
    pppoe_error (ECHO_PROXY_NO_MAGIC, "LCP echo-proxy: magic not set")
#undef pppoe_error
#undef _
};
#endif /* CLIB_MARCH_VARIANT */


typedef struct {
  u32 next_index;
  u32 session_index;
  u32 session_id;
  u32 error;
  u32 rx_sw_if_index;
  u32 next_sw_if_index;
  u32 result_sw_if_index;
  u32 qinq_parent_sw_if_index;
  u32 qinq_sw_if_index;
  u32 qinq_rule_id;
  u16 outer_tpid;
  u16 outer_vlan;
  u16 inner_tpid;
  u16 inner_vlan;
  u8 qinq_valid;
} pppoe_rx_trace_t;

static u8 * format_pppoe_rx_trace (u8 * s, va_list * args)
{
  CLIB_UNUSED (vlib_main_t * vm) = va_arg (*args, vlib_main_t *);
  CLIB_UNUSED (vlib_node_t * node) = va_arg (*args, vlib_node_t *);
  pppoe_rx_trace_t * t = va_arg (*args, pppoe_rx_trace_t *);

  if (t->session_index != ~0)
    {
      s = format (s, "PPPoE decap from ppp%d session_id %d next %d error %d, sw_if_index %d:%d:%d",
                  t->session_index, t->session_id, t->next_index, t->error,
                  t->rx_sw_if_index, t->next_sw_if_index, t->result_sw_if_index);
    }
  else
    {
      s = format (s, "PPPoE decap error - ppp%d session_id %d, sw_if_index %d:%d:%d ",
                  t->session_index, t->session_id,
                  t->rx_sw_if_index, t->next_sw_if_index, t->result_sw_if_index);
    }

  if (t->qinq_valid)
    s = format (s, " qinq subport %u parent %u rule %u tags "
		"0x%04x/%u 0x%04x/%u",
		t->qinq_sw_if_index, t->qinq_parent_sw_if_index,
		t->qinq_rule_id, t->outer_tpid, t->outer_vlan,
		t->inner_tpid, t->inner_vlan);

  return s;
}

static_always_inline int
lcp_pppoe_packet_header (vlib_buffer_t *b, ethernet_header_t **ethernet,
			 pppoe_header_t **pppoe, u32 *l2_len,
			 u16 *single_vlan_id)
{
  u8 *start;
  u16 type;

  vlib_buffer_reset (b);
  start = vlib_buffer_get_current (b);
  *ethernet = (ethernet_header_t *) start;
  *l2_len = ethernet_buffer_header_size (b);
  *single_vlan_id = 0;

  if (*l2_len < sizeof (**ethernet) ||
      b->current_length < *l2_len + sizeof (**pppoe))
    return 0;

  type = clib_net_to_host_u16 (
    clib_mem_unaligned (start + *l2_len - sizeof (u16), u16));
  if (type != ETHERNET_TYPE_PPPOE_DISCOVERY &&
      type != ETHERNET_TYPE_PPPOE_SESSION)
    return 0;

  if (*l2_len == sizeof (**ethernet) + sizeof (ethernet_vlan_header_t))
    {
      ethernet_vlan_header_t *vlan =
	(ethernet_vlan_header_t *) (start + sizeof (**ethernet));
      *single_vlan_id =
	clib_net_to_host_u16 (vlan->priority_cfi_and_id) & 0x0fff;
    }

  *pppoe = (pppoe_header_t *) (start + *l2_len);
  return 1;
}

static_always_inline void
lcp_pppoe_rx_key_carrier (vnet_main_t *vnm, vlib_buffer_t *b,
			  u16 single_vlan_id, u32 *key_sw_if_index,
			  u16 *key_vlan_id)
{
  u32 rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];
  vnet_sw_interface_t *rx_si;

  if (qinq_buffer_matches_rx (b))
    {
      *key_sw_if_index = rx_sw_if_index;
      *key_vlan_id = 0;
      return;
    }

  rx_si = vnet_get_sw_interface (vnm, rx_sw_if_index);
  if (rx_si && rx_si->type == VNET_SW_INTERFACE_TYPE_SUB &&
      bond_get_bond_if_by_sw_if_index (rx_si->sup_sw_if_index))
    *key_sw_if_index = rx_si->sup_sw_if_index;
  else if (bond_get_bond_if_by_sw_if_index (rx_sw_if_index))
    *key_sw_if_index = rx_sw_if_index;
  else if ((b->flags & VLIB_BUFFER_NOT_PHY_INTF) &&
      vnet_buffer2 (b)->l2_rx_sw_if_index != ~0)
    *key_sw_if_index = vnet_buffer2 (b)->l2_rx_sw_if_index;
  else
    *key_sw_if_index = rx_sw_if_index;

  *key_vlan_id = single_vlan_id;
}

VLIB_NODE_FN (pppoe_input_node) (vlib_main_t * vm,
             vlib_node_runtime_t * node,
             vlib_frame_t * frame)
{
  u32 n_left_from, *from, *to_next;
  u32 next_index = node->cached_next_index;
  pppoe_main_t *pem = &pppoe_main;
  vnet_main_t *vnm = pem->vnet_main;
  vnet_policer_main_t *pm = &vnet_policer_main;
  u32 thread_index = vm->thread_index;
  u32 pkts_decapsulated = 0;
  u64 policer_time =
    clib_cpu_time_now () >> POLICER_TICKS_PER_PERIOD_SHIFT;
  pppoe_entry_key_t cached_key;
  pppoe_entry_result_t cached_result;
  u32 stats_sw_if_index, stats_n_packets, stats_n_bytes;
  u32 copies[VLIB_FRAME_SIZE];
  u32 n_copies = 0;

  from = vlib_frame_vector_args (frame);
  n_left_from = frame->n_vectors;

  /* Clear the one-entry cache in case session table was updated */
  cached_key.raw[0] = ~0;
  cached_key.raw[1] = ~0;
  cached_result.raw = ~0;	/* warning be gone */
  stats_sw_if_index = ~0;
  stats_n_packets = stats_n_bytes = 0;

  while (n_left_from > 0)
  {
      u32 n_left_to_next;

      vlib_get_next_frame (vm, node, next_index, to_next, n_left_to_next);

      while (n_left_from > 0 && n_left_to_next > 0)
      {
          u32 bi0;
          vlib_buffer_t *b0;
          u32 next0;
          ethernet_header_t *h0;
          pppoe_header_t *pppoe0 = 0;
          u32 error0;
          u16 ppp_proto0 = 0;
          u16 single_vlan_id = 0;
          u16 lookup_vlan_id = 0;
          pppoe_session_t * t0;
          u32 sw_if_index = 0;
          u32 l2_len = 0;
          pppoe_entry_key_t key0;
          pppoe_entry_result_t result0;
          u32 bucket0;
          u32 len0;
          u32 new_sw_if_index0;
          const qinq_subport_t *qinq_trace = 0;
          u16 qinq_outer_tpid = 0;
          u16 qinq_outer_vlan = 0;
          u16 qinq_inner_tpid = 0;
          u16 qinq_inner_vlan = 0;

          bi0 = from[0];
          to_next[0] = bi0;

          b0 = vlib_get_buffer (vm, bi0);
          error0 = 0;

          result0.raw = ~0ULL;
          result0.fields.session_index = ~0;

          if (!lcp_pppoe_packet_header (b0, &h0, &pppoe0, &l2_len,
					&single_vlan_id))
            {
              error0 = PPPOE_ERROR_BAD_VER_TYPE;
              next0 = PPPOE_INPUT_NEXT_DROP;
              goto trace00;
            }

          lcp_pppoe_rx_key_carrier (vnm, b0, single_vlan_id, &sw_if_index,
				    &lookup_vlan_id);
          qinq_trace = qinq_subport_get_by_sw_if_index (
            vnet_buffer (b0)->sw_if_index[VLIB_RX]);
          if (qinq_trace)
            {
              ethernet_vlan_header_t *outer =
		(ethernet_vlan_header_t *) (h0 + 1);
              ethernet_vlan_header_t *inner = outer + 1;

              qinq_outer_tpid = clib_net_to_host_u16 (h0->type);
              qinq_outer_vlan = clib_net_to_host_u16 (
		outer->priority_cfi_and_id) & 0x0fff;
              qinq_inner_tpid = clib_net_to_host_u16 (outer->type);
              qinq_inner_vlan = clib_net_to_host_u16 (
		inner->priority_cfi_and_id) & 0x0fff;
            }

          /* Frames received on an LCP host interface were originated by
           * Linux.  Send them to the paired physical interface unchanged;
           * parsing them as dataplane input can classify control/session
           * misses and punt them straight back to Linux. */
          {
              u32 host_lipi = lcp_itf_pair_find_by_host (
                vnet_buffer (b0)->sw_if_index[VLIB_RX]);
              lcp_itf_pair_t *host_lip = lcp_itf_pair_get (host_lipi);

              if (host_lip != NULL)
                {
                  lcp_set_max_tc (b0);
                  vnet_buffer (b0)->sw_if_index[VLIB_TX] =
                    host_lip->lip_phy_sw_if_index;
                  next0 = PPPOE_INPUT_NEXT_OUTPUT;
                  goto trace00;
                }
          }

          ppp_proto0 = clib_net_to_host_u16(pppoe0->ppp_proto);   
          if ((ppp_proto0 != PPP_PROTOCOL_ip4)
             && (ppp_proto0 != PPP_PROTOCOL_ip6))
          {
              if (PREDICT_FALSE (pem->echo_proxy_enable
                                 && ppp_proto0 == PPP_PROTOCOL_lcp))
                {
                  u8 *lcp0 = (u8 *) (pppoe0 + 1);
                  if (lcp0[0] == 9 /* echo_request */)
                    {
                      u16 lcp_len;
                      pppoe_session_t *echo_sess = 0;

                      pppoe_lookup_1 (&pem->session_table, &cached_key,
                                      &cached_result, h0->src_address,
                                      pppoe0->session_id, sw_if_index,
                                      lookup_vlan_id,
                                      &key0, &bucket0, &result0);

                      if (PREDICT_FALSE (result0.fields.session_index == ~0))
                        {
                          error0 = PPPOE_ERROR_ECHO_PROXY_NO_SESSION;
                        }
                      else
                        {
                          echo_sess = pool_elt_at_index (
                            pem->sessions, result0.fields.session_index);
                          if (PREDICT_FALSE (!echo_sess->lcp_magic_valid))
                            error0 = PPPOE_ERROR_ECHO_PROXY_NO_MAGIC;
                          else
                            {
                              lcp_len = clib_net_to_host_u16 (
                                *((u16 *) (lcp0 + 2)));
                              if (PREDICT_FALSE (lcp_len < 8))
                                error0 = PPPOE_ERROR_ECHO_PROXY_NO_MAGIC;
                              else
                                {
                                  u8 mac_tmp[6];
                                  u32 tx_sw_if_index;
                                  vnet_sw_interface_t *tx_si;

                                  clib_memcpy_fast (mac_tmp, h0->dst_address,
                                                    6);
                                  clib_memcpy_fast (h0->dst_address,
                                                    h0->src_address, 6);
                                  clib_memcpy_fast (h0->src_address,
                                                    mac_tmp, 6);
                                  lcp0[0] = 10; /* echo_reply */
                                  *((u32 *) (lcp0 + 4)) =
                                    clib_host_to_net_u32 (
                                      echo_sess->lcp_magic);

                                  if ((b0->flags & VLIB_BUFFER_NOT_PHY_INTF)
                                      && (vnet_buffer2 (b0)->l2_rx_sw_if_index
                                          != ~0))
                                    tx_sw_if_index =
                                      vnet_buffer2 (b0)->l2_rx_sw_if_index;
                                  else
                                    tx_sw_if_index =
                                      vnet_buffer (b0)->sw_if_index[VLIB_RX];

                                  tx_si = vnet_get_sw_interface (vnm,
                                                                 tx_sw_if_index);
                                  if (PREDICT_FALSE (tx_si
                                                      && tx_si->type ==
                                                         VNET_SW_INTERFACE_TYPE_SUB))
                                    tx_sw_if_index = tx_si->sup_sw_if_index;

                                  vnet_buffer (b0)->sw_if_index[VLIB_TX] =
                                    tx_sw_if_index;
                                  next0 = PPPOE_INPUT_NEXT_OUTPUT;
                                  error0 = PPPOE_ERROR_ECHO_REPLIED;
                                  goto trace00;
                                }
                            }
                        }
                    }
                }
              /* control packets */
              {
                u32 copy_bi;
                next0 = PPPOE_INPUT_NEXT_DROP;
                copy_bi = lcp_pppoe_apply_copp (
                  vm, b0, LCP_TRAP_PPPOE_CONTROL, LCP_COPP_ACTION_TRAP,
                  next0, PPPOE_INPUT_NEXT_DROP,
                  PPPOE_INPUT_NEXT_COPP_PUNT, &next0);
                if (copy_bi != LCP_PUNT_BUFFER_INVALID)
                  copies[n_copies++] = copy_bi;
              }
              goto trace00;
          }

	  pppoe_lookup_1 (&pem->session_table, &cached_key, &cached_result,
			  h0->src_address, pppoe0->session_id,
			  sw_if_index, lookup_vlan_id,
			  &key0, &bucket0, &result0);

          if (PREDICT_FALSE (result0.fields.session_index == ~0))
          {
              /* session miss */
              u32 copy_bi;
              next0 = PPPOE_INPUT_NEXT_DROP;
              copy_bi = lcp_pppoe_apply_copp (
                vm, b0, LCP_TRAP_PPPOE_SESSION_MISS, LCP_COPP_ACTION_TRAP,
                next0, PPPOE_INPUT_NEXT_DROP, PPPOE_INPUT_NEXT_COPP_PUNT,
                &next0);
              if (copy_bi != LCP_PUNT_BUFFER_INVALID)
                copies[n_copies++] = copy_bi;
              goto trace00;
          }

          /* Pop the complete Ethernet/VLAN header and PPPoE header. */
          vlib_buffer_advance (b0, l2_len + sizeof (*pppoe0));

          next0 = (ppp_proto0==PPP_PROTOCOL_ip4)?
              PPPOE_INPUT_NEXT_IP4_INPUT
              : PPPOE_INPUT_NEXT_IP6_INPUT;
          pkts_decapsulated ++;
          {
              t0 = pool_elt_at_index (pem->sessions,
                      result0.fields.session_index);
              if (!(b0->flags & VLIB_BUFFER_NOT_PHY_INTF))
                vnet_buffer2 (b0)->l2_rx_sw_if_index =
                  vnet_buffer (b0)->sw_if_index[VLIB_RX];
              vnet_buffer(b0)->sw_if_index[VLIB_RX] = t0->sw_if_index;
              b0->flags |= VLIB_BUFFER_NOT_PHY_INTF;

              //current same with interface_output, include ethernet+pppoe
              len0 = vlib_buffer_length_in_chain (vm, b0) + b0->current_data
                  - vnet_buffer (b0)->l2_hdr_offset;

              u32 policer_index = ~0u;
              if (t0->sw_if_index <
                  vec_len (pm->policer_index_by_sw_if_index[VLIB_RX]))
                policer_index =
                  pm->policer_index_by_sw_if_index[VLIB_RX][t0->sw_if_index];
              if (policer_index != ~0u &&
                  vnet_policer_police (vm, b0, policer_index, policer_time,
                                       POLICE_CONFORM, false) == QOS_ACTION_DROP)
                {
                  error0 = PPPOE_ERROR_POLICER_DROP;
                  next0 = PPPOE_INPUT_NEXT_DROP;
                  goto trace00;
                }

              stats_n_packets += 1;
              stats_n_bytes += len0;
              new_sw_if_index0 = t0->sw_if_index;
              // Batch stat increments from the same subinterface so counters
              // don't need to be incremented for every packet.
              if (PREDICT_FALSE (new_sw_if_index0 != stats_sw_if_index))
              {
                  stats_n_packets -= 1;
                  stats_n_bytes -= len0;

                  if (new_sw_if_index0 != ~0)
                      vlib_increment_combined_counter
                          (vnm->interface_main.combined_sw_if_counters
                           + VNET_INTERFACE_COUNTER_RX,
                           thread_index, new_sw_if_index0, 1, len0);
                  if (stats_n_packets > 0)
                  {
                      vlib_increment_combined_counter
                          (vnm->interface_main.combined_sw_if_counters
                           + VNET_INTERFACE_COUNTER_RX,
                           thread_index,
                           stats_sw_if_index, stats_n_packets, stats_n_bytes);
                      stats_n_packets = stats_n_bytes = 0;
                  }
                  stats_sw_if_index = new_sw_if_index0;
              }
          }

trace00:
          b0->error = error0 ? node->errors[error0] : 0;

          from += 1;
          n_left_from -= 1;
          to_next += 1;
          n_left_to_next -= 1;

          if (PREDICT_FALSE(b0->flags & VLIB_BUFFER_IS_TRACED))
          {
              pppoe_rx_trace_t *tr
                = vlib_add_trace (vm, node, b0, sizeof (*tr));
              tr->next_index = next0;
              tr->error = error0;
              tr->session_index = result0.fields.session_index;
              tr->session_id = pppoe0 ?
		clib_net_to_host_u16 (pppoe0->session_id) : 0;
              tr->rx_sw_if_index = vnet_buffer(b0)->sw_if_index[VLIB_RX];
              tr->next_sw_if_index = vnet_buffer2(b0)->l2_rx_sw_if_index;
              tr->result_sw_if_index = result0.fields.sw_if_index;
              tr->qinq_valid = qinq_trace != 0;
              tr->qinq_parent_sw_if_index =
		qinq_trace ? qinq_trace->parent_sw_if_index : ~0;
              tr->qinq_sw_if_index =
		qinq_trace ? qinq_trace->sw_if_index : ~0;
              tr->qinq_rule_id = qinq_trace ? qinq_trace->rule_id : ~0;
              tr->outer_tpid = qinq_outer_tpid;
              tr->outer_vlan = qinq_outer_vlan;
              tr->inner_tpid = qinq_inner_tpid;
              tr->inner_vlan = qinq_inner_vlan;
          }
          vlib_validate_buffer_enqueue_x1 (vm, node, next_index,
             to_next, n_left_to_next,
             bi0, next0);
      }
      vlib_put_next_frame (vm, node, next_index, n_left_to_next);
  }
  vlib_node_increment_counter (vm, pppoe_input_node.index,
                               PPPOE_ERROR_DECAPSULATED,
                               pkts_decapsulated);

  // Increment any remaining batched stats
  if (stats_n_packets > 0 && stats_sw_if_index != ~0)
  {
      vlib_increment_combined_counter
          (vnm->interface_main.combined_sw_if_counters
           + VNET_INTERFACE_COUNTER_RX,
           thread_index, stats_sw_if_index, stats_n_packets, stats_n_bytes);
  }

  if (n_copies)
    vlib_buffer_enqueue_to_single_next (vm, node, copies,
                                        PPPOE_INPUT_NEXT_COPP_PUNT, n_copies);

  return frame->n_vectors;

}

VLIB_REGISTER_NODE (pppoe_input_node) = {
  .name = "lcp-pppoe-input",
  /* Takes a vector of packets. */
  .vector_size = sizeof (u32),

  .n_errors = PPPOE_N_ERROR,
  .error_strings = pppoe_error_strings,

  .n_next_nodes = PPPOE_INPUT_N_NEXT,
  .next_nodes = {
#define _(s,n) [PPPOE_INPUT_NEXT_##s] = n,
    foreach_pppoe_input_next
#undef _
  },

  .format_trace = format_pppoe_rx_trace,
};

/* *INDENT-OFF* */
VNET_FEATURE_INIT (pppoe_input_node, static) =
{
  .arc_name = "device-input",
  .node_name = "lcp-pppoe-input",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};

/* *INDENT-ON */
static clib_error_t *
lcp_pppoe_init (vlib_main_t *vm)
{
  pppoe_main_t *pem = &pppoe_main;

  pem->vnet_main = vnet_get_main ();
  pem->vlib_main = vm;
  pem->policer_id = UINT32_MAX;
  pem->echo_proxy_enable = 1;
  pem->hw_if_pool_batch = PPPOE_HW_IF_POOL_DEFAULT_BATCH;
  pem->hw_if_pool_process_node_index = pppoe_hw_if_pool_process_node.index;

  BV (clib_bihash_init) (&pem->session_table, "pppoe session table",
			 PPPOE_NUM_BUCKETS, PPPOE_MEMORY_SIZE);

  pppoe_fib_src = fib_source_allocate ("pppoe",
				       FIB_SOURCE_PRIORITY_HI,
				       FIB_SOURCE_BH_API);

  /* register pppoe punt node */
  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_DISCOVERY,
      lcp_pppoe_punt_node.index);

  ethernet_register_input_type (vm, ETHERNET_TYPE_PPPOE_SESSION,
      pppoe_input_node.index);

  /* create pppoe_policer for punt packets */
  qos_pol_cfg_params_st c;
  u32 pi;
  int rv = 0;
  clib_memset(&c, 0, sizeof(c));
  c.conform_action.dscp = IP_DSCP_INVALID;
  c.conform_action.pcp = UINT8_MAX;
  c.conform_action.action_type = QOS_ACTION_TRANSMIT;
  c.exceed_action.dscp = IP_DSCP_INVALID;
  c.exceed_action.pcp = UINT8_MAX;
  c.exceed_action.action_type = QOS_ACTION_TRANSMIT;
  c.violate_action.dscp = IP_DSCP_INVALID;
  c.violate_action.pcp = UINT8_MAX;
  c.violate_action.action_type = QOS_ACTION_TRANSMIT;
  c.rate_type = QOS_RATE_PPS;
  c.rfc = QOS_POLICER_TYPE_1R3C_RFC_2697;
  c.rb.pps.cir_pps = 300;
  c.rb.pps.cb_ms = 300;
  rv = policer_add (pem->vlib_main, (const u8*)"pppoe_policer", &c, &pi);
  if ( rv == 0)
  {
      pem->policer_id = pi;
  }
  return NULL;
}

VLIB_INIT_FUNCTION (lcp_pppoe_init) = {
  .runs_after = VLIB_INITS ("lcp_interface_init"),
};
