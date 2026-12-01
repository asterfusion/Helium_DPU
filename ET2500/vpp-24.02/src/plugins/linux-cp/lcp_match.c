/* SPDX-License-Identifier: Apache-2.0 */

#include <vlib/vlib.h>
#include <vnet/buffer.h>
#include <vnet/ethernet/arp_packet.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/bonding/node.h>
#include <vnet/ip/icmp46_packet.h>
#include <vnet/ip/igmp_packet.h>
#include <vnet/ip/ip.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_inlines.h>
#include <vnet/tcp/tcp_packet.h>
#include <vnet/udp/udp_packet.h>
#include <vnet/dpo/load_balance.h>
#include <vnet/fib/ip4_fib.h>

#include <dhcp/dhcp4_packet.h>
#include <dhcp/dhcp6_packet.h>
#include <linux-cp/lcp_interface.h>
#include <linux-cp/lcp_match.h>
#include <linux-cp/lcp_policy.h>

typedef enum
{
  LCP_PORT_SRC,
  LCP_PORT_DST,
  LCP_PORT_SRC_OR_DST,
} lcp_port_direction_t;

typedef struct
{
  u8 protocol;
  u8 direction;
  u16 port;
} lcp_l4_match_data_t;

typedef struct
{
  u16 ethertype;
  u8 subtype;
} lcp_l2_subtype_match_data_t;

typedef struct
{
  u64 value;
  u64 mask;
  bool source;
} lcp_mac_match_data_t;

typedef struct
{
  u32 state;
} lcp_state_match_data_t;

typedef struct
{
  bool snp;
} lcp_isis_match_data_t;

static const lcp_state_match_data_t lcp_state_host_bound = {
  .state = LCP_MATCH_STATE_HOST_BOUND,
};

static_always_inline u64
lcp_mac_to_u64 (const u8 *mac)
{
  return ((u64) mac[0] << 40) | ((u64) mac[1] << 32) |
	 ((u64) mac[2] << 24) | ((u64) mac[3] << 16) |
	 ((u64) mac[4] << 8) | mac[5];
}

static bool
lcp_match_ethertype (const lcp_packet_view_t *view, const void *data)
{
  return view->ethertype == *(const u16 *) data;
}

static bool
lcp_match_l2_subtype (const lcp_packet_view_t *view, const void *data)
{
  const lcp_l2_subtype_match_data_t *d = data;

  return view->ethertype == d->ethertype && view->slow_subtype == d->subtype;
}

static bool
lcp_match_mac (const lcp_packet_view_t *view, const void *data)
{
  const lcp_mac_match_data_t *d = data;
  u64 address = d->source ? view->src_mac : view->dst_mac;

  return (address & d->mask) == (d->value & d->mask);
}

static bool
lcp_match_ip_protocol (const lcp_packet_view_t *view, const void *data)
{
  return view->ip_protocol == *(const u8 *) data;
}

static bool
lcp_match_l4_port (const lcp_packet_view_t *view, const void *data)
{
  const lcp_l4_match_data_t *d = data;

  if (d->protocol == 0 && view->ip_protocol != IP_PROTOCOL_TCP &&
      view->ip_protocol != IP_PROTOCOL_UDP)
    return false;
  if (d->protocol != 0 && view->ip_protocol != d->protocol)
    return false;
  if (d->direction == LCP_PORT_SRC)
    return view->l4_src_port == d->port;
  if (d->direction == LCP_PORT_DST)
    return view->l4_dst_port == d->port;
  return view->l4_src_port == d->port || view->l4_dst_port == d->port;
}

enum
{
  LCP_BFD_ECHO_PORT = 3785,
  LCP_DHCP4_SERVER_PORT = 67,
  LCP_DHCP4_CLIENT_PORT = 68,
  LCP_DHCP6_CLIENT_PORT = 546,
  LCP_DHCP6_SERVER_PORT = 547,
};

/* Linux BFD echo sends to its own address through the peer's MAC.  Catch
 * the returning packet before ip4-local rejects its local source address.
 * Transit echo must still follow the normal forwarding path. */
static bool
lcp_match_bfd_echo4_local_return (const lcp_packet_view_t *view,
                                const void *data)
{
  vlib_buffer_t *b = view->buffer;
  const ip4_header_t *ip;
  const udp_header_t *udp;
  const load_balance_t *lb;
  u32 ihl, length, fib_index, lbi;

  (void) data;
  if (!b || view->ip_version != 4 ||
      view->ip_protocol != IP_PROTOCOL_UDP || view->l4_dst_port != LCP_BFD_ECHO_PORT ||
      view->src_ip.ip4.as_u32 != view->dst_ip.ip4.as_u32 ||
      (view->state & LCP_MATCH_STATE_FRAGMENT) ||
      view->dst_ip.ip4.as_u32 == 0 ||
      view->dst_ip.ip4.as_u32 == ~0 ||
      ip4_address_is_multicast (&view->dst_ip.ip4))
    return false;

  ip = vlib_buffer_get_current (b);
  if (b->current_length < sizeof (*ip) ||
      (ip->ip_version_and_header_length >> 4) != 4)
    return false;
  ihl = ip4_header_bytes (ip);
  length = clib_net_to_host_u16 (ip->length);
  if (ihl < sizeof (*ip) || ihl + sizeof (*udp) > b->current_length ||
      length < ihl + sizeof (*udp) ||
      length > vlib_buffer_length_in_chain (view->vm, b) ||
      ip->protocol != IP_PROTOCOL_UDP ||
      ip4_get_fragment_offset (ip) || ip4_get_fragment_more (ip))
    return false;
  udp = (const void *) ((const u8 *) ip + ihl);
  if (clib_net_to_host_u16 (udp->dst_port) != LCP_BFD_ECHO_PORT ||
      clib_net_to_host_u16 (udp->length) != length - ihl)
    return false;

  /* Mirror ip_lookup_set_buffer_fib_index without changing buffer metadata.
   * VLIB_TX, when set on this arc, is the FIB override, not an interface. */
  fib_index = vnet_buffer (b)->sw_if_index[VLIB_TX];
  if (fib_index == ~0)
    {
      if (view->rx_sw_if_index >=
          vec_len (ip4_main.fib_index_by_sw_if_index))
        return false;
      fib_index = ip4_main.fib_index_by_sw_if_index[view->rx_sw_if_index];
    }
  if (pool_is_free_index (ip4_main.fibs, fib_index))
    return false;
  lbi = ip4_fib_forwarding_lookup (fib_index, &ip->dst_address);
  lb = load_balance_get (lbi);
  /* Only an unambiguous local receive result is eligible. */
  return lb->lb_n_buckets == 1 &&
         load_balance_get_bucket_i (lb, 0)->dpoi_type == DPO_RECEIVE;
}

/* Resolve client identity independently of the TAP used for CPU delivery. */
static vnet_hw_interface_t *
lcp_dhcp_client_interface (const lcp_packet_view_t *view)
{
  vlib_buffer_t *b = view->buffer;
  const ethernet_header_t *eth;
  const lcp_itf_pair_t *lip;
  vnet_hw_interface_t *hw;
  u32 lipi;
  i32 l2_offset;

  if (!b || !(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID))
    return NULL;

  lipi = lcp_itf_pair_find_by_phy (view->rx_sw_if_index);
  if (lipi == INDEX_INVALID)
    {
      vnet_sw_interface_t *si = vnet_get_sw_interface_or_null (
        vnet_get_main (), view->rx_sw_if_index);

      /* Routed VLAN interfaces share their parent's Linux TAP. Resolve
       * client identity through that pair before IPv4 is configured. */
      if (si && si->type == VNET_SW_INTERFACE_TYPE_SUB)
        lipi = lcp_itf_pair_find_by_phy (si->sup_sw_if_index);
    }
  if (lipi != INDEX_INVALID)
    {
      lip = lcp_itf_pair_get (lipi);
      if (!lip || lip->lip_host_type != LCP_ITF_HOST_TAP)
	return NULL;
      hw = vnet_get_sup_hw_interface (vnet_get_main (),
				    lip->lip_phy_sw_if_index);
    }
  else
    {
      vnet_main_t *vnm = vnet_get_main ();
      vnet_sw_interface_t *si =
	vnet_get_sw_interface_or_null (vnm, view->rx_sw_if_index);

      if (si && si->type == VNET_SW_INTERFACE_TYPE_SUB)
	si = vnet_get_sw_interface_or_null (vnm, si->sup_sw_if_index);
      if (!si || si->type != VNET_SW_INTERFACE_TYPE_HARDWARE ||
	  (si->flood_class != VNET_FLOOD_CLASS_BVI &&
	   !bond_get_bond_if_by_sw_if_index (si->sw_if_index)))
	return NULL;

      /* BVI and bond clients use the logical interface MAC. Linux delivery
       * resolves the TAP pair using the saved ingress/member interface. */
      hw = vnet_get_sup_hw_interface (vnm, si->sw_if_index);
    }
  if (vec_len (hw->hw_address) != 6)
    return NULL;

  l2_offset = vnet_buffer (b)->l2_hdr_offset;
  if (l2_offset < -(i32) VLIB_BUFFER_PRE_DATA_SIZE ||
      l2_offset + (i32) sizeof (*eth) > b->current_data)
    return NULL;
  eth = ethernet_buffer_get_header (b);
  if (memcmp (eth->dst_address, hw->hw_address, 6))
    return NULL;
  return hw;
}

/* A Linux DHCP client has no local IPv4 route while acquiring its lease.
 * Recognize replies before ip4-not-enabled/lookup, but require both the
 * Ethernet destination and BOOTP chaddr to identify the receiving interface.
 * Port numbers or the destination MAC alone would also claim transit replies.
 */
static bool
lcp_match_dhcp4_client_reply (const lcp_packet_view_t *view, const void *data)
{
  vlib_buffer_t *b = view->buffer;
  const ip4_header_t *ip;
  const udp_header_t *udp;
  const dhcp_header_t *dhcp;
  vnet_hw_interface_t *hw;
  u32 ihl, length;

  (void) data;
  if (!b || view->ip_version != 4 ||
      view->ip_protocol != IP_PROTOCOL_UDP || view->l4_src_port != LCP_DHCP4_SERVER_PORT ||
      view->l4_dst_port != LCP_DHCP4_CLIENT_PORT ||
      (view->state & LCP_MATCH_STATE_FRAGMENT) ||
      view->dst_ip.ip4.as_u32 == 0 || view->dst_ip.ip4.as_u32 == ~0 ||
      ip4_address_is_multicast (&view->dst_ip.ip4))
    return false;

  hw = lcp_dhcp_client_interface (view);
  if (!hw)
    return false;

  ip = vlib_buffer_get_current (b);
  if (b->current_length < sizeof (*ip) ||
      (ip->ip_version_and_header_length >> 4) != 4)
    return false;
  ihl = ip4_header_bytes (ip);
  length = clib_net_to_host_u16 (ip->length);
  if (ihl < sizeof (*ip) ||
      ihl + sizeof (*udp) + sizeof (*dhcp) > b->current_length ||
      length < ihl + sizeof (*udp) + sizeof (*dhcp) ||
      length > vlib_buffer_length_in_chain (view->vm, b) ||
      ip->protocol != IP_PROTOCOL_UDP || ip4_get_fragment_offset (ip) ||
      ip4_get_fragment_more (ip))
    return false;
  udp = (const void *) ((const u8 *) ip + ihl);
  if (clib_net_to_host_u16 (udp->src_port) != LCP_DHCP4_SERVER_PORT ||
      clib_net_to_host_u16 (udp->dst_port) != LCP_DHCP4_CLIENT_PORT ||
      clib_net_to_host_u16 (udp->length) != length - ihl)
    return false;
  dhcp = (const void *) (udp + 1);
  return dhcp->opcode == 2 && dhcp->hardware_type == 1 &&
         dhcp->hardware_address_length == 6 &&
         clib_net_to_host_u32 (dhcp->magic_cookie.as_u32) == 0x63825363 &&
         !memcmp (dhcp->client_hardware_address, hw->hw_address, 6);
}

/* Link-local replies cannot be routed to another link. Recognize replies
 * addressed to this interface's MAC before IPv6 enable/lookup checks; the
 * Linux client validates the destination address, DUID and transaction ID. */
static bool
lcp_match_dhcp6_client_reply (const lcp_packet_view_t *view, const void *data)
{
  vlib_buffer_t *b = view->buffer;
  const ip6_header_t *ip;
  const udp_header_t *udp;
  const dhcpv6_header_t *dhcp;
  ip6_ext_hdr_chain_t chain;
  u32 length, offset;
  int udp_index;

  (void) data;
  if (!b || view->ip_version != 6 ||
      view->ip_protocol != IP_PROTOCOL_UDP || view->l4_src_port != LCP_DHCP6_SERVER_PORT ||
      view->l4_dst_port != LCP_DHCP6_CLIENT_PORT ||
      (view->state & LCP_MATCH_STATE_FRAGMENT) ||
      !ip6_address_is_link_local_unicast (&view->dst_ip.ip6) ||
      !lcp_dhcp_client_interface (view))
    return false;

  ip = vlib_buffer_get_current (b);
  if (b->current_length < sizeof (*ip) ||
      (clib_net_to_host_u32 (ip->ip_version_traffic_class_and_flow_label) >>
       28) != 6)
    return false;
  length = sizeof (*ip) + clib_net_to_host_u16 (ip->payload_length);
  if (length > vlib_buffer_length_in_chain (view->vm, b))
    return false;

  udp_index = ip6_ext_header_walk (b, (ip6_header_t *) ip, IP_PROTOCOL_UDP,
				  &chain);
  if (udp_index < 0 || chain.length == 0 ||
      chain.eh[udp_index].protocol != IP_PROTOCOL_UDP)
    return false;
  for (u32 i = 0; i < chain.length; i++)
    if (chain.eh[i].protocol == IP_PROTOCOL_IPV6_FRAGMENTATION)
      return false;

  offset = chain.eh[udp_index].offset;
  if (offset + sizeof (*udp) + sizeof (*dhcp) > b->current_length ||
      offset + sizeof (*udp) + sizeof (*dhcp) > length)
    return false;
  udp = (const void *) ((const u8 *) ip + offset);
  if (clib_net_to_host_u16 (udp->src_port) != LCP_DHCP6_SERVER_PORT ||
      clib_net_to_host_u16 (udp->dst_port) != LCP_DHCP6_CLIENT_PORT ||
      clib_net_to_host_u16 (udp->length) != length - offset)
    return false;

  dhcp = (const void *) (udp + 1);
  return dhcp->msg_type == DHCPV6_MSG_ADVERTISE ||
         dhcp->msg_type == DHCPV6_MSG_REPLY ||
         dhcp->msg_type == DHCPV6_MSG_RECONFIGURE;
}

/* Classify DHCP on the routed input path before the broadcast FIB drop.
 * Interface subnet broadcasts apply to prefixes through /30; /31 and /32
 * have no subnet broadcast address. */
static bool
lcp_match_dhcp4_broadcast (const lcp_packet_view_t *view, const void *data)
{
  ip4_main_t *im = &ip4_main;
  ip_lookup_main_t *lm = &im->lookup_main;
  ip_interface_address_t *ia;

  (void) data;
  if (view->ip_protocol != IP_PROTOCOL_UDP ||
      !(view->l4_src_port == LCP_DHCP4_SERVER_PORT || view->l4_src_port == LCP_DHCP4_CLIENT_PORT ||
        view->l4_dst_port == LCP_DHCP4_SERVER_PORT || view->l4_dst_port == LCP_DHCP4_CLIENT_PORT))
    return false;
  if (view->dst_ip.ip4.as_u32 == 0xffffffff)
    return true;
  if (!view->buffer || view->rx_sw_if_index == ~0)
    return false;

  foreach_ip_interface_address (
    lm, ia, view->rx_sw_if_index, 1 /* honor unnumbered */, ({
      ip4_address_t *address = ip_interface_address_get_address (lm, ia);
      if (ia->address_length <= 30 &&
          view->dst_ip.ip4.as_u32 ==
            (address->as_u32 | ~im->fib_masks[ia->address_length]))
        return true;
    }));
  return false;
}

/* DHCPv6 clients use the link-local All_DHCP_Relay_Agents_and_Servers
 * multicast group.  Match only client-to-server traffic before the IPv6
 * multicast FIB consumes it; regular unicast DHCPv6 remains LOCAL6-only. */
static bool
lcp_match_dhcp6_client_multicast (const lcp_packet_view_t *view,
				  const void *data)
{
  static const ip6_address_t dhcp6_servers = {
    .as_u8 = { 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	       0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02 },
  };

  (void) data;
  return view->ip_protocol == IP_PROTOCOL_UDP &&
	 view->l4_src_port == LCP_DHCP6_CLIENT_PORT && view->l4_dst_port == LCP_DHCP6_SERVER_PORT &&
	 ip6_address_is_equal (&view->dst_ip.ip6, &dhcp6_servers);
}

static bool
lcp_match_icmp_type (const lcp_packet_view_t *view, const void *data)
{
  return view->icmp_type == *(const u8 *) data;
}

static bool
lcp_match_igmp_type (const lcp_packet_view_t *view, const void *data)
{
  return view->igmp_type == *(const u8 *) data;
}

static bool
lcp_match_arp_opcode (const lcp_packet_view_t *view, const void *data)
{
  return view->arp_opcode == *(const u16 *) data;
}

static bool
lcp_match_state (const lcp_packet_view_t *view, const void *data)
{
  const lcp_state_match_data_t *d = data;

  return (view->state & d->state) == d->state;
}

static bool
lcp_match_isis (const lcp_packet_view_t *view, const void *data)
{
  const lcp_isis_match_data_t *d = data;
  u64 expected_mac;
  bool snp;

  if (!(view->valid_fields & LCP_MATCH_FIELD_LLC) ||
      !(view->valid_fields & LCP_MATCH_FIELD_ISIS_PDU))
    return false;
  if (!((view->dst_mac & 0xfffffffffffeULL) == 0x0180c2000014ULL) ||
      view->llc_dsap != 0xfe || view->llc_ssap != 0xfe ||
      view->llc_control != 0x03 || view->osi_protocol != 0x83)
    return false;

  snp = view->isis_pdu_type >= 24 && view->isis_pdu_type <= 27;
  if (d->snp)
    {
      if (!snp)
	return false;
      expected_mac = (view->isis_pdu_type == 24 ||
		      view->isis_pdu_type == 26) ?
		       0x0180c2000014ULL : 0x0180c2000015ULL;
      return view->dst_mac == expected_mac;
    }
  return view->isis_pdu_type == 15 || view->isis_pdu_type == 16 ||
         view->isis_pdu_type == 17 || view->isis_pdu_type == 18 ||
         view->isis_pdu_type == 20;
}

static vl_api_lcp_trap_type_t
lcp_classify_ldp (const lcp_packet_view_t *view)
{
  return (view->valid_fields & LCP_MATCH_FIELD_ICCP) ? LCP_TRAP_ICCP :
						       LCP_TRAP_LDP;
}

#define LCP_CONTEXT_LOCAL4 LCP_MATCH_CTX_LOCAL4
#define LCP_CONTEXT_LOCAL6 LCP_MATCH_CTX_LOCAL6
#define LCP_CONTEXT_L2_DIRECT LCP_MATCH_CTX_L2_DIRECT
#define LCP_CONTEXT_IP4 LCP_MATCH_CTX_IP4
#define LCP_CONTEXT_IP6 LCP_MATCH_CTX_IP6
#define LCP_CONTEXT_L2_IP4 LCP_MATCH_CTX_L2_IP4
#define LCP_CONTEXT_L2_IP6 LCP_MATCH_CTX_L2_IP6
#define LCP_CONTEXT_IP4_L2 LCP_MATCH_CTX_IP4_L2
#define LCP_CONTEXT_IP6_L2 LCP_MATCH_CTX_IP6_L2
#define LCP_CONTEXT_ARP LCP_MATCH_CTX_ARP

#define LCP_PROTOCOL_TCP IP_PROTOCOL_TCP
#define LCP_PROTOCOL_UDP IP_PROTOCOL_UDP
#define LCP_PROTOCOL_TCP_OR_UDP 0
#define LCP_PROTOCOL_OSPF IP_PROTOCOL_OSPF
#define LCP_PROTOCOL_PIM IP_PROTOCOL_PIM
#define LCP_PROTOCOL_VRRP IP_PROTOCOL_VRRP
#define LCP_DIRECTION_SRC LCP_PORT_SRC
#define LCP_DIRECTION_DST LCP_PORT_DST
#define LCP_DIRECTION_SRC_OR_DST LCP_PORT_SRC_OR_DST

#define LCP_TYPE_FIELD_IGMP LCP_MATCH_FIELD_IGMP_TYPE
#define LCP_TYPE_FIELD_ICMP4 LCP_MATCH_FIELD_ICMP_TYPE
#define LCP_TYPE_FIELD_ICMP6 LCP_MATCH_FIELD_ICMP_TYPE
#define LCP_TYPE_MATCH_IGMP lcp_match_igmp_type
#define LCP_TYPE_MATCH_ICMP4 lcp_match_icmp_type
#define LCP_TYPE_MATCH_ICMP6 lcp_match_icmp_type
#define LCP_TYPE_VALUE_IGMP_MEMBERSHIP_QUERY IGMP_TYPE_membership_query
#define LCP_TYPE_VALUE_IGMP_LEAVE_GROUP_V2 IGMP_TYPE_leave_group_v2
#define LCP_TYPE_VALUE_IGMP_MEMBERSHIP_REPORT_V1                         \
  IGMP_TYPE_membership_report_v1
#define LCP_TYPE_VALUE_IGMP_MEMBERSHIP_REPORT_V2                         \
  IGMP_TYPE_membership_report_v2
#define LCP_TYPE_VALUE_IGMP_MEMBERSHIP_REPORT_V3                         \
  IGMP_TYPE_membership_report_v3
#define LCP_TYPE_VALUE_ICMP6_ROUTER_SOLICITATION                         \
  ICMP6_router_solicitation
#define LCP_TYPE_VALUE_ICMP6_ROUTER_ADVERTISEMENT                       \
  ICMP6_router_advertisement
#define LCP_TYPE_VALUE_ICMP6_REDIRECT ICMP6_redirect
#define LCP_TYPE_VALUE_ICMP6_NEIGHBOR_SOLICITATION                       \
  ICMP6_neighbor_solicitation
#define LCP_TYPE_VALUE_ICMP6_NEIGHBOR_ADVERTISEMENT                     \
  ICMP6_neighbor_advertisement
#define LCP_TYPE_VALUE_ICMP6_MULTICAST_LISTENER_REQUEST                 \
  ICMP6_multicast_listener_request
#define LCP_TYPE_VALUE_ICMP6_MULTICAST_LISTENER_REPORT                  \
  ICMP6_multicast_listener_report
#define LCP_TYPE_VALUE_ICMP6_MULTICAST_LISTENER_DONE                    \
  ICMP6_multicast_listener_done
#define LCP_TYPE_VALUE_ICMP6_MULTICAST_LISTENER_REPORT_V2               \
  ICMP6_multicast_listener_report_v2
#define LCP_TYPE_VALUE_ICMP4_ECHO_REQUEST ICMP4_echo_request
#define LCP_TYPE_VALUE_ICMP4_ECHO_REPLY ICMP4_echo_reply
#define LCP_TYPE_VALUE_ICMP6_ECHO_REQUEST ICMP6_echo_request
#define LCP_TYPE_VALUE_ICMP6_ECHO_REPLY ICMP6_echo_reply

#define LCP_REQUIRED_HOST_BOUND LCP_MATCH_FIELD_HOST_BOUND

#define LCP_ISIS_RULE(id, rule_name, trap, ctx, is_snp)                 \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_MAC | LCP_MATCH_FIELD_LLC |       \
                       LCP_MATCH_FIELD_ISIS_PDU,                         \
    .matches = lcp_match_isis,                                            \
    .match_data = &(const lcp_isis_match_data_t) { .snp = is_snp },       \
  },

#define LCP_L4_RULE(id, rule_name, trap, ctx, proto, dir, pvalue)        \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_IP_PROTOCOL |                     \
		       LCP_MATCH_FIELD_L4_PORTS,                           \
    .matches = lcp_match_l4_port,                                          \
    .match_data = &(const lcp_l4_match_data_t) {                         \
      .protocol = LCP_PROTOCOL_##proto,                                  \
      .direction = LCP_DIRECTION_##dir, .port = pvalue,                  \
    },                                                                   \
  },
#define LCP_BFD_ECHO4_RETURN_RULE(id, rule_name)                       \
  {                                                                  \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_IP2ME,     \
    .context_mask = LCP_MATCH_CTX_IP4,                                \
    .required_fields = LCP_MATCH_FIELD_IP |                           \
                       LCP_MATCH_FIELD_IP_PROTOCOL |                 \
                       LCP_MATCH_FIELD_L4_PORTS,                     \
    .matches = lcp_match_bfd_echo4_local_return,                       \
    .udp_ports = { LCP_BFD_ECHO_PORT },                                 \
    .udp_port_count = 1,                                                \
  },
#define LCP_DHCP4_CLIENT_REPLY_RULE(id, rule_name)                    \
  {                                                                  \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_DHCP,      \
    .context_mask = LCP_MATCH_CTX_IP4,                                 \
    .required_fields = LCP_MATCH_FIELD_IP |                            \
                       LCP_MATCH_FIELD_IP_PROTOCOL |                  \
                       LCP_MATCH_FIELD_L4_PORTS,                      \
    .matches = lcp_match_dhcp4_client_reply,                           \
    .udp_ports = { LCP_DHCP4_SERVER_PORT },                             \
    .udp_port_count = 1,                                                \
  },
#define LCP_DHCP4_BROADCAST_RULE(id, rule_name)                         \
  {                                                                     \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_DHCP,     \
    .context_mask = LCP_MATCH_CTX_IP4,                                  \
    .required_fields = LCP_MATCH_FIELD_IP |                             \
		       LCP_MATCH_FIELD_IP_PROTOCOL |                     \
		       LCP_MATCH_FIELD_L4_PORTS,                          \
    .matches = lcp_match_dhcp4_broadcast,                        \
    .udp_ports = { LCP_DHCP4_SERVER_PORT, LCP_DHCP4_CLIENT_PORT },      \
    .udp_port_count = 2,                                                \
  },
#define LCP_DHCP6_MULTICAST_RULE(id, rule_name)                        \
  {                                                                     \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_DHCPV6,   \
    .context_mask = LCP_MATCH_CTX_IP6,                                 \
    .required_fields = LCP_MATCH_FIELD_IP |                            \
		       LCP_MATCH_FIELD_IP_PROTOCOL |                    \
		       LCP_MATCH_FIELD_L4_PORTS,                         \
    .matches = lcp_match_dhcp6_client_multicast,                       \
    .udp_ports = { LCP_DHCP6_CLIENT_PORT },                             \
    .udp_port_count = 1,                                                \
  },
#define LCP_DHCP6_CLIENT_REPLY_RULE(id, rule_name)                    \
  {                                                                  \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_DHCPV6,   \
    .context_mask = LCP_MATCH_CTX_IP6,                                \
    .required_fields = LCP_MATCH_FIELD_IP |                           \
                       LCP_MATCH_FIELD_IP_PROTOCOL |                \
                       LCP_MATCH_FIELD_L4_PORTS,                    \
    .matches = lcp_match_dhcp6_client_reply,                          \
    .udp_ports = { LCP_DHCP6_SERVER_PORT },                             \
    .udp_port_count = 1,                                                \
  },
#define LCP_LDP_RULE(id, rule_name, ctx)                                 \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_LDP,       \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_IP_PROTOCOL |                     \
		       LCP_MATCH_FIELD_L4_PORTS,                           \
    .matches = lcp_match_l4_port, .classify = lcp_classify_ldp,          \
    .match_data = &(const lcp_l4_match_data_t) {                         \
      .protocol = IP_PROTOCOL_TCP, .direction = LCP_PORT_SRC_OR_DST,     \
      .port = 646,                                                       \
    },                                                                   \
  },
#define LCP_ICCP_COMPAT_RULE(id, rule_name, ctx)                         \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_ICCP,      \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_IP_PROTOCOL |                     \
		       LCP_MATCH_FIELD_L4_PORTS | LCP_MATCH_FIELD_ICCP,    \
    .matches = lcp_match_l4_port,                                        \
    .match_data = &(const lcp_l4_match_data_t) {                         \
      .protocol = IP_PROTOCOL_TCP, .direction = LCP_PORT_SRC_OR_DST,     \
      .port = 8888,                                                      \
    },                                                                   \
  },
#define LCP_IP_RULE(id, rule_name, trap, ctx, proto)                     \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_IP_PROTOCOL,                      \
    .matches = lcp_match_ip_protocol,                                      \
    .match_data = &(const u8) { LCP_PROTOCOL_##proto },                  \
  },
#define LCP_L2_ETHERTYPE_RULE(id, rule_name, trap, ctx, evalue)          \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_ETHERTYPE,                        \
    .matches = lcp_match_ethertype, .match_data = &(const u16) { evalue }, \
  },
#define LCP_L2_SUBTYPE_RULE(id, rule_name, trap, ctx, etype, subvalue)   \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_ETHERTYPE |                       \
		       LCP_MATCH_FIELD_SLOW_SUBTYPE,                       \
    .matches = lcp_match_l2_subtype,                                       \
    .match_data = &(const lcp_l2_subtype_match_data_t) {                 \
      .ethertype = etype, .subtype = subvalue,                           \
    },                                                                   \
  },
#define LCP_L2_MAC_RULE(id, rule_name, trap, ctx, val, msk)              \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_MAC, .matches = lcp_match_mac,      \
    .match_data = &(const lcp_mac_match_data_t) {                        \
      .value = val, .mask = msk, .source = false,                        \
    },                                                                   \
  },
#define LCP_L2_SRC_MAC_RULE(id, rule_name, trap, ctx, val, msk)          \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_MAC, .matches = lcp_match_mac,      \
    .match_data = &(const lcp_mac_match_data_t) {                        \
      .value = val, .mask = msk, .source = true,                         \
    },                                                                   \
  },
#define LCP_STATE_MASK_RULE(id, rule_name, trap, ctx, fields, state_bits) \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx, .required_fields = fields,        \
    .matches = lcp_match_state,                                            \
    .match_data = &(const lcp_state_match_data_t) {                      \
      .state = state_bits,                                               \
    },                                                                   \
  },
#define LCP_TYPE_RULE(id, rule_name, trap, ctx, kind, tvalue)            \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_TYPE_FIELD_##kind,                            \
    .matches = LCP_TYPE_MATCH_##kind,                                      \
    .match_data = &(const u8) { LCP_TYPE_VALUE_##tvalue },               \
  },
#define LCP_STATE_RULE(id, rule_name, trap, ctx, fields, fn, data)       \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_REQUIRED_##fields,                            \
    .matches = fn, .match_data = data,                                     \
  },
#define LCP_ARP_RULE(id, rule_name, trap, ctx, opcode)                   \
  {                                                                      \
    .rule_id = id, .name = #rule_name, .trap_type = LCP_TRAP_##trap,    \
    .context_mask = LCP_CONTEXT_##ctx,                                   \
    .required_fields = LCP_MATCH_FIELD_ARP_OPCODE,                       \
    .matches = lcp_match_arp_opcode,                                       \
    .match_data = &(const u16) { opcode },                               \
  },

static const lcp_match_rule_t lcp_match_rules[] = {
#include <linux-cp/lcp_rules.def>
};

#undef LCP_L4_RULE
#undef LCP_DHCP4_CLIENT_REPLY_RULE
#undef LCP_DHCP4_BROADCAST_RULE
#undef LCP_BFD_ECHO4_RETURN_RULE
#undef LCP_DHCP6_MULTICAST_RULE
#undef LCP_DHCP6_CLIENT_REPLY_RULE
#undef LCP_LDP_RULE
#undef LCP_ICCP_COMPAT_RULE
#undef LCP_IP_RULE
#undef LCP_L2_ETHERTYPE_RULE
#undef LCP_L2_SUBTYPE_RULE
#undef LCP_L2_MAC_RULE
#undef LCP_L2_SRC_MAC_RULE
#undef LCP_STATE_MASK_RULE
#undef LCP_TYPE_RULE
#undef LCP_STATE_RULE
#undef LCP_ARP_RULE
#undef LCP_ISIS_RULE

const lcp_match_rule_t *
lcp_match_rule_find (u16 rule_id)
{
  for (u32 i = 0; i < ARRAY_LEN (lcp_match_rules); i++)
    if (lcp_match_rules[i].rule_id == rule_id)
      return &lcp_match_rules[i];

  return 0;
}

u32
lcp_match_rule_count (void)
{
  return ARRAY_LEN (lcp_match_rules);
}

const lcp_match_rule_t *
lcp_match_rule_get (u32 index)
{
  return index < ARRAY_LEN (lcp_match_rules) ? &lcp_match_rules[index] : 0;
}

static void
lcp_parse_ethernet (vlib_buffer_t *b, lcp_packet_view_t *view)
{
  const ethernet_header_t *eh;
  const u8 *current, *l2, *payload;
  u32 available, header_size, payload_available;

  if (!(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID))
    return;

  current = vlib_buffer_get_current (b);
  eh = ethernet_buffer_get_header (b);
  l2 = (const u8 *) eh;
  if (current < l2)
    return;

  available = b->current_length + (u32) (current - l2);
  header_size = ethernet_buffer_header_size (b);

  /* A VLAN count of three means that the actual depth is unknown.  Direct
   * protocol classification supports the depths parsed by ethernet-input. */
  if (ethernet_buffer_get_vlan_count (b) > 2 ||
      header_size < sizeof (*eh) || header_size > available)
    return;

  view->src_mac = lcp_mac_to_u64 (eh->src_address);
  view->dst_mac = lcp_mac_to_u64 (eh->dst_address);
  view->valid_fields |= LCP_MATCH_FIELD_MAC;
  if (eh->dst_address[0] & 1)
    view->state |= LCP_MATCH_STATE_MULTICAST;
  if (view->dst_mac == 0xffffffffffff)
    view->state |= LCP_MATCH_STATE_BROADCAST;

  view->ethertype = clib_net_to_host_u16 (
    clib_mem_unaligned (l2 + header_size - sizeof (u16), u16));
  view->valid_fields |= LCP_MATCH_FIELD_ETHERTYPE;

  payload = l2 + header_size;
  payload_available = available - header_size;
  if (payload_available != 0)
    {
      view->slow_subtype = payload[0];
      view->valid_fields |= LCP_MATCH_FIELD_SLOW_SUBTYPE;
    }

  /* LLC/OSI input nodes advance current past these headers.  Recover the
   * original payload from the Ethernet header so direct adapters can still
   * classify it safely. */
  if (payload_available < 3 + 5)
    return;
  {
    u16 declared = view->ethertype;
    const u8 *llc = payload;
    const u8 *osi = llc + 3;

    if (declared < 3 + 5 || declared > 1500 ||
	declared > payload_available ||
        llc[0] != 0xfe || llc[1] != 0xfe ||
        llc[2] != 0x03 || osi[0] != 0x83)
      return;
    view->llc_dsap = llc[0];
    view->llc_ssap = llc[1];
    view->llc_control = llc[2];
    view->osi_protocol = osi[0];
    view->isis_pdu_type = osi[4] & 0x1f;
    view->valid_fields |= LCP_MATCH_FIELD_LLC | LCP_MATCH_FIELD_ISIS_PDU;
  }
}

/* RFC 5036 LDP PDUs can contain multiple messages. RFC 7275 identifies
 * ICCP by message types 0x0700-0x070f and capability TLV 0x0700. Only
 * complete objects in this TCP segment are inspected; this fast-path
 * classifier does not attempt TCP stream reassembly. */
static bool
lcp_tcp_payload_has_iccp (const u8 *data, u32 available)
{
  while (available >= 10)
    {
      u16 version = clib_net_to_host_u16 (clib_mem_unaligned (data, u16));
      u16 pdu_length = clib_net_to_host_u16 (
	clib_mem_unaligned (data + 2, u16));
      u32 pdu_size = (u32) pdu_length + 4;
      const u8 *message;
      u32 messages_available;

      if (version != 1 || pdu_length < 6 || pdu_size > available)
	return false;

      message = data + 10;
      messages_available = pdu_size - 10;
      while (messages_available >= 8)
	{
	  u16 message_type = clib_net_to_host_u16 (
	    clib_mem_unaligned (message, u16)) & 0x7fff;
	  u16 message_length = clib_net_to_host_u16 (
	    clib_mem_unaligned (message + 2, u16));
	  u32 message_size = (u32) message_length + 4;

	  if (message_length < 4 || message_size > messages_available)
	    return false;
	  if (message_type >= 0x0700 && message_type <= 0x070f)
	    return true;

	  if (message_type == 0x0200 || message_type == 0x0202)
	    {
	      const u8 *tlv = message + 8;
	      u32 tlvs_available = message_size - 8;

	      while (tlvs_available >= 4)
		{
		  u16 tlv_type = clib_net_to_host_u16 (
		    clib_mem_unaligned (tlv, u16)) & 0x3fff;
		  u16 tlv_length = clib_net_to_host_u16 (
		    clib_mem_unaligned (tlv + 2, u16));
		  u32 tlv_size = (u32) tlv_length + 4;

		  if (tlv_size > tlvs_available)
		    return false;
		  if (tlv_type == 0x0700)
		    return true;
		  tlv += tlv_size;
		  tlvs_available -= tlv_size;
		}
	    }

	  message += message_size;
	  messages_available -= message_size;
	}

      data += pdu_size;
      available -= pdu_size;
    }

  return false;
}

/* The in-tree iccpd TCP/8888 transport starts directly with RFC 5036 LDP
 * message headers rather than an enclosing LDP PDU header. */
static bool
lcp_tcp_payload_has_bare_iccp (const u8 *data, u32 available)
{
  while (available >= 8)
    {
      u16 message_type = clib_net_to_host_u16 (
	clib_mem_unaligned (data, u16)) & 0x7fff;
      u16 message_length = clib_net_to_host_u16 (
	clib_mem_unaligned (data + 2, u16));
      u32 message_size = (u32) message_length + 4;

      if (message_length < 4 || message_size > available)
	return false;
      if (message_type >= 0x0700 && message_type <= 0x070f)
	return true;
      data += message_size;
      available -= message_size;
    }

  return false;
}

static void
lcp_parse_ip4 (const u8 *data, u32 available, lcp_packet_view_t *view)
{
  const ip4_header_t *ip4 = (const ip4_header_t *) data;
  u32 ihl, ip_length;

  if (available < sizeof (*ip4) ||
      (ip4->ip_version_and_header_length >> 4) != 4)
    return;
  ihl = ip4_header_bytes (ip4);
  ip_length = clib_net_to_host_u16 (ip4->length);
  if (ihl < sizeof (*ip4) || ihl > available || ip_length < ihl)
    return;
  available = clib_min (available, ip_length);

  view->ip_version = 4;
  view->src_ip.ip4 = ip4->src_address;
  view->dst_ip.ip4 = ip4->dst_address;
  view->ip_protocol = ip4->protocol;
  view->valid_fields |= LCP_MATCH_FIELD_IP | LCP_MATCH_FIELD_IP_PROTOCOL;
  if (ip4_address_is_multicast (&ip4->dst_address))
    view->state |= LCP_MATCH_STATE_MULTICAST;

  if (ip4_get_fragment_offset (ip4) != 0)
    {
      view->state |= LCP_MATCH_STATE_FRAGMENT |
		     LCP_MATCH_STATE_NON_FIRST_FRAGMENT;
      return;
    }
  if (ip4_get_fragment_more (ip4))
    view->state |= LCP_MATCH_STATE_FRAGMENT;

  if ((ip4->protocol == IP_PROTOCOL_TCP ||
       ip4->protocol == IP_PROTOCOL_UDP) &&
      ihl + sizeof (udp_header_t) <= available)
    {
      const udp_header_t *l4 = (const void *) (data + ihl);
      view->l4_src_port = clib_net_to_host_u16 (l4->src_port);
      view->l4_dst_port = clib_net_to_host_u16 (l4->dst_port);
      view->valid_fields |= LCP_MATCH_FIELD_L4_PORTS;
      view->state |= LCP_MATCH_STATE_TRUSTED_L4;
      if (ip4->protocol == IP_PROTOCOL_TCP &&
          (view->l4_src_port == 646 || view->l4_dst_port == 646 ||
           view->l4_src_port == 8888 || view->l4_dst_port == 8888) &&
	  ihl + sizeof (tcp_header_t) <= available)
	{
	  const tcp_header_t *tcp = (const void *) (data + ihl);
	  u32 tcp_length = tcp_header_bytes ((tcp_header_t *) tcp);

	  if (tcp_length >= sizeof (*tcp) && ihl + tcp_length <= available)
	    {
	      const u8 *payload = data + ihl + tcp_length;
	      u32 payload_length = available - ihl - tcp_length;

	      if (((view->l4_src_port == 646 || view->l4_dst_port == 646) &&
		   lcp_tcp_payload_has_iccp (payload, payload_length)) ||
		  ((view->l4_src_port == 8888 ||
		    view->l4_dst_port == 8888) &&
		   lcp_tcp_payload_has_bare_iccp (payload, payload_length)))
		view->valid_fields |= LCP_MATCH_FIELD_ICCP;
	    }
	}
    }
  else if (ip4->protocol == IP_PROTOCOL_IGMP &&
	   ihl + sizeof (igmp_header_t) <= available)
    {
      view->igmp_type = ((const igmp_header_t *) (data + ihl))->type;
      view->valid_fields |= LCP_MATCH_FIELD_IGMP_TYPE;
    }
  else if (ip4->protocol == IP_PROTOCOL_ICMP &&
	   ihl + sizeof (icmp46_header_t) <= available)
    {
      view->icmp_type = ((const icmp46_header_t *) (data + ihl))->type;
      view->valid_fields |= LCP_MATCH_FIELD_ICMP_TYPE;
    }
}

static void
lcp_parse_ip6 (vlib_buffer_t *b, const u8 *data, u32 available,
	       lcp_packet_view_t *view)
{
  const ip6_header_t *ip6 = (const ip6_header_t *) data;
  ip6_ext_hdr_chain_t hdr_chain;
  u32 offset = 0, ip_length;
  int protocol, fragment_index;

  if (available < sizeof (*ip6) ||
      (clib_net_to_host_u32 (
	 ip6->ip_version_traffic_class_and_flow_label) >> 28) != 6)
    return;
  ip_length = sizeof (*ip6) + clib_net_to_host_u16 (ip6->payload_length);
  available = clib_min (available, ip_length);

  view->ip_version = 6;
  view->src_ip.ip6 = ip6->src_address;
  view->dst_ip.ip6 = ip6->dst_address;
  view->valid_fields |= LCP_MATCH_FIELD_IP;
  if (ip6->dst_address.as_u8[0] == 0xff)
    view->state |= LCP_MATCH_STATE_MULTICAST;

  fragment_index = ip6_ext_header_walk (
    b, (ip6_header_t *) ip6, IP_PROTOCOL_IPV6_FRAGMENTATION, &hdr_chain);
  if (fragment_index < 0 || hdr_chain.length == 0)
    return;
  if (fragment_index >= 0 &&
      hdr_chain.eh[fragment_index].protocol ==
	IP_PROTOCOL_IPV6_FRAGMENTATION)
    {
      const ip6_frag_hdr_t *frag =
	(const void *) (data + hdr_chain.eh[fragment_index].offset);

      view->state |= LCP_MATCH_STATE_FRAGMENT;
      if (ip6_frag_hdr_offset (frag) != 0)
	{
	  view->state |= LCP_MATCH_STATE_NON_FIRST_FRAGMENT;
	  view->ip_protocol = frag->next_hdr;
	  view->valid_fields |= LCP_MATCH_FIELD_IP_PROTOCOL;
	  return;
	}
    }

  protocol = hdr_chain.eh[hdr_chain.length - 1].protocol;
  offset = hdr_chain.eh[hdr_chain.length - 1].offset;
  if (offset > available)
    return;
  view->ip_protocol = protocol;
  view->valid_fields |= LCP_MATCH_FIELD_IP_PROTOCOL;

  if ((protocol == IP_PROTOCOL_TCP || protocol == IP_PROTOCOL_UDP) &&
      offset + sizeof (udp_header_t) <= available)
    {
      const udp_header_t *l4 = (const void *) (data + offset);
      view->l4_src_port = clib_net_to_host_u16 (l4->src_port);
      view->l4_dst_port = clib_net_to_host_u16 (l4->dst_port);
      view->valid_fields |= LCP_MATCH_FIELD_L4_PORTS;
      view->state |= LCP_MATCH_STATE_TRUSTED_L4;
      if (protocol == IP_PROTOCOL_TCP &&
          (view->l4_src_port == 646 || view->l4_dst_port == 646 ||
           view->l4_src_port == 8888 || view->l4_dst_port == 8888) &&
	  offset + sizeof (tcp_header_t) <= available)
	{
	  const tcp_header_t *tcp = (const void *) (data + offset);
	  u32 tcp_length = tcp_header_bytes ((tcp_header_t *) tcp);

	  if (tcp_length >= sizeof (*tcp) && offset + tcp_length <= available)
	    {
	      const u8 *payload = data + offset + tcp_length;
	      u32 payload_length = available - offset - tcp_length;

	      if (((view->l4_src_port == 646 || view->l4_dst_port == 646) &&
		   lcp_tcp_payload_has_iccp (payload, payload_length)) ||
		  ((view->l4_src_port == 8888 ||
		    view->l4_dst_port == 8888) &&
		   lcp_tcp_payload_has_bare_iccp (payload, payload_length)))
		view->valid_fields |= LCP_MATCH_FIELD_ICCP;
	    }
	}
    }
  else if (protocol == IP_PROTOCOL_ICMP6 &&
	   offset + sizeof (icmp46_header_t) <= available)
    {
      view->icmp_type = ((const icmp46_header_t *) (data + offset))->type;
      view->valid_fields |= LCP_MATCH_FIELD_ICMP_TYPE;
    }
}

void
lcp_packet_view_apply_ip_metadata (lcp_packet_view_t *view,
				   const lcp_ip_metadata_t *metadata)
{
  view->ip_protocol = metadata->ip_protocol;
  view->valid_fields |= LCP_MATCH_FIELD_IP_PROTOCOL;

  if (metadata->l4_ports_valid &&
      (view->ip_protocol == IP_PROTOCOL_TCP ||
       view->ip_protocol == IP_PROTOCOL_UDP))
    {
      view->l4_src_port = metadata->l4_src_port;
      view->l4_dst_port = metadata->l4_dst_port;
      view->valid_fields |= LCP_MATCH_FIELD_L4_PORTS;
      view->state |= LCP_MATCH_STATE_TRUSTED_L4;
    }
  else
    {
      view->valid_fields &= ~LCP_MATCH_FIELD_L4_PORTS;
      view->state &= ~LCP_MATCH_STATE_TRUSTED_L4;
    }

  if (metadata->icmp_type_valid &&
      (view->ip_protocol == IP_PROTOCOL_ICMP ||
       view->ip_protocol == IP_PROTOCOL_ICMP6))
    {
      view->icmp_type = metadata->icmp_type;
      view->valid_fields |= LCP_MATCH_FIELD_ICMP_TYPE;
    }
  else
    view->valid_fields &= ~LCP_MATCH_FIELD_ICMP_TYPE;
}

bool
lcp_packet_parse (vlib_main_t *vm, vlib_buffer_t *b, u32 context,
		  const lcp_ip_metadata_t *metadata,
		  lcp_packet_view_t *view)
{
  const u8 *current = vlib_buffer_get_current (b);

  clib_memset (view, 0, sizeof (*view));
  view->vm = vm;
  view->buffer = b;
  view->context = context;
  view->rx_sw_if_index = vnet_buffer (b)->sw_if_index[VLIB_RX];

  if (context == LCP_MATCH_CTX_L2_DIRECT)
    lcp_parse_ethernet (b, view);
  else if (context == LCP_MATCH_CTX_ARP)
    {
      if (b->current_length < sizeof (ethernet_arp_header_t))
	return false;
      view->arp_opcode = clib_net_to_host_u16 (
	((const ethernet_arp_header_t *) current)->opcode);
      view->valid_fields |= LCP_MATCH_FIELD_ARP_OPCODE;
    }
  else if (context == LCP_MATCH_CTX_L2_IP4 ||
	   context == LCP_MATCH_CTX_L2_IP6)
    {
      u32 l2_len = vnet_buffer (b)->l2.l2_len;

      if (l2_len >= b->current_length)
	return false;
      if (context == LCP_MATCH_CTX_L2_IP4)
	lcp_parse_ip4 (current + l2_len, b->current_length - l2_len,
		       view);
      else
	lcp_parse_ip6 (b, current + l2_len, b->current_length - l2_len,
		       view);
    }
  else if (context == LCP_MATCH_CTX_IP4 ||
	   context == LCP_MATCH_CTX_LOCAL4)
    lcp_parse_ip4 (current, b->current_length, view);
  else if (context == LCP_MATCH_CTX_IP6 ||
	   context == LCP_MATCH_CTX_LOCAL6)
    lcp_parse_ip6 (b, current, b->current_length, view);
  else
    return false;

  /* Prefer metadata supplied by the graph adapter.  The unicast adapter uses
   * the SV output on the current buffer; the local adapter queries the SV
   * context because lookup may overwrite the buffer's reassembly union. */
  if (metadata)
    lcp_packet_view_apply_ip_metadata (view, metadata);

  if (context == LCP_MATCH_CTX_LOCAL4 || context == LCP_MATCH_CTX_LOCAL6)
    {
      if (!(view->valid_fields & LCP_MATCH_FIELD_IP))
	return false;
      view->state |= LCP_MATCH_STATE_HOST_BOUND;
      view->valid_fields |= LCP_MATCH_FIELD_HOST_BOUND;
    }
  return true;
}

typedef struct
{
  bool matched;
  u16 evidence_rule_id;
} lcp_trap_candidate_t;

static_always_inline void
lcp_candidate_add (lcp_trap_candidate_t *candidates,
		   const lcp_match_rule_t *rule,
		   vl_api_lcp_trap_type_t trap_type)
{
  lcp_trap_candidate_t *candidate = &candidates[trap_type];

  if (!candidate->matched || rule->rule_id < candidate->evidence_rule_id)
    {
      candidate->matched = true;
      candidate->evidence_rule_id = rule->rule_id;
    }
}

/* Only plain on-wire TCP/UDP packets use this filter. Rules with no known
 * transport prerequisite keep the entire protocol eligible. */
typedef struct
{
  bool unrestricted;
  u8 *ports; /* bit 0: source, bit 1: destination */
} lcp_transport_filter_t;

static void
lcp_allow_port (lcp_transport_filter_t *f, u16 port, u8 direction)
{
  vec_validate (f->ports, port);
  f->ports[port] |= direction;
}

static void
lcp_include_transport_rule (lcp_transport_filter_t *f, u8 proto,
                            const lcp_match_rule_t *r, bool host_egress)
{
  if (r->matches == lcp_match_l4_port)
    {
      const lcp_l4_match_data_t *p = r->match_data;
      if (!p->protocol || p->protocol == proto)
        lcp_allow_port (f, p->port, p->direction == LCP_PORT_SRC ? 1 :
                        p->direction == LCP_PORT_DST ? 2 : 3);
      return;
    }
  if (r->matches == lcp_match_ip_protocol)
    {
      if (*(const u8 *) r->match_data == proto)
        f->unrestricted = true;
      return;
    }
  /* These fields cannot be supplied by the plain TCP/UDP parser. The
   * outgoing IP parser also never sets HOST_BOUND. */
  if ((r->required_fields & (LCP_MATCH_FIELD_ICMP_TYPE |
                             LCP_MATCH_FIELD_IGMP_TYPE)) ||
      (host_egress && (r->required_fields & LCP_MATCH_FIELD_HOST_BOUND)))
    return;
  if (r->udp_port_count)
    {
      if (proto == IP_PROTOCOL_UDP)
        for (u32 i = 0; i < r->udp_port_count; i++)
          lcp_allow_port (f, r->udp_ports[i], 3);
      return;
    }
  f->unrestricted = true;
}

/* EtherType rules, LLC/IS-IS and the configured MAC predicates exhaust the
 * current L2_DIRECT table. An unfamiliar matcher keeps the full path. */
static bool lcp_l2_unrestricted;
static uword *lcp_l2_ethertypes;
static u16 *lcp_l2_mac_rules;
static bool lcp_l2_llc;

static void
lcp_include_l2_rule (u16 id)
{
  const lcp_match_rule_t *r = &lcp_match_rules[id];
  u16 type;
  if (r->matches == lcp_match_ethertype)
    type = *(const u16 *) r->match_data;
  else if (r->matches == lcp_match_l2_subtype)
    type = ((const lcp_l2_subtype_match_data_t *) r->match_data)->ethertype;
  else
    {
      if (r->matches == lcp_match_mac)
        vec_add1 (lcp_l2_mac_rules, id);
      else if (r->matches == lcp_match_isis)
        lcp_l2_llc = true;
      else
        lcp_l2_unrestricted = true;
      return;
    }
  lcp_l2_ethertypes = clib_bitmap_set (lcp_l2_ethertypes, type, 1);
}

static bool
lcp_l2_can_skip (vlib_buffer_t *b)
{
  if (lcp_l2_unrestricted || !(b->flags & VNET_BUFFER_F_L2_HDR_OFFSET_VALID))
    return false;
  const ethernet_header_t *eh = ethernet_buffer_get_header (b);
  const u8 *start = (const u8 *) eh;
  const u8 *current = vlib_buffer_get_current (b);
  u32 hdr = ethernet_buffer_header_size (b);
  if (current < start || ethernet_buffer_get_vlan_count (b) > 2 ||
      hdr < sizeof (*eh) || hdr > b->current_length + (current - start))
    return false;
  u16 type = clib_net_to_host_u16 (clib_mem_unaligned (start + hdr - 2, u16));
  if ((lcp_l2_llc && type <= 1500) || clib_bitmap_get (lcp_l2_ethertypes, type))
    return false;
  u16 *id;
  vec_foreach (id, lcp_l2_mac_rules)
    {
      const lcp_mac_match_data_t *d = lcp_match_rules[*id].match_data;
      u64 mac = lcp_mac_to_u64 (d->source ? eh->src_address : eh->dst_address);
      if ((mac & d->mask) == (d->value & d->mask))
        return false;
    }
  return true;
}

/* A rule can belong to several contexts. Build each supported view once,
 * including the combined transit/local view used for egress classification. */
typedef struct
{
  u16 *common;
  u16 *protocol[256];
  lcp_transport_filter_t transport[2]; /* TCP, UDP */
} lcp_rule_index_t;

static const u32 lcp_index_contexts[] = {
  LCP_MATCH_CTX_IP4, LCP_MATCH_CTX_IP6, LCP_MATCH_CTX_LOCAL4,
  LCP_MATCH_CTX_LOCAL6, LCP_MATCH_CTX_L2_DIRECT, LCP_MATCH_CTX_L2_IP4,
  LCP_MATCH_CTX_L2_IP6, LCP_MATCH_CTX_ARP,
  LCP_MATCH_CTX_IP4 | LCP_MATCH_CTX_LOCAL4,
  LCP_MATCH_CTX_IP6 | LCP_MATCH_CTX_LOCAL6,
};
static lcp_rule_index_t lcp_indices[ARRAY_LEN (lcp_index_contexts)];
static lcp_rule_index_t *lcp_context_index[256];
static lcp_transport_filter_t lcp_ip4_multicast_udp;

/* For a negative decision the current bytes must establish a plain,
 * nonfragmented packet. Uncertain, traced or partially parsed packets use
 * the same parser and arbitration as before. */
static bool
lcp_transport_can_skip (vlib_buffer_t *b, u32 context, bool host_egress, bool multicast_arc,
                        const lcp_ip_metadata_t *metadata)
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
      (metadata && (metadata->ip_protocol != proto || !metadata->l4_ports_valid)))
    return false;
  const lcp_transport_filter_t *f =
    ip4_group && proto == IP_PROTOCOL_UDP ? &lcp_ip4_multicast_udp :
    &lcp_context_index[key]->transport[proto == IP_PROTOCOL_UDP];
  if (f->unrestricted)
    return false;
  if (!f->ports)
    return true;

  const udp_header_t *l4 = (const void *) (ip + offset);
  u16 src = metadata ? metadata->l4_src_port : clib_net_to_host_u16 (l4->src_port);
  u16 dst = metadata ? metadata->l4_dst_port : clib_net_to_host_u16 (l4->dst_port);
  u8 src_bits = src < vec_len (f->ports) ? f->ports[src] : 0;
  u8 dst_bits = dst < vec_len (f->ports) ? f->ports[dst] : 0;
  /* Outgoing replies are classified with both port orientations. */
  return host_egress ? !(src_bits | dst_bits) :
                       !((src_bits & 1) | (dst_bits & 2));
}


bool
lcp_packet_parse_for_match (vlib_main_t *vm, vlib_buffer_t *b, u32 context,
                            const lcp_ip_metadata_t *metadata, bool multicast_arc,
                            lcp_packet_view_t *view)
{
  if (!(b->flags & VLIB_BUFFER_IS_TRACED))
    {
      if (context == LCP_MATCH_CTX_L2_DIRECT)
        {
          if (lcp_context_index[context] && lcp_l2_can_skip (b))
            return false;
        }
      else if (context != LCP_MATCH_CTX_ARP &&
               context != LCP_MATCH_CTX_LOCAL4 && context != LCP_MATCH_CTX_LOCAL6 &&
               lcp_transport_can_skip (b, context, false, multicast_arc, metadata))
        return false;
    }
  return lcp_packet_parse (vm, b, context, metadata, view);
}

static void
lcp_index_rule (lcp_rule_index_t *index, u16 id)
{
  const lcp_match_rule_t *rule = &lcp_match_rules[id];
  if (rule->required_fields & LCP_MATCH_FIELD_IP_PROTOCOL)
    {
      if (rule->matches == lcp_match_ip_protocol)
        {
          u8 protocol = *(const u8 *) rule->match_data;
          vec_add1 (index->protocol[protocol], id);
          return;
        }
      if (rule->matches == lcp_match_l4_port)
        {
          const lcp_l4_match_data_t *ports = rule->match_data;
          if (ports->protocol)
            vec_add1 (index->protocol[ports->protocol], id);
          else
            {
              vec_add1 (index->protocol[IP_PROTOCOL_TCP], id);
              vec_add1 (index->protocol[IP_PROTOCOL_UDP], id);
            }
          return;
        }
    }
  vec_add1 (index->common, id);
}

static_always_inline bool
lcp_collect_rule (const lcp_match_rule_t *rule, const lcp_packet_view_t *view,
                  lcp_trap_candidate_t *candidates)
{
  if ((view->valid_fields & rule->required_fields) != rule->required_fields ||
      !rule->matches (view, rule->match_data))
    return false;

  vl_api_lcp_trap_type_t trap =
    rule->classify ? rule->classify (view) : rule->trap_type;
  if (trap <= LCP_TRAP_INVALID || trap >= LCP_TRAP_N_TYPES)
    return false;
  lcp_candidate_add (candidates, rule, trap);
  return true;
}

static_always_inline bool
lcp_collect_indexed_rules (u16 *indices, const lcp_packet_view_t *view,
                           lcp_trap_candidate_t *candidates)
{
  bool matched = false;
  u16 *index;
  vec_foreach (index, indices)
    matched |= lcp_collect_rule (&lcp_match_rules[*index], view, candidates);
  return matched;
}

static bool
lcp_match_rules_collect (const lcp_packet_view_t *view,
                         lcp_trap_candidate_t *candidates)
{
  bool matched = false;
  lcp_rule_index_t *index = view->context < ARRAY_LEN (lcp_context_index) ?
    lcp_context_index[view->context] : 0;
  if (index)
    {
      matched = lcp_collect_indexed_rules (index->common, view, candidates);
      if (view->valid_fields & LCP_MATCH_FIELD_IP_PROTOCOL)
        matched |= lcp_collect_indexed_rules (
          index->protocol[view->ip_protocol], view, candidates);
      return matched;
    }

  for (u32 i = 0; i < ARRAY_LEN (lcp_match_rules); i++)
    if (lcp_match_rules[i].context_mask & view->context)
      matched |= lcp_collect_rule (&lcp_match_rules[i], view, candidates);
  return matched;
}

static bool
lcp_trap_candidate_select (const lcp_trap_candidate_t *candidates,
			   lcp_match_result_t *result)
{
  vl_api_lcp_trap_type_t winner = LCP_TRAP_INVALID;
  u32 winner_priority = 0;

  for (vl_api_lcp_trap_type_t trap = LCP_TRAP_INVALID + 1;
       trap < LCP_TRAP_N_TYPES; trap++)
    {
      const lcp_trap_candidate_t *candidate = &candidates[trap];
      const lcp_policy_entry_t *policy;

      if (!candidate->matched)
	continue;

      policy = lcp_policy_get (trap);
      ASSERT (policy != 0);
      if (winner == LCP_TRAP_INVALID || policy->priority > winner_priority ||
	  (policy->priority == winner_priority && trap < winner))
	{
	  winner = trap;
	  winner_priority = policy->priority;
	}
    }

  if (winner == LCP_TRAP_INVALID)
    return false;

  result->trap_type = winner;
  result->evidence_rule_id = candidates[winner].evidence_rule_id;
  return true;
}

bool
lcp_match_select (const lcp_packet_view_t *view, lcp_match_result_t *result)
{
  lcp_trap_candidate_t candidates[LCP_TRAP_N_TYPES] = { 0 };

  if (!lcp_match_rules_collect (view, candidates))
    return false;
  return lcp_trap_candidate_select (candidates, result);
}

bool
lcp_packet_matches_egress_copp (vlib_main_t *vm, vlib_buffer_t *b,
				u32 context, lcp_match_result_t *result)
{
  lcp_packet_view_t view;
  lcp_trap_candidate_t candidates[LCP_TRAP_N_TYPES] = { 0 };
  lcp_match_result_t local_result = { 0 };

  if (result == NULL)
    result = &local_result;
  else
    clib_memset (result, 0, sizeof (*result));

  if (!(b->flags & VLIB_BUFFER_IS_TRACED) &&
      (context == LCP_MATCH_CTX_IP4 || context == LCP_MATCH_CTX_IP6) &&
      lcp_transport_can_skip (b, context, true, false, NULL))
    return false;
  if (context == LCP_MATCH_CTX_L2_DIRECT && !(b->flags & VLIB_BUFFER_IS_TRACED) &&
      lcp_context_index[context] && lcp_l2_can_skip (b))
    return false;
  if (!lcp_packet_parse (vm, b, context, NULL, &view))
    return false;

  /* Host-originated IP packets can match routed and local-service rules. */
  if (context == LCP_MATCH_CTX_IP4)
    view.context = LCP_MATCH_CTX_IP4 | LCP_MATCH_CTX_LOCAL4;
  else if (context == LCP_MATCH_CTX_IP6)
    view.context = LCP_MATCH_CTX_IP6 | LCP_MATCH_CTX_LOCAL6;

  bool matched = lcp_match_rules_collect (&view, candidates);

  /* Local-service and routed UDP rules commonly describe the ingress
   * destination port. Reverse ports as a second pass for Linux replies. */
  if (view.valid_fields & LCP_MATCH_FIELD_L4_PORTS)
    {
      u16 src_port = view.l4_src_port;

      view.l4_src_port = view.l4_dst_port;
      view.l4_dst_port = src_port;
      matched |= lcp_match_rules_collect (&view, candidates);
    }

  return matched && lcp_trap_candidate_select (candidates, result);
}

static clib_error_t *
lcp_match_init (vlib_main_t *vm)
{
  CLIB_UNUSED (vlib_main_t *unused_vm) = vm;
  const u32 valid_contexts = LCP_MATCH_CTX_L2_DIRECT |
			     LCP_MATCH_CTX_L2_IP4 | LCP_MATCH_CTX_L2_IP6 |
			     LCP_MATCH_CTX_IP4 | LCP_MATCH_CTX_IP6 |
			     LCP_MATCH_CTX_LOCAL4 | LCP_MATCH_CTX_LOCAL6 |
			     LCP_MATCH_CTX_ARP;
  const u32 valid_fields = LCP_MATCH_FIELD_ETHERTYPE |
			   LCP_MATCH_FIELD_MAC |
			   LCP_MATCH_FIELD_SLOW_SUBTYPE |
			   LCP_MATCH_FIELD_ARP_OPCODE |
			   LCP_MATCH_FIELD_IP |
			   LCP_MATCH_FIELD_IP_PROTOCOL |
			   LCP_MATCH_FIELD_L4_PORTS |
			   LCP_MATCH_FIELD_ICMP_TYPE |
			   LCP_MATCH_FIELD_IGMP_TYPE |
			   LCP_MATCH_FIELD_HOST_BOUND |
			   LCP_MATCH_FIELD_LLC | LCP_MATCH_FIELD_ISIS_PDU |
			   LCP_MATCH_FIELD_ICCP;

  for (u32 i = 0; i < ARRAY_LEN (lcp_match_rules); i++)
    {
      const lcp_match_rule_t *rule = &lcp_match_rules[i];

      const char *invalid_field = 0;

      if (!rule->rule_id)
	invalid_field = "rule_id";
      else if (!rule->name)
	invalid_field = "name";
      else if (rule->trap_type <= LCP_TRAP_INVALID ||
	       rule->trap_type >= LCP_TRAP_N_TYPES)
	invalid_field = "trap_type";
      else if (!rule->context_mask ||
	       (rule->context_mask & ~valid_contexts))
	invalid_field = "context_mask";
      else if (!rule->required_fields ||
	       (rule->required_fields & ~valid_fields))
	invalid_field = "required_fields";
      else if (!rule->matches)
	invalid_field = "matches";
      else if (!lcp_trap_desc_get (rule->trap_type))
	invalid_field = "trap_descriptor";

      if (invalid_field)
	return clib_error_return (0, "invalid LCP match rule %u: %s",
				  rule->rule_id, invalid_field);
      for (u32 j = i + 1; j < ARRAY_LEN (lcp_match_rules); j++)
	if (rule->rule_id == lcp_match_rules[j].rule_id)
	  return clib_error_return (0, "duplicate LCP match rule id %u",
				    rule->rule_id);
    }
  STATIC_ASSERT (ARRAY_LEN (lcp_match_rules) <= 65536, "LCP rule index width");
  for (u32 n = 0; n < ARRAY_LEN (lcp_index_contexts); n++)
    {
      u32 context = lcp_index_contexts[n];
      ASSERT (context < ARRAY_LEN (lcp_context_index));
      for (u32 i = 0; i < ARRAY_LEN (lcp_match_rules); i++)
        if (lcp_match_rules[i].context_mask & context)
          {
            lcp_rule_index_t *index = &lcp_indices[n];
            const lcp_match_rule_t *rule = &lcp_match_rules[i];
            bool egress = context == (LCP_MATCH_CTX_IP4 | LCP_MATCH_CTX_LOCAL4) ||
                          context == (LCP_MATCH_CTX_IP6 | LCP_MATCH_CTX_LOCAL6);
            lcp_index_rule (index, i);
            /* ip4-input has already selected 224/4 on this feature arc.
             * IPv4 broadcast, unicast DHCP replies and locally returning
             * BFD echo only need to be considered on the unicast arc. */
            if (context == LCP_MATCH_CTX_IP4 &&
                rule->matches != lcp_match_dhcp4_broadcast &&
                rule->matches != lcp_match_dhcp4_client_reply &&
                rule->matches != lcp_match_bfd_echo4_local_return)
              lcp_include_transport_rule (&lcp_ip4_multicast_udp,
                                          IP_PROTOCOL_UDP, rule, false);
            if (context == LCP_MATCH_CTX_L2_DIRECT)
              lcp_include_l2_rule (i);
            else if (context != LCP_MATCH_CTX_ARP)
              {
                lcp_include_transport_rule (&index->transport[0], IP_PROTOCOL_TCP, rule, egress);
                lcp_include_transport_rule (&index->transport[1], IP_PROTOCOL_UDP, rule, egress);
              }
          }
      lcp_context_index[context] = &lcp_indices[n];
    }
  return 0;
}

VLIB_INIT_FUNCTION (lcp_match_init);

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
