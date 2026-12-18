/*
 * Copyright (c) 2023 Marvell.
 * SPDX-License-Identifier: Apache-2.0
 * https://spdx.org/licenses/Apache-2.0.html
 */

#include <vat/vat.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vppinfra/error.h>

#define __plugin_msg_base onp_test_main.msg_id_base
#include <vlibapi/vat_helper_macros.h>

#include <onp/api/onp.api_enum.h>
#include <onp/api/onp.api_types.h>

/* define message structures */
#define vl_endianfun
#include <plugins/onp/api/onp.api.h>
#undef vl_endianfun

typedef struct
{
  /* API message ID base */
  u16 msg_id_base;
  vat_main_t *vat_main;
} onp_test_main_t;

onp_test_main_t onp_test_main;
static const char *ul = "====================================================="
			"=========================";

static int
api_onp_show_version (vat_main_t *vam)
{
  vl_api_onp_show_version_t *mp;
  u32 msg_size = sizeof (*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client (msg_size);

  M (ONP_SHOW_VERSION, mp);

  /* send it... */
  S (mp);

  /* Wait for a reply... */
  W (ret);
  return ret;
}

static int
api_onp_show_counters (vat_main_t *vam)
{
  vl_api_onp_show_counters_t *mp;
  u32 msg_size = sizeof (*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client (msg_size);

  M (ONP_SHOW_COUNTERS, mp);

  /* send it... */
  S (mp);

  /* Wait for a reply... */
  W (ret);
  return ret;
}

static void
vl_api_onp_show_version_reply_t_handler (vl_api_onp_show_version_reply_t *mp)
{
  vat_main_t *vam = onp_test_main.vat_main;

  print (vam->ofp, "ONP plugin version: %u.%u.%u",
	 clib_net_to_host_u32 (mp->major_version),
	 clib_net_to_host_u32 (mp->minor_version),
	 clib_net_to_host_u32 (mp->patch_version));

  vam->result_ready = 1;
}

static void
vl_api_onp_show_counters_reply_t_handler (vl_api_onp_show_counters_reply_t *mp)
{
  vat_main_t *vam = onp_test_main.vat_main;
  u32 thread_idx = 0, cnt_idx;

  if (mp->n_threads_with_stats)
    {

      print (vam->ofp, "%-16s %-40s %-20s", "Thread", "Per-thread counter",
	     "Value");
      print (vam->ofp, "%-.16s %-.40s %-.20s", ul, ul, ul);

      for (thread_idx = 0; thread_idx < mp->n_threads_with_stats; thread_idx++)
	{

	  print (vam->ofp, "%-16s", mp->td[thread_idx].thread_name);
	  for (cnt_idx = 0; cnt_idx < mp->onp_max_counters; cnt_idx++)
	    {
	      if (mp->td[thread_idx].counter_value[cnt_idx])
		print (vam->ofp, "%-16s %-40s %20Ld ", "",
		       mp->cd[cnt_idx].counter_name,
		       clib_net_to_host_u64 (
			 mp->td[thread_idx].counter_value[cnt_idx]));
	    }

	  if (mp->td[thread_idx].pool_stat)
	    print (vam->ofp, "%-16s %-40s %20Ld", "",
		   "default-pool-current-refill-deplete-val",
		   clib_net_to_host_u64 (mp->td[thread_idx].pool_stat));
	}
      print (vam->ofp, "\n");
    }

  if (mp->global_pool_stat || mp->global_second_pool_stat)
    {
      /* Display cumulative counters */
      print (vam->ofp, "%-16s %-40s %-20s", "", "Global counter", "Value");
      print (vam->ofp, "%-16s %-.40s %-.20s", "", ul, ul);

      for (cnt_idx = 0; cnt_idx < mp->onp_max_counters; cnt_idx++)
	{
	  if (mp->global_counter_value[cnt_idx])
	    print (vam->ofp, "%-16s %-40s %20Ld", "",
		   mp->cd[cnt_idx].counter_name,
		   clib_net_to_host_u64 (mp->global_counter_value[cnt_idx]));
	}

      if (mp->global_pool_stat)
	print (vam->ofp, "%-16s %-40s %20Ld", "",
	       "default-pool-current-refill-deplete-val",
	       clib_net_to_host_u64 (mp->global_pool_stat));
    }

  vam->result_ready = 1;
}
static int
api_onp_set_port_link_info (vat_main_t *vam)
{
  vl_api_onp_set_port_link_info_t *mp;
  u32 msg_size = sizeof (*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client (msg_size);

  M (ONP_SET_PORT_LINK_INFO, mp);

  /* send it... */
  S (mp);

  /* Wait for a reply... */
  W (ret);
  return ret;
}

static int
api_onp_interface_stats (vat_main_t *vam)
{
  vl_api_onp_interface_stats_t *mp;
  u32 msg_size = sizeof (*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client (msg_size);

  M (ONP_INTERFACE_STATS, mp);

  /* send it... */
  S (mp);

  /* Wait for a reply... */
  W (ret);
  return ret;
}

static void
vl_api_onp_interface_stats_reply_t_handler(vl_api_onp_interface_stats_reply_t* mp) {
  vat_main_t* vam = onp_test_main.vat_main;
  for (int i = 0;i < sizeof(mp->onp_xstats.stats) / sizeof(mp->onp_xstats.stats[0]);++i) {
    print(vam->ofp, "%lu ", clib_net_to_host_u64(mp->onp_xstats.stats[i]));
  }
  vam->result_ready = 1;
}

static int
api_onp_get_port_autoneg(vat_main_t* vam)
{
  vl_api_onp_get_port_autoneg_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_GET_PORT_AUTONEG, mp);

  S(mp);

  W(ret);
  return ret;
}

static void
vl_api_onp_get_port_autoneg_reply_t_handler(vl_api_onp_get_port_autoneg_reply_t* mp) {
  vat_main_t* vam = onp_test_main.vat_main;
  print(vam->ofp, "autoneg %s", mp->autoneg ? "enable" : "disable");
  vam->result_ready = 1;
}

static int
api_onp_get_port_duplex(vat_main_t* vam)
{
  vl_api_onp_get_port_duplex_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_GET_PORT_DUPLEX, mp);

  S(mp);

  W(ret);
  return ret;
}

static void
vl_api_onp_get_port_duplex_reply_t_handler(vl_api_onp_get_port_duplex_reply_t* mp) {
  vat_main_t* vam = onp_test_main.vat_main;
  print(vam->ofp, "duplex %s", mp->duplex ? "enable" : "disable");
  vam->result_ready = 1;
}

static int
api_onp_pktio_port_set_scheduler(vat_main_t* vam) {
  vl_api_onp_pktio_port_set_scheduler_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_PKTIO_PORT_SET_SCHEDULER, mp);

  /* send it... */
  S(mp);

  /* Wait for a reply... */
  W(ret);
  return ret;
}

static int
api_onp_pktio_port_queue_set_scheduler(vat_main_t* vam) {
  vl_api_onp_pktio_port_set_scheduler_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_PKTIO_PORT_QUEUE_SET_SCHEDULER, mp);

  /* send it... */
  S(mp);

  /* Wait for a reply... */
  W(ret);
  return ret;
}

static int
api_onp_pktio_scheduler_profile_add_del(vat_main_t* vam) {
  vl_api_onp_pktio_port_set_scheduler_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_PKTIO_SCHEDULER_PROFILE_ADD_DEL, mp);

  /* send it... */
  S(mp);

  /* Wait for a reply... */
  W(ret);
  return ret;
}

static void
vl_api_onp_pktio_scheduler_profile_add_del_reply_t_handler(vl_api_onp_pktio_scheduler_profile_add_del_reply_t* mp) {
  vat_main_t* vam = onp_test_main.vat_main;
  print(vam->ofp, "profile %u", mp->profile_id);
  vam->result_ready = 1;
}


static int
api_onp_set_port_dscp_tc_map(vat_main_t* vam)
{
  vl_api_onp_set_port_dscp_tc_map_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_SET_PORT_DSCP_TC_MAP, mp);

  S(mp);

  W(ret);
  return ret;
}

static int
api_onp_set_port_dot1p_tc_map(vat_main_t* vam)
{
  vl_api_onp_set_port_dot1p_tc_map_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_SET_PORT_DOT1P_TC_MAP, mp);

  S(mp);

  W(ret);
  return ret;
}

static int
api_onp_set_port_tc_queue_map(vat_main_t* vam)
{
  vl_api_onp_set_port_tc_queue_map_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_SET_PORT_TC_QUEUE_MAP, mp);

  S(mp);

  W(ret);
  return ret;
}

static int
api_onp_rm_port_dscp_tc_map(vat_main_t* vam)
{
  vl_api_onp_rm_port_dscp_tc_map_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_RM_PORT_DSCP_TC_MAP, mp);

  S(mp);

  W(ret);
  return ret;
}

static int
api_onp_rm_port_dot1p_tc_map(vat_main_t* vam)
{
  vl_api_onp_rm_port_dot1p_tc_map_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_RM_PORT_DOT1P_TC_MAP, mp);

  S(mp);

  W(ret);
  return ret;
}

static int
api_onp_rm_port_tc_queue_map(vat_main_t* vam)
{
  vl_api_onp_rm_port_tc_queue_map_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_RM_PORT_TC_QUEUE_MAP, mp);

  S(mp);

  W(ret);
  return ret;
}

static int
api_onp_traffic_class(vat_main_t* vam)
{
  vl_api_onp_traffic_class_t* mp;
  u32 msg_size = sizeof(*mp);
  int ret;

  mp = vl_msg_api_alloc_as_if_client(msg_size);

  M(ONP_TRAFFIC_CLASS, mp);

  S(mp);

  W(ret);
  return ret;
}

static int
api_onp_pktio_tx_queue_stat_dump (vat_main_t *vam)
{
  vl_api_onp_pktio_tx_queue_stat_dump_t *mp;
  u32 msg_size = sizeof (*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client (msg_size);

  M (ONP_PKTIO_TX_QUEUE_STAT_DUMP, mp);

  /* send it... */
  S (mp);

  /* Wait for a reply... */
  W (ret);
  return ret;
}

static void
vl_api_onp_pktio_tx_queue_stat_details_t_handler(vl_api_onp_pktio_tx_queue_stat_details_t* mp) {
  vat_main_t* vam = onp_test_main.vat_main;
  print(vam->ofp, "tx_pkts:      %lu ", clib_net_to_host_u64(mp->tx_pkts));
  print(vam->ofp, "tx_octs:      %lu ", clib_net_to_host_u64(mp->tx_octs));
  print(vam->ofp, "tx_drop_pkts: %lu ", clib_net_to_host_u64(mp->tx_drop_pkts));
  print(vam->ofp, "tx_drop_octs: %lu ", clib_net_to_host_u64(mp->tx_drop_octs));
  vam->result_ready = 1;
}

static int
api_onp_pktio_rx_queue_stat_dump (vat_main_t *vam)
{
  vl_api_onp_pktio_rx_queue_stat_dump_t *mp;
  u32 msg_size = sizeof (*mp);
  int ret;

  vam->result_ready = 0;
  mp = vl_msg_api_alloc_as_if_client (msg_size);

  M (ONP_PKTIO_RX_QUEUE_STAT_DUMP, mp);

  /* send it... */
  S (mp);

  /* Wait for a reply... */
  W (ret);
  return ret;
}

static void
vl_api_onp_pktio_rx_queue_stat_details_t_handler(vl_api_onp_pktio_rx_queue_stat_details_t* mp) {
  vat_main_t* vam = onp_test_main.vat_main;
  print(vam->ofp, "rx_pkts:       %lu ", clib_net_to_host_u64(mp->rx_pkts));
  print(vam->ofp, "rx_octs:       %lu ", clib_net_to_host_u64(mp->rx_octs));
  print(vam->ofp, "rx_drop_pkts:  %lu ", clib_net_to_host_u64(mp->rx_drop_pkts));
  print(vam->ofp, "rx_drop_octs:  %lu ", clib_net_to_host_u64(mp->rx_drop_octs));
  print(vam->ofp, "rx_error_pkts: %lu ", clib_net_to_host_u64(mp->rx_error_pkts));
  vam->result_ready = 1;
}

static int
api_onp_pktio_ptp_vf_flow_set (vat_main_t *vam)
{
  unformat_input_t *i = vam->input;
  vl_api_onp_pktio_ptp_vf_flow_set_t *mp;
  u32 sw_if_index = ~0;
  u32 vf_id = 0;
  u8 is_add = 1;
  int ret;

  while (unformat_check_input (i) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (i, "sw_if_index %u", &sw_if_index))
        ;
      else if (unformat (i, "vf_id %u", &vf_id))
        ;
      else if (unformat (i, "del"))
        is_add = 0;
      else if (unformat (i, "add"))
        is_add = 1;
      else
        break;
    }

  M (ONP_PKTIO_PTP_VF_FLOW_SET, mp);
  mp->sw_if_index = htonl (sw_if_index);
  mp->vf_id = htons ((u16) vf_id);
  mp->is_add = is_add;

  S (mp);
  W (ret);
  return ret;
}

#include <onp/api/onp.api_test.c>

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
