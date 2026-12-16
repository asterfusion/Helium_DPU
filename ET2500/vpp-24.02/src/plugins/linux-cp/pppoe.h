/*
 *------------------------------------------------------------------
 * Copyright (c) 2017 Intel and/or its affiliates.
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
 *------------------------------------------------------------------
 */

#ifndef _PPPOE_H
#define _PPPOE_H

#include <vnet/plugin/plugin.h>
#include <vppinfra/lock.h>
#include <vppinfra/error.h>
#include <vppinfra/hash.h>
#include <vnet/vnet.h>
#include <vnet/ip/ip.h>
#include <vnet/ethernet/ethernet.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/dpo/dpo.h>
#include <vnet/adj/adj_types.h>
#include <vnet/fib/fib_table.h>
#include <vlib/vlib.h>
#include <vppinfra/bihash_16_8.h>


typedef struct
{
  u8 ver_type;
  u8 code;
  u16 session_id;
  u16 length;
  u16 ppp_proto;
} pppoe_header_t;

#define PPPOE_VER_TYPE 0x11
#define PPPOE_PADS 0x65
#define PPPOE_PADR 0x19
#define PPPOE_PADT 0xa7

typedef struct
{
  /* Required for pool_get_aligned  */
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);

  /* pppoe session_id in HOST byte order */
  u16 session_id;

  /* session client addresses */
  ip46_address_t client_ip;
  ip46_address_t server_ip;

  /* the index of tx interface for pppoe encaped packet */
  u32 encap_if_index;

  /** FIB indices - inner IP packet lookup here */
  u32 decap_fib_index;

  u8 local_mac[6];
  u8 server_mac[6];
  u8 client_mac[6];

  u32 parent_sw_if_index;
  u16 outer_tpid;
  u16 outer_vlan;
  u16 inner_tpid;
  u16 inner_vlan;
  u8 has_qinq;

  /* BNG-local LCP magic (host byte order) for Echo-Reply proxy (scheme C). */
  u32 lcp_magic;
  u8 lcp_magic_valid;

  /* vnet intfc index */
  u32 sw_if_index;
  u32 hw_if_index;

  u32 hqos_user_id;

  /* Scheme A: set when a subscriber /32 host route was installed in the FIB
   * during session creation.  The address is client_ip.ip4 and the FIB is
   * decap_fib_index — both already present in this struct.  The route is
   * removed on session deletion iff this flag is set. */
  u8  client_route_valid;

  /* Scheme A, IPv6 half (dual-stack v1.1.0): client IPv6 address; all-zeros
   * when not configured.  When non-zero a /128 host route via the session
   * interface is installed in decap_fib_index6 during session creation and
   * removed on session deletion iff client_route_valid6 is set.
   * decap_fib_index6 is the fib_table_find() result for the IPv6
   * client_table_id6 (~0 when that table does not exist) and is only
   * meaningful while client_route_valid6 is set. */
  ip46_address_t client_ip6;
  u32 decap_fib_index6;
  u8  client_route_valid6;

} pppoe_session_t;

#define foreach_pppoe_input_next        \
_(DROP, "error-drop")                  \
_(IP4_INPUT, "ip4-input")              \
_(IP6_INPUT, "ip6-input" )             \
_(CP_INPUT, "lcp-pppoe-punt" )         \
_(OUTPUT, "interface-output")          \
_(COPP_PUNT, "linux-cp-copp-punt")     \

typedef enum
{
#define _(s,n) PPPOE_INPUT_NEXT_##s,
  foreach_pppoe_input_next
#undef _
    PPPOE_INPUT_N_NEXT,
} pppoe_input_next_t;

typedef enum
{
#define pppoe_error(n,s) PPPOE_ERROR_##n,
    pppoe_error (DECAPSULATED, "good packets decapsulated")
    pppoe_error (POLICER_DROP, "subscriber policer drop")
    pppoe_error (CONTROL_PLANE, "control plane packet")
    pppoe_error (NO_SUCH_SESSION, "no such sessions")
    pppoe_error (BAD_VER_TYPE, "bad version and type in pppoe header")
    pppoe_error (ECHO_REPLIED, "LCP echo-request answered locally")
    pppoe_error (ECHO_PROXY_NO_SESSION, "LCP echo-proxy: no session")
    pppoe_error (ECHO_PROXY_NO_MAGIC, "LCP echo-proxy: magic not set")
#undef pppoe_error
  PPPOE_N_ERROR,
} pppoe_input_error_t;

extern char *pppoe_error_strings[];

#define MTU 1500
#define MTU_BUFFERS ((MTU + vlib_buffer_get_default_data_size(vm) - 1) / vlib_buffer_get_default_data_size(vm))
#define NUM_BUFFERS_TO_ALLOC 32

/*
 * The size of pppoe session table
 */
#define PPPOE_NUM_BUCKETS (64 * 1024)
#define PPPOE_MEMORY_SIZE (8<<20)

/* *INDENT-OFF* */
/*
 * The PPPoE key is the mac address and session ID
 */
typedef struct
{
  union
  {
    struct
    {
      u16 session_id;
      u8 mac[6];
      u32 sw_if_index;
      u16 vlan_id;
      u16 unused;
    } fields;
    struct
    {
      u32 w0;
      u32 w1;
      u32 w2;
      u32 w3;
    } words;
    u64 raw[2];
  };
} pppoe_entry_key_t;

STATIC_ASSERT (sizeof (pppoe_entry_key_t) == 16, "pppoe Key size changed");
/* *INDENT-ON* */

/* *INDENT-OFF* */
/*
 * The PPPoE entry results
 */
typedef struct
{
  union
  {
    struct
    {
      u32 sw_if_index;

      u32 session_index;

    } fields;
    u64 raw;
  };
}  pppoe_entry_result_t;
/* *INDENT-ON* */

typedef struct
{
  /* Vector of encap session instances, */
  pppoe_session_t *sessions;

  /* For CP:  vector of CP path */
    BVT (clib_bihash) link_table;

  /* For DP:  vector of DP path */
    BVT (clib_bihash) session_table;

  /* Free vlib hw_if_indices */
  u32 *free_pppoe_session_hw_if_indices;

  /* Mapping from sw_if_index to session index */
  u32 *session_index_by_sw_if_index;

  /* used for pppoe cp path */
  u32 cp_if_index;

  /* API message ID base */
  u16 msg_id_base;

  /* convenience */
  vlib_main_t *vlib_main;
  vnet_main_t *vnet_main;

  u32 policer_id;

  /* Runtime toggle for stateful LCP Echo proxy (scheme C). */
  u8 echo_proxy_enable;

  /* Monotonic pppN naming counter, decoupled from session pool index. */
  u32 next_pppoe_dev_instance;
  /* Target total warm hw-if count for lcp_pppoe_hw_if_pool_ensure(). */
  u32 hw_if_pool_target;
  /* Batch size for the background pool grow process (default 256). */
  u32 hw_if_pool_batch;
  /* 1 while pppoe-hw-if-pool-process is creating interfaces. */
  u8 hw_if_pool_growing;
  /* Registered process node index for pool grow events. */
  u32 hw_if_pool_process_node_index;
} pppoe_main_t;

extern pppoe_main_t pppoe_main;

extern vlib_node_registration_t pppoe_input_node;

typedef struct
{
  u8 has_qinq;
  u32 parent_sw_if_index;
  u16 outer_tpid;
  u16 outer_vlan;
  u16 inner_tpid;
  u16 inner_vlan;
} lcp_pppoe_qinq_t;

typedef struct
{
  u8 is_add;
  u8 is_ip6;
  u16 session_id;
  ip46_address_t client_ip;
  ip46_address_t server_ip;
  u32 encap_if_index;
  u32 decap_fib_index;
  /* v1.1.0 dual-stack: IPv6 client host-route fields.  Only the binary API
   * path sets these; the CLI passes all-zeros (IPv6 not supported there). */
  ip46_address_t client_ip6;
  u32 decap_fib_index6;
  u8 client_route_valid6;
  u8 local_mac[6];
  u8 client_mac[6];
  u8 server_mac[6];
  lcp_pppoe_qinq_t qinq;
} vnet_pppoe_add_del_session_args_t;

int vnet_pppoe_add_del_session
  (vnet_pppoe_add_del_session_args_t * a, u32 * sw_if_indexp);

typedef struct
{
  u8 is_add;
  u32 client_if_index;
  u32 cp_if_index;
} vnet_pppoe_add_del_tap_args_t;

int pppoe_add_del_cp (u32 cp_if_index, u8 is_add);

always_inline u64
pppoe_make_key (u8 * mac_address, u16 session_id)
{
  u64 temp;

  /*
   * The mac address in memory is A:B:C:D:E:F
   * The session_id in register is H:L
   */
#if CLIB_ARCH_IS_LITTLE_ENDIAN
  /*
   * Create the in-register key as F:E:D:C:B:A:H:L
   * In memory the key is L:H:A:B:C:D:E:F
   */
  temp = *((u64 *) (mac_address)) << 16;
  temp = (temp & ~0xffff) | (u64) (session_id);
#else
  /*
   * Create the in-register key as H:L:A:B:C:D:E:F
   * In memory the key is H:L:A:B:C:D:E:F
   */
  temp = *((u64 *) (mac_address)) >> 16;
  temp = temp | (((u64) session_id) << 48);
#endif

  return temp;
}

#if 0
/**
 * Perform learning on one packet based on the mac table lookup result.
 * */
static_always_inline void
pppoe_learn_process (BVT (clib_bihash) * table,
		     u32 sw_if_index0,
		     pppoe_entry_key_t * key0,
		     pppoe_entry_key_t * cached_key,
		     u32 * bucket0, pppoe_entry_result_t * result0)
{
  /* Check mac table lookup result */
  if (PREDICT_TRUE (result0->fields.sw_if_index == sw_if_index0))
    {
      /*
       * The entry was in the table, and the sw_if_index matched, the normal case
       */
      return;
    }
  else if (result0->fields.sw_if_index == ~0)
    {
      /* The entry was not in table, so add it  */
      result0->fields.sw_if_index = sw_if_index0;
      result0->fields.session_index = ~0;
      cached_key->raw = ~0;	/* invalidate the cache */
    }
  else
    {
      /* The entry was in the table, but with the wrong sw_if_index mapping (mac move) */
      result0->fields.sw_if_index = sw_if_index0;
    }

  /* Update the entry */
  BVT (clib_bihash_kv) kv;
  kv.key = key0->raw;
  kv.value = result0->raw;
  BV (clib_bihash_add_del) (table, &kv, 1 /* is_add */ );
}
#endif

static_always_inline void
pppoe_lookup_1 (BVT (clib_bihash) * table,
		pppoe_entry_key_t * cached_key,
		pppoe_entry_result_t * cached_result,
		u8 * mac0,
		u16 session_id0,
        u32 sw_if_index,
        u16 vlan_id,
		pppoe_entry_key_t * key0,
		u32 * bucket0, pppoe_entry_result_t * result0)
{
  /* set up key */
  key0->raw[0] = pppoe_make_key (mac0, session_id0);
  key0->raw[1] = 0;
  key0->fields.sw_if_index = sw_if_index;
  key0->fields.vlan_id = vlan_id;
  *bucket0 = ~0;

  if (key0->raw[0] == cached_key->raw[0] && key0->raw[1] == cached_key->raw[1])
    {
      /* Hit in the one-entry cache */
      result0->raw = cached_result->raw;
    }
  else
    {
      /* Do a regular session table lookup */
      BVT (clib_bihash_kv) kv;

      kv.key[0] = key0->raw[0];
      kv.key[1] = key0->raw[1];
      kv.value = ~0ULL;
      BV (clib_bihash_search_inline) (table, &kv);
      result0->raw = kv.value;

      /* Update one-entry cache */
      cached_key->raw[0] = key0->raw[0];
      cached_key->raw[1] = key0->raw[1];
      cached_result->raw = result0->raw;
    }
}

static_always_inline void
pppoe_update_1 (BVT (clib_bihash) * table,
		u8 * mac0,
		u16 session_id0,
        u32 sw_if_index,
        u16 vlan_id,
		pppoe_entry_key_t * key0,
		u32 * bucket0, pppoe_entry_result_t * result0, u8 is_add)
{
  /* set up key */
  key0->raw[0] = pppoe_make_key (mac0, session_id0);
  key0->raw[1] = 0;
  key0->fields.sw_if_index = sw_if_index;
  key0->fields.vlan_id = vlan_id;
  *bucket0 = ~0;

  /* Update the entry */
  BVT (clib_bihash_kv) kv;
  kv.key[0] = key0->raw[0];
  kv.key[1] = key0->raw[1];
  kv.value = result0->raw;
  BV (clib_bihash_add_del) (table, &kv, is_add);

}

extern int lcp_pppoe_session_add(u8 *server_mac, u16 ppp_session_id,
				 u32 encap_sw_if_index, u32 *p_sw_if_index,
				 u8 *sw_if_name, u8 is_add, u32 lcp_magic,
				 u32 client_ip4, u32 client_table_id,
				 ip46_address_t *client_ip6,
				 u32 client_table_id6,
				 const lcp_pppoe_qinq_t *qinq);
extern int lcp_pppoe_session_add_bulk(u8 *server_mac, u16 ppp_session_id,
				      u32 encap_sw_if_index, u32 *p_sw_if_index,
				      u8 *sw_if_name, u8 is_add, u8 *is_new_if,
				      u32 lcp_magic, u32 client_ip4,
				      u32 client_table_id,
				      ip46_address_t *client_ip6,
				      u32 client_table_id6,
				      const lcp_pppoe_qinq_t *qinq);
extern int lcp_pppoe_session_activate(u32 sw_if_index);
extern int lcp_pppoe_update_client_ip4(u32 sw_if_index,
				       const ip46_address_t *client_ip,
				       u32 client_table_id, u8 is_add);
extern int lcp_pppoe_update_client_ip6(u32 sw_if_index,
				       const ip46_address_t *client_ip6,
				       u32 client_table_id6, u8 is_add);
extern void lcp_pppoe_setup_new_if_features(u32 sw_if_index);
extern int lcp_pppoe_policer_input_set(u32 sw_if_index, u32 policer_index,
					       bool apply);
extern int lcp_pppoe_policer_output_set(u32 sw_if_index, u32 policer_index,
					bool apply);
extern int lcp_pppoe_hqos_user_set(u32 sw_if_index, u32 user_id, bool enable);
extern int lcp_pppoe_session_clear_qos(u8 *server_mac, u16 ppp_session_id,
                                       u32 encap_sw_if_index);
extern int lcp_pppoe_hw_if_create_one (u32 *hw_if_index_out);
extern int lcp_pppoe_hw_if_pool_ensure (u32 target, u32 batch);
extern bool lcp_pppoe_session_get_carrier (u32 session_sw_if_index,
					   u32 *carrier_sw_if_index);

extern fib_source_t pppoe_fib_src;
#endif /* _PPPOE_H */

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
