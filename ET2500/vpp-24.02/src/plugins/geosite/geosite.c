/*
 * geosite.c - skeleton vpp engine plug-in
 *
 * Copyright (c) <2024-2027> <Asterfusion Network>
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
#include <vnet/plugin/plugin.h>
#include <geosite/geosite.h>

#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vpp/app/version.h>
#include <stdbool.h>
#include <time.h>

//#include <vlib/unix/unix.h>


#include <geosite/geosite.api_enum.h>
#include <geosite/geosite.api_types.h>

#define REPLY_MSG_ID_BASE gmp->msg_id_base
#include <vlibapi/api_helper_macros.h>

#include <protobuf-c/protobuf-c.h>
#include "common.pb-c.h"

static vlib_log_class_t geosite2_logger __attribute__((unused));
#define GEOSITE2_INFO(...)                              \
    vlib_log_notice (geosite2_logger, __VA_ARGS__);


geosite_main_t geosite_main;

// static char **domain_table = NULL;
// static uword *domain_hash = NULL;
// static u32 domain_count = 0;
bool geosite_load_default = false;
bool geoip_load_default = false;
/* Action function shared between message handler and debug CLI */


static int
geosite_feature_enable_disable (geosite_main_t *gmp, u32 sw_if_index,
                                int enable_disable)
{
  geosite_create_periodic_process (gmp);

  vnet_feature_enable_disable ("device-input", "geosite",
                               sw_if_index, enable_disable, 0, 0);
  vnet_feature_enable_disable ("ip4-unicast", "geosite-input",
                               sw_if_index, enable_disable, 0, 0);
  vnet_feature_enable_disable ("ip6-unicast", "geosite-input",
                               sw_if_index, enable_disable, 0, 0);
  vnet_feature_enable_disable ("l2-input-ip4", "geosite-input",
                               sw_if_index, enable_disable, 0, 0);
  vnet_feature_enable_disable ("l2-input-ip6", "geosite-input",
                               sw_if_index, enable_disable, 0, 0);

  return 0;
}

static int
geosite_has_enabled_port (geosite_main_t *gmp)
{
  u32 i;

  for (i = 0; i < vec_len (gmp->enable_refcnt_by_sw_if_index); i++)
    {
      if (gmp->enable_refcnt_by_sw_if_index[i] > 0)
        return 1;
    }

  return 0;
}

int geosite_enable_disable (geosite_main_t * gmp, u32 sw_if_index,
                                   int enable_disable,bool is_single)
{

  int rv = 0;
  u32 old_refcnt;
  u32 new_refcnt;

  /* Utterly wrong? */
  if (pool_is_free_index (gmp->vnet_main->interface_main.sw_interfaces,sw_if_index))
   {
     return VNET_API_ERROR_INVALID_SW_IF_INDEX;
   }

  vec_validate_init_empty (gmp->enable_refcnt_by_sw_if_index,
                           sw_if_index, 0);
  old_refcnt = gmp->enable_refcnt_by_sw_if_index[sw_if_index];

  if (enable_disable)
    {
      new_refcnt = old_refcnt + 1;
      gmp->enable_refcnt_by_sw_if_index[sw_if_index] = new_refcnt;

      GEOSITE2_INFO ("geosite refcnt add sw_if_index=%u source=%s old=%u new=%u",
                     sw_if_index, is_single ? "single" : "all",
                     old_refcnt, new_refcnt);

      if (old_refcnt == 0)
        {

          rv = geosite_feature_enable_disable (gmp, sw_if_index, 1);
        }
    }
  else
    {
      if (old_refcnt == 0)
        {

          return 0;
        }

      new_refcnt = old_refcnt - 1;
      gmp->enable_refcnt_by_sw_if_index[sw_if_index] = new_refcnt;

      GEOSITE2_INFO ("geosite refcnt remove sw_if_index=%u source=%s old=%u new=%u",
                     sw_if_index, is_single ? "single" : "all",
                     old_refcnt, new_refcnt);

      if (new_refcnt == 0)
        {

          rv = geosite_feature_enable_disable (gmp, sw_if_index, 0);
        }
    }

  if (gmp->periodic_node_index > 0)
    {
      uword has_enabled_port = (uword) geosite_has_enabled_port (gmp);

      vlib_process_signal_event (gmp->vlib_main,
                                 gmp->periodic_node_index,
                                 GEOSITE_EVENT_PERIODIC_ENABLE_DISABLE,
                                 has_enabled_port);
    }

  clib_warning ("geosite enable request done: sw_if_index=%u enable=%d source=%s rv=%d",
                sw_if_index, enable_disable, is_single ? "single" : "all",
                rv);
  return rv;
}

static int
geosite_enable_disable_all_interfaces (geosite_main_t *gmp, int enable_disable)
{
  vnet_interface_main_t *im = &gmp->vnet_main->interface_main;
  vnet_sw_interface_t *si;
  int rv = 0;

  pool_foreach (si, im->sw_interfaces)
    {
      rv = geosite_enable_disable (gmp, si->sw_if_index, enable_disable,
				   false);
    }

  return rv;
}

__clib_export void
geosite_active_refcnt_add (u32 geosite_index)
{
  geosite_main_t *gmp = &geosite_main;
  int enable_all = 0;

  if (geosite_index == GEO_CFG)
    return;

  clib_spinlock_lock (&gmp->active_refcnt_lock);
  vec_validate_init_empty (gmp->active_geosite_refcnt, geosite_index, 0);
  gmp->active_geosite_refcnt[geosite_index]++;

  if (gmp->global_geosite_rule_refcnt++ == 0)
    {
      gmp->global_feature_enabled = 1;
      enable_all = 1;
    }
  clib_spinlock_unlock (&gmp->active_refcnt_lock);

  if (enable_all)
    geosite_enable_disable_all_interfaces (gmp, 1);
}

__clib_export void
geosite_active_refcnt_del (u32 geosite_index)
{
  geosite_main_t *gmp = &geosite_main;
  int disable_all = 0;

  if (geosite_index == GEO_CFG)
    return;

  clib_spinlock_lock (&gmp->active_refcnt_lock);
  if (geosite_index >= vec_len (gmp->active_geosite_refcnt) ||
      gmp->active_geosite_refcnt[geosite_index] == 0)
    {
      clib_spinlock_unlock (&gmp->active_refcnt_lock);
      return;
    }

  gmp->active_geosite_refcnt[geosite_index]--;
  if (gmp->global_geosite_rule_refcnt > 0)
    gmp->global_geosite_rule_refcnt--;

  if (gmp->global_geosite_rule_refcnt == 0 && gmp->global_feature_enabled)
    {
      gmp->global_feature_enabled = 0;
      disable_all = 1;
    }
  clib_spinlock_unlock (&gmp->active_refcnt_lock);

  if (disable_all)
    geosite_enable_disable_all_interfaces (gmp, 0);
}

__clib_export u32
geosite_active_refcnt_get (u32 geosite_index)
{
  geosite_main_t *gmp = &geosite_main;
  u32 refcnt = 0;

  clib_spinlock_lock (&gmp->active_refcnt_lock);
  if (geosite_index < vec_len (gmp->active_geosite_refcnt))
    refcnt = gmp->active_geosite_refcnt[geosite_index];
  clib_spinlock_unlock (&gmp->active_refcnt_lock);

  return refcnt;
}

static clib_error_t *
geosite_enable_disable_command_fn (vlib_main_t * vm,
                                   unformat_input_t * input,
                                   vlib_cli_command_t * cmd)
{
  geosite_main_t * gmp = &geosite_main;
  u32 sw_if_index = ~0;
  int enable_disable = 1;

  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "disable"))
        enable_disable = 0;
      else if (unformat (input, "%U", unformat_vnet_sw_interface,
                         gmp->vnet_main, &sw_if_index))
        ;
      else
        break;
  }

  if (sw_if_index == ~0)
    return clib_error_return (0, "Please specify an interface...");

  rv = geosite_enable_disable (gmp, sw_if_index, enable_disable,true);

  switch(rv)
    {
  case 0:
    break;

  case VNET_API_ERROR_UNIMPLEMENTED:
    return clib_error_return (0, "Device driver doesn't support redirection");
    break;

  default:
    return clib_error_return (0, "geosite_enable_disable returned %d",
                              rv);
    }
  return 0;
}

/* *INDENT-OFF* */
VLIB_CLI_COMMAND (geosite_enable_disable_command, static) =
{
  .path = "geosite enable-disable",
  .short_help =
  "geosite enable-disable <interface-name> [disable]",
  .function = geosite_enable_disable_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
geosite_lookup_host_command_fn (vlib_main_t * vm, unformat_input_t * input, vlib_cli_command_t * cmd) {
    geosite_main_t * gmp = &geosite_main;
    u8 *host;
    u32 *cc = 0;

    if (!unformat(input, "%v", &host))
        return clib_error_return(0, "Expected host");

    u32 *cc_indices = domain_trie_match(gmp->domain_trie, (char*)host);
    if (cc_indices) {
        vec_foreach(cc, cc_indices) {
            vlib_cli_output(vm, "Matched country: %s", gmp->domain_trie->country_codes[*cc]);
        }
    } else {
        vlib_cli_output(vm, "No match");
    }
    vec_free(cc_indices);
    vec_free (host);
    return 0;
}



/* *INDENT-OFF* */
VLIB_CLI_COMMAND(geosite_lookup_host_command, static) = {
    .path = "geosite lookup",
    .short_help = "geosite lookup <hostname>",
    .function = geosite_lookup_host_command_fn,
};
/* *INDENT-ON* */


static clib_error_t *
geosite_countrycode_lookup_host_command_fn (vlib_main_t * vm, unformat_input_t * input, vlib_cli_command_t * cmd) {
   
    char *contrycode;
    if (!unformat(input, "%s", &contrycode))
        return clib_error_return(0, "Expected host");
    u16 index = geosite_get_index_by_country_code(contrycode);
    if(index){
        vlib_cli_output(vm, "contrycode %s index=%d",contrycode,index);
    }
     else {
        vlib_cli_output(vm, "No match");
    }


 

    vec_free (contrycode);
    return 0;
}


VLIB_CLI_COMMAND(geosite_countrycode_lookup_host_command, static) = {
    .path = "geosite countrycode lookup",
    .short_help = "geosite countrycode lookup <countrycode>",
    .function = geosite_countrycode_lookup_host_command_fn,
};

static clib_error_t *
geosite_index_lookup_code_command_fn (vlib_main_t * vm, unformat_input_t * input, vlib_cli_command_t * cmd) {
   
    u16 index;
    
    if (!unformat(input, "%d", &index))
        return clib_error_return(0, "Expected host");
    char *code = geosite_get_country_code_by_index(index);
    if(code){
        vlib_cli_output(vm, "contrycode %s index=%d",code,index);
    }
     else {
        vlib_cli_output(vm, "No match");
    }


 

    
    return 0;
}


VLIB_CLI_COMMAND(geosite_index_lookup_code_command, static) = {
    .path = "geosite index lookup",
    .short_help = "geosite index lookup <index>",
    .function = geosite_index_lookup_code_command_fn,
};


static clib_error_t *
geoip_countrycode_lookup_host_command_fn (vlib_main_t * vm, unformat_input_t * input, vlib_cli_command_t * cmd) {
   
    char *contrycode;
   
    if (!unformat(input, "%s", &contrycode))
        return clib_error_return(0, "Expected host");
    u32 index = geoip_get_index_by_country_code(contrycode);
    if(index){
        vlib_cli_output(vm, "contrycode %s index=%d",contrycode,index);
    }
     else {
        vlib_cli_output(vm, "No match");
    }


 

    vec_free (contrycode);
    return 0;
}


VLIB_CLI_COMMAND(geoip_countrycode_lookup_host_command, static) = {
    .path = "geoip countrycode lookup",
    .short_help = "geoip countrycode lookup <countrycode>",
    .function = geoip_countrycode_lookup_host_command_fn,
};

static clib_error_t *
geoip_index_lookup_code_command_fn (vlib_main_t * vm, unformat_input_t * input, vlib_cli_command_t * cmd) {
   
    u32 index;
   
    if (!unformat(input, "%d", &index))
        return clib_error_return(0, "Expected host");
    char *code = geoip_get_country_code_by_index(index);
    if(code){
        vlib_cli_output(vm, "contrycode %s index=%d",code,index);
    }
     else {
        vlib_cli_output(vm, "No match");
    }


 

    
    return 0;
}


VLIB_CLI_COMMAND(geoip_index_lookup_code_command, static) = {
    .path = "geoip index lookup",
    .short_help = "geoip index lookup <index>",
    .function = geoip_index_lookup_code_command_fn,
};






static u16
geosite_reload_lookup (void *db, const char *country_code)
{
    domain_trie_t *trie = db;
    uword *index = hash_get_mem(trie->country_code_index_by_str,
                                country_code);

    return index ? (u16) index[0] : GEO_CFG;
}

static u16
geoip_reload_lookup (void *db, const char *country_code)
{
    geoip_db_t *trie = db;
    uword *index = hash_get_mem(trie->country_code_index_by_str,
                                country_code);

    return index ? (u16) index[0] : GEO_CFG;
}

static acl_geo_rules_reload_fn_t
geosite_get_acl_reload_fn (void)
{
    return (acl_geo_rules_reload_fn_t) vlib_get_plugin_symbol(
        "acl_plugin.so", "acl_geo_rules_reload");
}

static void
geosite_clear_resolved_cache (geosite_main_t *gmp)
{
    clib_bihash_free_16_8(&gmp->resolved_ip_hash);
    pool_free(gmp->resolved_pool);
    pool_alloc(gmp->resolved_pool, gmp->resolved_pool_max_entries);
    clib_bihash_init_16_8(&gmp->resolved_ip_hash,
                          "geosite resolved ip",
                          GEOSITE_RESOLVED_HASH_BUCKETS,
                          GEOSITE_RESOLVED_HASH_MEMORY);
}

static void
geo_reload_print_stats(vlib_main_t *vm, const char *name,
                       u32 country_code_count,
                       geo_reload_stats_t *stats)
{
    geo_reload_invalid_code_t *invalid;
    u8 *invalid_codes = 0;

    vlib_cli_output(vm, "%s data loaded.", name);

    vec_foreach(invalid, stats->invalid_codes)
    {
        if (vec_len(invalid_codes) > 0)
            invalid_codes = format(invalid_codes, ", ");
        invalid_codes = format(invalid_codes, "%s",
                               invalid->country_code);
    }

    if (vec_len(invalid_codes) > 0)
        vlib_cli_output(vm, "Invalid country codes: %v", invalid_codes);

    vlib_cli_output(vm, "Country codes loaded: %u", country_code_count);
    vec_free(invalid_codes);
}

int update_geosite_trie(domain_trie_t *new_trie,
                        geo_reload_stats_t *stats)
{
    geosite_main_t * gmp = &geosite_main;
    domain_trie_t *old_trie = gmp->domain_trie;
    acl_geo_rules_reload_fn_t reload_rules;
    u32 *old_active_refcnt = 0;
    u8 old_feature_enabled = 0;
    int rv;

    reload_rules = geosite_get_acl_reload_fn();
    if (reload_rules == NULL)
        return -1;

    vlib_worker_thread_barrier_sync (gmp->vlib_main);
    gmp->domain_trie = new_trie;
    rv = reload_rules(1, new_trie, geosite_reload_lookup, stats);
    if (rv == 0)
    {
        old_active_refcnt = gmp->active_geosite_refcnt;
        old_feature_enabled = gmp->global_feature_enabled;
        gmp->active_geosite_refcnt = stats->active_geosite_refcnt;
        stats->active_geosite_refcnt = 0;
        gmp->global_geosite_rule_refcnt =
            stats->global_geosite_rule_refcnt;
        gmp->global_feature_enabled =
            gmp->global_geosite_rule_refcnt > 0;
        geosite_clear_resolved_cache(gmp);
    }
    else
        gmp->domain_trie = old_trie;
    vlib_worker_thread_barrier_release (gmp->vlib_main);

    if (rv < 0)
        return rv;

    vec_free(old_active_refcnt);
    if (old_feature_enabled != gmp->global_feature_enabled)
        geosite_enable_disable_all_interfaces(
            gmp, gmp->global_feature_enabled);
    domain_trie_free(old_trie);
    return 0;
}

static clib_error_t *
geosite_load_command_fn(vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
    const char *default_path = "/etc/sonic/vpp/geosite_default.dat";
    const char *path = NULL;
    u8 *filename = 0;
    domain_trie_t *new_trie = NULL;
    geo_reload_stats_t stats = {0};
    u32 country_code_count;
    geosite_load_default = false;
    if (unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    {
        if (unformat(input, "%s", &filename))
            path = (const char *)filename;
        else
            return clib_error_return(0, "Invalid input for file path.");

        if (unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
        {
            vec_free(filename);
            return clib_error_return(0, "Only one file path is allowed.");
        }
    }

    if (!path)
        path = default_path;

    vlib_cli_output(vm, "Loading geosite from: %s", path);

    new_trie = clib_mem_alloc(sizeof(domain_trie_t));
    if(!new_trie)
    {
        vec_free(filename);
        return clib_error_return(0, "Failed to alloc new trie!\n");
    }
    if (load_geosite_dat(path, new_trie) < 0)
    {
        vec_free(filename);
        clib_mem_free(new_trie);
        return clib_error_return(0, "Failed to load geosite from %s", path);
    }
    country_code_count = pool_elts(new_trie->country_codes);
    if (update_geosite_trie(new_trie, &stats) < 0)
    {
        vec_free(filename);
        domain_trie_free(new_trie);
        return clib_error_return(0, "Failed to update geosite from %s", path);
    }

    vec_free(filename);
    geosite_load_default = path == default_path;
    geo_reload_print_stats(vm, "Geosite", country_code_count, &stats);
    vec_free(stats.invalid_codes);
    return 0;
}



/* *INDENT-OFF* */
VLIB_CLI_COMMAND(geosite_load_command, static) = {
    .path = "geosite load",
    .short_help = "geosite load [<file-path>]",
    .function = geosite_load_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
show_geosite_stats_command_fn(vlib_main_t *vm,
                              unformat_input_t *input,
                              vlib_cli_command_t *cmd)
{
    geosite_main_t * gmp = &geosite_main;
    bool show_details = false;
    char **cc;

    if (!gmp->domain_trie)
        return clib_error_return(0, "geosite not loaded");

    while (unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    {
        if (unformat (input, "details"))
        {
            show_details = true;
        }
        else
            break;
    }

    u32 cc_total = pool_elts(gmp->domain_trie->country_codes);
    u32 domain_total = gmp->domain_trie->domain_counts;
    struct tm update_time;
    char update_time_text[32];

    vlib_cli_output(vm, "Geosite Statistics:");
    if(geosite_load_default){
        vlib_cli_output(vm, "  Use default geosite data");
    }else{
        vlib_cli_output(vm, "  Use lastest geosite data");
    }
    vlib_cli_output(vm, "  Total Country Codes: %u", cc_total);
    vlib_cli_output(vm, "  Total Domain Rules : %u", domain_total);
    if (gmtime_r(&gmp->domain_trie->file_mtime, &update_time) != NULL &&
        strftime(update_time_text, sizeof(update_time_text),
                 "%Y-%m-%d %H:%M:%S UTC", &update_time) != 0)
        vlib_cli_output(vm, "  Last Update Time   : %s", update_time_text);
    else
        vlib_cli_output(vm, "  Last Update Time   : unknown");

    if (show_details)
    {
        pool_foreach(cc, gmp->domain_trie->country_codes) {
            vlib_cli_output(vm, "Country Codes: %s", *cc);
        }
    }

    return NULL;
}

/* *INDENT-OFF* */
VLIB_CLI_COMMAND(show_geosite_stats_command, static) = {
    .path = "show geosite stats",
    .short_help = "show geosite stats [details]",
    .function = show_geosite_stats_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
show_geosite_resolved_ip_command_fn (vlib_main_t *vm,
                                     unformat_input_t *input,
                                     vlib_cli_command_t *cmd)
{
    geosite_main_t *gmp = &geosite_main;
    clib_bihash_kv_16_8_t kv;
    clib_bihash_kv_16_8_t result;
    ip4_address_t ip4;
    ip6_address_t ip6;
    u8 is_ip4 = 0;
    u8 is_ip6 = 0;
    u32 pool_index;
    u32 now_sec = (u32) vlib_time_now (vm);
    geosite_resolved_entry_t *entry;
    u32 i;

    if (unformat (input, "%U", unformat_ip4_address, &ip4))
    {
        is_ip4 = 1;
        geosite_resolved_make_ip4_key (&kv, &ip4);
    }
    else if (unformat (input, "%U", unformat_ip6_address, &ip6))
    {
        is_ip6 = 1;
        geosite_resolved_make_ip6_key (&kv, &ip6);
    }
    else
    {
        return clib_error_return (0, "expected ip4 or ip6 address");
    }

    if (clib_bihash_search_16_8 (&gmp->resolved_ip_hash, &kv, &result))
    {
        if (is_ip4)
            vlib_cli_output (vm, "%U not found", format_ip4_address, &ip4);
        else
            vlib_cli_output (vm, "%U not found", format_ip6_address, &ip6);
        return 0;
    }

    pool_index = (u32) result.value;
    if (pool_is_free_index (gmp->resolved_pool, pool_index))
    {
        vlib_cli_output (vm, "invalid resolved pool index %u", pool_index);
        return 0;
    }

    entry = pool_elt_at_index (gmp->resolved_pool, pool_index);
    if (is_ip4)
        vlib_cli_output (vm, "ip %U", format_ip4_address, &ip4);
    else if (is_ip6)
        vlib_cli_output (vm, "ip %U", format_ip6_address, &ip6);

    vlib_cli_output (vm, "pool-index %u ref-bitmap 0x%08x",
                     pool_index, entry->ref_bitmap);
    vlib_cli_output (vm, "slot geosite-index geosite-code expire-time remain-sec state");

    for (i = 0; i < GEOSITE_RESOLVED_MAX_REFS; i++)
    {
        geosite_resolved_ref_t *ref;
        char *code;
        u32 remain_sec;

        if ((entry->ref_bitmap & (1u << i)) == 0)
            continue;

        ref = &entry->refs[i];
        code = geosite_get_country_code_by_index ((u16) ref->geosite_index);
        remain_sec = ref->expire_time_sec > now_sec ?
                     ref->expire_time_sec - now_sec : 0;

        vlib_cli_output (vm, "%4u %13u %12s %11u %10u %s",
                         i, ref->geosite_index,
                         code ? code : "-",
                         ref->expire_time_sec, remain_sec,
                         ref->expire_time_sec > now_sec ?
                         "active" : "expired");
    }

    return 0;
}

/* *INDENT-OFF* */
VLIB_CLI_COMMAND(show_geosite_resolved_ip_command, static) = {
    .path = "show geosite resolved-ip",
    .short_help = "show geosite resolved-ip <ip4|ip6 address>",
    .function = show_geosite_resolved_ip_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
geoip_lookup_command_fn (vlib_main_t *vm,
                         unformat_input_t *input,
                         vlib_cli_command_t *cmd)
{
    geoip_db_t *db = geosite_main.geoip_trie;

    ip4_address_t ip4;
    ip6_address_t ip6;
    u32 *cc = 0;

    if (db == NULL)
    {
        vlib_cli_output(vm, "not load geoip dat");
        return 0;
    }

    if (unformat (input, "%U", unformat_ip4_address, &ip4))
    {
        u32 *cc_indices = geoip_lookup_v4 (db, &ip4);
        if (cc_indices) {
            vec_foreach(cc, cc_indices) {
                vlib_cli_output(vm, "IPv4 %U Matched country: %s", 
                        format_ip4_address, &ip4,
                        db->country_codes[*cc]);
            }
        } else {
            vlib_cli_output(vm, "No match");
        }
        return 0;
    }
    else if (unformat (input, "%U", unformat_ip6_address, &ip6))
    {
        u32 *cc_indices = geoip_lookup_v6 (db, &ip6);
        if (cc_indices) {
            vec_foreach(cc, cc_indices) {
                vlib_cli_output(vm, "IPv6 %U Matched country: %s", 
                        format_ip6_address, &ip6,
                        db->country_codes[*cc]);
            }
        } else {
            vlib_cli_output(vm, "No match");
        }
        return 0;
    }

    return clib_error_return (0, "expected ip4 or ip6 address");
}

/* *INDENT-OFF* */
VLIB_CLI_COMMAND (geoip_lookup_command, static) = {
    .path = "geoip lookup",
    .short_help = "geoip lookup <ip4|ip6 address>",
    .function = geoip_lookup_command_fn,
};
/* *INDENT-ON* */

int update_geoip_trie(geoip_db_t *new_trie,
                      geo_reload_stats_t *stats)
{
    geosite_main_t * gmp = &geosite_main;
    geoip_db_t *old_trie = gmp->geoip_trie;
    acl_geo_rules_reload_fn_t reload_rules;
    u32 *old_active_refcnt = 0;
    u8 old_feature_enabled = 0;
    int rv;

    reload_rules = geosite_get_acl_reload_fn();
    if (reload_rules == NULL)
        return -1;

    vlib_worker_thread_barrier_sync (gmp->vlib_main);
    gmp->geoip_trie = new_trie;
    rv = reload_rules(0, new_trie, geoip_reload_lookup, stats);
    if (rv == 0)
    {
        old_active_refcnt = gmp->active_geosite_refcnt;
        old_feature_enabled = gmp->global_feature_enabled;
        gmp->active_geosite_refcnt = stats->active_geosite_refcnt;
        stats->active_geosite_refcnt = 0;
        gmp->global_geosite_rule_refcnt =
            stats->global_geosite_rule_refcnt;
        gmp->global_feature_enabled =
            gmp->global_geosite_rule_refcnt > 0;
    }
    else
        gmp->geoip_trie = old_trie;
    vlib_worker_thread_barrier_release (gmp->vlib_main);

    if (rv < 0)
        return rv;

    vec_free(old_active_refcnt);
    if (old_feature_enabled != gmp->global_feature_enabled)
        geosite_enable_disable_all_interfaces(
            gmp, gmp->global_feature_enabled);
    geoip_db_free(old_trie);
    return 0;
}
static clib_error_t *
geoip_load_command_fn(vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *cmd)
{
    const char *default_path = "/etc/sonic/vpp/geoip_default.dat";
    const char *path = NULL;
    u8 *filename = 0;
    geoip_db_t *new_trie = NULL;
    geo_reload_stats_t stats = {0};
    u32 country_code_count;
    geoip_load_default = false;
    if (unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    {
        if (unformat(input, "%s", &filename))
            path = (const char *)filename;
        else
            return clib_error_return(0, "Invalid input for file path.");

        if (unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
        {
            vec_free(filename);
            return clib_error_return(0, "Only one file path is allowed.");
        }
    }

    if (!path)
        path = default_path;

    vlib_cli_output(vm, "Loading geoip from: %s", path);

    new_trie = geoip_db_load(path);
    if (new_trie == NULL)
    {
        vec_free(filename);
        return clib_error_return(0, "Failed to load geoip from %s", path);
    }
    country_code_count = pool_elts(new_trie->country_codes);
    if (update_geoip_trie(new_trie, &stats) < 0)
    {
        vec_free(filename);
        geoip_db_free(new_trie);
        return clib_error_return(0, "Failed to load geoip from %s", path);
    }

    vec_free(filename);
    geoip_load_default = path == default_path;
    geo_reload_print_stats(vm, "Geoip", country_code_count, &stats);
    vec_free(stats.invalid_codes);
    return 0;
}

/* *INDENT-OFF* */
VLIB_CLI_COMMAND(geoip_load_command, static) = {
    .path = "geoip load",
    .short_help = "geoip load [<file-path>]",
    .function = geoip_load_command_fn,
};
/* *INDENT-ON* */

static clib_error_t *
show_geoip_stats_command_fn(vlib_main_t *vm,
                              unformat_input_t *input,
                              vlib_cli_command_t *cmd)
{
    geosite_main_t * gmp = &geosite_main;
    bool show_details = false;
    char **cc;

    if (!gmp->geoip_trie)
        return clib_error_return(0, "geoip not loaded");

    while (unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    {
        if (unformat (input, "details"))
        {
            show_details = true;
        }
        else
            break;
    }

    u32 cc_total = pool_elts(gmp->geoip_trie->country_codes);
    u32 ipv4_total = gmp->geoip_trie->ipv4_counts;
    u32 ipv6_total = gmp->geoip_trie->ipv6_counts;
    struct tm update_time;
    char update_time_text[32];

    vlib_cli_output(vm, "Geoip Statistics:");
    if(geoip_load_default){
        vlib_cli_output(vm, "  Use default geoip data");
    }else{
        vlib_cli_output(vm, "  Use lastest geoip data");
    }
    vlib_cli_output(vm, "  Total Country Codes: %u", cc_total);
    vlib_cli_output(vm, "  Total IPv4 counts: %u", ipv4_total);
    vlib_cli_output(vm, "  Total IPv6 counts: %u", ipv6_total);
    if (gmtime_r(&gmp->geoip_trie->file_mtime, &update_time) != NULL &&
        strftime(update_time_text, sizeof(update_time_text),
                 "%Y-%m-%d %H:%M:%S UTC", &update_time) != 0)
        vlib_cli_output(vm, "  Last Update Time   : %s", update_time_text);
    else
        vlib_cli_output(vm, "  Last Update Time   : unknown");

    if (show_details)
    {
        pool_foreach(cc, gmp->geoip_trie->country_codes) {
            vlib_cli_output(vm, "Country Codes: %s", *cc);
        }
    }
    return NULL;
}

/* *INDENT-OFF* */
VLIB_CLI_COMMAND(show_geoip_stats_command, static) = {
    .path = "show geoip stats",
    .short_help = "show geoip stats [details]",
    .function = show_geoip_stats_command_fn,
};
/* *INDENT-ON* */

#if GEOSITE_DEBUG
static void print_domain_cb(const char *domain, u32 *country_indices, void *ctx)
{
    geosite_main_t * gmp = &geosite_main;
    u8 **out = ctx;
    u8 *s = 0;

    s = format(s, "domain: %s -> countries: ", domain);
    for (int i = 0; i < vec_len(country_indices); i++) {
        s = format(s, "%s ", gmp->domain_trie->country_codes[country_indices[i]]);
    }
    s = format(s, "\n");

    *out = format(*out, "%v", s);
    vec_free(s);
}

static clib_error_t *
show_geosite_trie_command_fn(vlib_main_t *vm,
                              unformat_input_t *input,
                              vlib_cli_command_t *cmd)
{
    geosite_main_t * gmp = &geosite_main;
    u8 *out = 0;

    if (!gmp->domain_trie)
        return clib_error_return(0, "geosite not loaded");


    domain_trie_traverse(gmp->domain_trie, print_domain_cb, &out);

    if (out)
    {
        vlib_cli_output(vm, "%v", out);
        vec_free(out);
    }
    return NULL;
}

/* *INDENT-OFF* */
VLIB_CLI_COMMAND(show_geosite_trie_command, static) = {
    .path = "show geosite trie",
    .short_help = "show geosite trie",
    .function = show_geosite_trie_command_fn,
};
/* *INDENT-ON* */
#endif

static int geosite_load(bool is_geosite){
    const char *default_geosite_path = "/etc/sonic/vpp/geosite.dat";
    const char *default_geoip_path = "/etc/sonic/vpp/geoip.dat";
    int rv = 0;
    geo_reload_stats_t stats = {0};
    GEOSITE2_INFO("Loading %s from: %s",is_geosite ? "geosite": "geoip", is_geosite ? default_geosite_path:default_geoip_path);
    if(is_geosite){
        domain_trie_t *new_trie = NULL;
        
         new_trie = clib_mem_alloc(sizeof(domain_trie_t));
        if(!new_trie)
        {
            
            return -1;
        }
        if (load_geosite_dat(default_geosite_path, new_trie) < 0)
        {
            
            clib_mem_free(new_trie);
            return -1;
        }
        if (update_geosite_trie(new_trie, &stats) < 0)
        {
            domain_trie_free(new_trie);
            return -1;
        }

       


    }
    else{
        geoip_db_t *new_trie = NULL;
            
        new_trie = geoip_db_load(default_geoip_path);
        if (new_trie == NULL)
        {
            
            return -1;
        }
        if (update_geoip_trie(new_trie, &stats) < 0)
        {
            geoip_db_free(new_trie);
            return -1;
        }

    }

    if (vec_len(stats.invalid_codes) > 0)
        rv = -2;
    vec_free(stats.invalid_codes);
    return rv;

}



/* external call */
__clib_export
u16 geosite_get_index_by_country_code(char *country_code)
{
    domain_trie_t *trie = geosite_main.domain_trie;

    if (trie == NULL)
        return ~0;

    return geosite_reload_lookup(trie, country_code);
}

__clib_export
u16 geoip_get_index_by_country_code(char *country_code)
{
    geoip_db_t *db = geosite_main.geoip_trie;

    if (db == NULL)
        return ~0;

    return geoip_reload_lookup(db, country_code);
}

__clib_export
char  *geosite_get_country_code_by_index(u16 index)
{
    geosite_main_t *gmp = &geosite_main;
    if (!gmp->domain_trie)
        return NULL;
  
    if(index < vec_len(gmp->domain_trie->country_codes))
       return  gmp->domain_trie->country_codes[index];
    
    else

    
     return NULL;
}


__clib_export
char  *geoip_get_country_code_by_index(u16 index)
{
     geoip_db_t *db = geosite_main.geoip_trie;
    if (db == NULL)
    {
        
        return NULL;
    }
   
    if(index < vec_len(db->country_codes))
       return  db->country_codes[index];
    
    else

    
     return NULL;
}


__clib_export 
u32 *geosite_get_country_index_by_domain(char *domain){
     geosite_main_t *gmp = &geosite_main;
    if (!gmp->domain_trie)
        return NULL;
    
    u32 *cc_indices = domain_trie_match(gmp->domain_trie, domain);

    if (vec_len(cc_indices) != 0) {
    
       return cc_indices;
    } else {
       return NULL;
    }

}

static u32 *
geosite_get_resolved_country_code_by_key (clib_bihash_kv_16_8_t *key)
{
    geosite_main_t *gmp = &geosite_main;
    clib_bihash_kv_16_8_t result;
    geosite_resolved_entry_t *entry;
    u32 *cc_indices = 0;
    u32 now_sec;
    u32 pool_index;
    u32 i;

    if (clib_bihash_search_16_8 (&gmp->resolved_ip_hash, key, &result))
    {
        return 0;
    }

    pool_index = (u32) result.value;
    if (pool_is_free_index (gmp->resolved_pool, pool_index))
    {
        return 0;
    }

    now_sec = (u32) vlib_time_now (gmp->vlib_main);
    entry = pool_elt_at_index (gmp->resolved_pool, pool_index);
    for (i = 0; i < GEOSITE_RESOLVED_MAX_REFS; i++)
    {
        if ((entry->ref_bitmap & (1u << i)) == 0)
            continue;

        if (entry->refs[i].expire_time_sec <= now_sec)
        {
            entry->ref_bitmap &= ~(1u << i);
            continue;
        }

        vec_add1 (cc_indices, entry->refs[i].geosite_index);
    }

    return cc_indices;
}

__clib_export
u32 *
geosite_get_resolved_country_code_by_ip4 (ip4_address_t ip4)
{
    clib_bihash_kv_16_8_t key;

    geosite_resolved_make_ip4_key (&key, &ip4);
    return geosite_get_resolved_country_code_by_key (&key);
}

__clib_export
u32 *
geosite_get_resolved_country_code_by_ip6 (ip6_address_t ip6)
{
    clib_bihash_kv_16_8_t key;

    geosite_resolved_make_ip6_key (&key, &ip6);
    return geosite_get_resolved_country_code_by_key (&key);
}

__clib_export 
u32 *geoip_get_country_code_by_ip4(ip4_address_t ip4)

 
{
    geoip_db_t *db = geosite_main.geoip_trie;

    u32 *cc_indices ;
    u32 *result = NULL;

    if (db == NULL)
    {
       
        return NULL;
    }
  
        cc_indices = geoip_lookup_v4 (db, &ip4);
        if (vec_len(cc_indices) != 0) {
         
             result = vec_dup(cc_indices);
   
            return result;
        } else {
            
            return NULL;
        }



return NULL;


}
__clib_export 
u32 *geoip_get_country_code_by_ip6(ip6_address_t ip6)

 
{
    geoip_db_t *db = geosite_main.geoip_trie;

    u32 *cc_indices ;
    u32 *result = NULL;
    if (db == NULL)
    {
       
        return NULL;
    }

   

        cc_indices = geoip_lookup_v6 (db, &ip6);
        if (vec_len(cc_indices) != 0) {
           
             result = vec_dup(cc_indices);
     
            return result;
        } else {
            
            return NULL;
        }



return NULL;


}


/* API message handler */
static void vl_api_geosite_reload_data_t_handler
(vl_api_geosite_reload_data_t * mp)
{
  vl_api_geosite_reload_data_reply_t * rmp;
  geosite_main_t * gmp = &geosite_main;
  int rv;

  
  rv = geosite_load (mp->is_geosite);
 
  REPLY_MACRO(VL_API_GEOSITE_RELOAD_DATA_REPLY);
}




/* API message handler */
static void vl_api_geosite_enable_disable_t_handler
(vl_api_geosite_enable_disable_t * mp)
{
  vl_api_geosite_enable_disable_reply_t * rmp;
  geosite_main_t * gmp = &geosite_main;
  int rv = 0;
  
  REPLY_MACRO(VL_API_GEOSITE_ENABLE_DISABLE_REPLY);
}


static void vl_api_geosite_enable_disable_all_t_handler
(vl_api_geosite_enable_disable_all_t * mp)
{
  vl_api_geosite_enable_disable_all_reply_t * rmp;
  geosite_main_t * gmp = &geosite_main;
  int rv = 0;
 
  REPLY_MACRO(VL_API_GEOSITE_ENABLE_DISABLE_ALL_REPLY);
}

static clib_error_t *
geosite_sw_interface_add_del (CLIB_UNUSED (vnet_main_t *vnm),
			      u32 sw_if_index, u32 is_add)
{
  geosite_main_t *gmp = &geosite_main;

  if (!is_add || !gmp->global_feature_enabled)
    return 0;

  clib_warning ("geosite sw-interface add: sw_if_index=%u global_feature_enabled=%u",
                sw_if_index, gmp->global_feature_enabled);
  geosite_enable_disable (gmp, sw_if_index, 1, false);
  return 0;
}

VNET_SW_INTERFACE_ADD_DEL_FUNCTION (geosite_sw_interface_add_del);



/* API definitions */
#include <geosite/geosite.api.c>


static clib_error_t * geosite_init (vlib_main_t * vm)
{
  geosite_main_t * gmp = &geosite_main;
  clib_error_t * error = 0;

  gmp->vlib_main = vm;
  gmp->vnet_main = vnet_get_main();
  gmp->domain_trie = NULL;
  gmp->resolved_pool_max_entries = GEOSITE_RESOLVED_POOL_MAX_ENTRIES;
  clib_spinlock_init (&gmp->resolved_pool_lock);
  clib_spinlock_init (&gmp->active_refcnt_lock);
  pool_alloc (gmp->resolved_pool, gmp->resolved_pool_max_entries);
  clib_bihash_init_16_8 (&gmp->resolved_ip_hash, "geosite resolved ip",
                         GEOSITE_RESOLVED_HASH_BUCKETS,
                         GEOSITE_RESOLVED_HASH_MEMORY);
  
  /* Add our API messages to the global name_crc hash table */
  gmp->msg_id_base = setup_message_id_table ();


  return error;
}



VLIB_INIT_FUNCTION (geosite_init);

VNET_FEATURE_INIT (geosite, static) =
{
  .arc_name = "device-input",
  .node_name = "geosite",
  .runs_before = VNET_FEATURES ("ethernet-input"),
};

/* *INDENT-OFF* */
VNET_FEATURE_INIT (geosite_ip4, static) =
{
  .arc_name = "ip4-unicast",
  .node_name = "geosite-input",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip4-fa"),
};
/* *INDENT-ON */

VNET_FEATURE_INIT (geosite_ip6, static) =
{
  .arc_name = "ip6-unicast",
  .node_name = "geosite-input",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip6-fa"),
  
};

VNET_FEATURE_INIT (geosite_l2ip4, static) =
{
  .arc_name = "l2-input-ip4",
  .node_name = "geosite-input",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip4-l2"),
  
};

VNET_FEATURE_INIT (geosite_l2ip6, static) =
{
  .arc_name = "l2-input-ip6",
  .node_name = "geosite-input",
  .runs_before = VNET_FEATURES ("acl-plugin-in-ip6-l2"),
  
};


/* *INDENT-OFF* */
VLIB_PLUGIN_REGISTER () =
{
  .version = VPP_BUILD_VER,
  .description = "geosite plugin description goes here",

};
/* *INDENT-ON* */

/*
 * fd.io coding-style-patch-verification: ON
 *
 * Local Variables:
 * eval: (c-set-style "gnu")
 * End:
 */
