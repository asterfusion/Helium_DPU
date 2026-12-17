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

#include <vlib/vlib.h>
#include <hqos/fifo/fifo.h>
#include <hqos/hqos.h>
#include <hqos/sched/sched.h>

typedef struct
{
  hqos_fifo_t fifo;
  u64 storage[8];
} hqos_test_fifo_t;

static clib_error_t *
test_hqos_fifo_command_fn (vlib_main_t *vm, unformat_input_t *input,
                           vlib_cli_command_t *cmd)
{
  hqos_test_fifo_t test;
  hqos_fifo_t *f = &test.fifo;
  static const u64 initial[4] = { 0x10, 0x11, 0x12, 0x13 };
  static const u64 candidates[8] = { 0x20, 0x21, 0x22, 0x23,
                        0x24, 0x25, 0x26, 0x27 };
  u64 output[8] = { 0 };
  u32 i;

  clib_memset (&test, 0, sizeof (test));
  f->size = 8;
  f->size_mask = 7;
  f->capacity = 7;
  f->elemt_length = sizeof (u64);

  ALWAYS_ASSERT (hqos_fifo_enqueue_sp (f, 4, initial) == 4);
  ALWAYS_ASSERT (hqos_fifo_free_count (f) == 3);
  ALWAYS_ASSERT (hqos_fifo_enqueue_mp (f, 8, candidates) == 3);
  ALWAYS_ASSERT (hqos_fifo_count (f) == 7);
  ALWAYS_ASSERT (hqos_fifo_dequeue_sc (f, 8, output) == 7);

  for (i = 0; i < 4; i++)
    ALWAYS_ASSERT (output[i] == initial[i]);
  for (i = 0; i < 3; i++)
    ALWAYS_ASSERT (output[4 + i] == candidates[i]);
  ALWAYS_ASSERT (hqos_fifo_empty (f));

  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_fifo_command, static) = {
  .path = "test hqos fifo",
  .short_help = "test HQoS FIFO partial burst enqueue",
  .function = test_hqos_fifo_command_fn,
};

static clib_error_t *
test_hqos_subport_map_bounds_command_fn (vlib_main_t *vm,
                                         unformat_input_t *input,
                                         vlib_cli_command_t *cmd)
{
  hqos_subport_map_t map = { 0 };

  map.values[127] = 37;
  map.configured[0] = ~0ULL;
  if (hqos_subport_map_get (0, 0) != 0 ||
      hqos_subport_map_get (0, 127) != 0 ||
      hqos_subport_map_get (0, 128) != 0 ||
      hqos_subport_map_get (0, UINT32_MAX) != 0)
    return clib_error_return (0, "null map lookup returned nonzero");
  if (hqos_subport_map_get (&map, 126) != 0)
    return clib_error_return (0, "missing group returned nonzero");
  if (hqos_subport_map_get (&map, 127) != 37)
    return clib_error_return (0, "last valid group lookup failed");
  if (hqos_subport_map_get (&map, 128) != 0)
    return clib_error_return (0, "group 128 lookup returned %u",
                              hqos_subport_map_get (&map, 128));
  if (hqos_subport_map_get (&map, UINT32_MAX) != 0)
    return clib_error_return (0, "UINT32_MAX group lookup returned nonzero");

  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_subport_map_bounds_command, static) = {
  .path = "test hqos subport-map-bounds",
  .short_help = "test HQoS subport map lookup boundaries",
  .function = test_hqos_subport_map_bounds_command_fn,
};

static clib_error_t *
test_hqos_scheduler_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                vlib_cli_command_t *cmd)
{
  hqos_sched_subport_profile_params subport_profile = {
    .tb_rate = 1000,
    .tb_size = 128,
    .tc_rate = { 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000 },
    .tc_period = 1000,
  };
  hqos_sched_pipe_params pipe_profile = {
    .tb_rate = 1000,
    .tb_size = 128,
    .tc_rate = { 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000 },
    .tc_period = 1000,
    .tc_ov_weight = 1,
    .wrr_weights = { 1, 1, 1, 1, 1, 1, 1, 1 },
  };
  hqos_sched_port_params port_params = {
    .rate = 1000,
    .mtu = 1500,
    .n_subports_per_port = 1,
    .subport_profiles = &subport_profile,
    .n_subport_profiles = 1,
    .n_max_subport_profiles = 1,
    .n_pipes_per_subport = 1,
    .n_queue_size = 4,
    .n_burst_size = 4,
  };
  hqos_sched_subport_params subport_params = {
    .n_pipes_per_subport_enabled = 1,
    .qsize = { 4, 4, 4, 4, 4, 4, 4, 4, 4 },
    .pipe_profiles = &pipe_profile,
    .n_pipe_profiles = 1,
    .n_max_pipe_profiles = 1,
  };
  hqos_sched_port *port;
  vlib_buffer_t *pkts[8], *out[4];
  u32 buffer_indices[8], out_indices[8];
  u32 n_enqueued = 0, n_out_total = 0;
  u64 cycles, cycles_delta, old_bytes, expected_bytes;
  u32 i, n;
  int round;

  port = hqos_sched_port_config (&port_params);
  ALWAYS_ASSERT (port != 0);
  ALWAYS_ASSERT (port->n_pkts_queued == 0);
  ALWAYS_ASSERT (hqos_sched_subport_config (port, 0, &subport_params, 0) == 0);
  ALWAYS_ASSERT (hqos_sched_pipe_config (port, 0, 0, 0) == 0);
  ALWAYS_ASSERT (vlib_buffer_alloc (vm, buffer_indices, 8) == 8);

  for (i = 0; i < 8; i++)
    {
      pkts[i] = vlib_get_buffer (vm, buffer_indices[i]);
      pkts[i]->current_length = 64;
      vlib_buffer_hqos_queue_set (pkts[i], 0);
      vlib_buffer_hqos_color_set (pkts[i], 0);
    }

  ALWAYS_ASSERT (hqos_sched_port_enqueue (port, pkts, 6) == 4);
  n_enqueued = 4;
  ALWAYS_ASSERT (port->n_pkts_queued == n_enqueued);

  cycles = port->time_cpu_cycles;
  for (i = 0; i < 64 && n_out_total < 1; i++)
    {
      n = hqos_sched_port_dequeue_at (port, out, 4, cycles);
      vlib_get_buffer_indices (vm, out, out_indices + n_out_total, n);
      n_out_total += n;
      ALWAYS_ASSERT (port->n_pkts_queued + n_out_total == n_enqueued);
    }
  ALWAYS_ASSERT (n_out_total == 1);
  ALWAYS_ASSERT (port->n_pkts_queued == 3);

  old_bytes = port->time_cpu_bytes;
  for (i = 0; i < 64; i++)
    {
      n = hqos_sched_port_dequeue_at (port, out, 4, cycles);
      ALWAYS_ASSERT (n == 0);
      ALWAYS_ASSERT (port->n_pkts_queued == 3);
    }
  ALWAYS_ASSERT (port->time_cpu_bytes == old_bytes);

  cycles_delta = (128 * port->cycles_per_byte) >> HQOS_SCHED_TIME_SHIFT;
  cycles += cycles_delta;
  expected_bytes = hqos_reciprocal_divide_u64 (
    cycles_delta << HQOS_SCHED_TIME_SHIFT, &port->inv_cycles_per_byte);
  for (i = 0; i < 64 && n_out_total < 2; i++)
    {
      n = hqos_sched_port_dequeue_at (port, out, 4, cycles);
      vlib_get_buffer_indices (vm, out, out_indices + n_out_total, n);
      n_out_total += n;
      ALWAYS_ASSERT (port->n_pkts_queued + n_out_total == n_enqueued);
    }
  ALWAYS_ASSERT (n_out_total >= 2 && n_out_total <= 3);
  ALWAYS_ASSERT (port->n_pkts_queued + n_out_total == n_enqueued);
  ALWAYS_ASSERT (port->time_cpu_bytes - old_bytes == expected_bytes);

  ALWAYS_ASSERT (hqos_sched_port_enqueue (port, pkts + 6, 2) == 2);
  n_enqueued += 2;
  ALWAYS_ASSERT (port->n_pkts_queued + n_out_total == n_enqueued);

  for (round = 0; round < 8 && n_out_total < n_enqueued; round++)
    {
      cycles += cycles_delta;
      for (i = 0; i < 64 && n_out_total < n_enqueued; i++)
        {
          n = hqos_sched_port_dequeue_at (port, out, 4, cycles);
          vlib_get_buffer_indices (vm, out, out_indices + n_out_total, n);
          n_out_total += n;
          ALWAYS_ASSERT (port->n_pkts_queued + n_out_total == n_enqueued);
        }
    }
  ALWAYS_ASSERT (n_out_total == n_enqueued);
  ALWAYS_ASSERT (port->n_pkts_queued == 0);
  ALWAYS_ASSERT (hqos_sched_port_dequeue_at (port, out, 4, cycles) == 0);
  ALWAYS_ASSERT (port->n_pkts_queued == 0);

  vlib_buffer_free (vm, out_indices, n_out_total);
  hqos_sched_port_free (port);
  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_scheduler_command, static) = {
  .path = "test hqos scheduler",
  .short_help = "test HQoS scheduler queue accounting and explicit timestamps",
  .function = test_hqos_scheduler_command_fn,
};

static hqos_sched_port *
test_hqos_cman_port_config (hqos_sched_cman_params *cman, u32 queue_size)
{
  hqos_sched_subport_profile_params subport_profile = {
    .tb_rate = 1000000000,
    .tb_size = 1 << 20,
    .tc_rate = { 1000000000, 1000000000, 1000000000, 1000000000,
                 1000000000, 1000000000, 1000000000, 1000000000,
                 1000000000 },
    .tc_period = 1000,
  };
  hqos_sched_pipe_params pipe_profile = {
    .tb_rate = 1000000000,
    .tb_size = 1 << 20,
    .tc_rate = { 1000000000, 1000000000, 1000000000, 1000000000,
                 1000000000, 1000000000, 1000000000, 1000000000,
                 1000000000 },
    .tc_period = 1000,
    .tc_ov_weight = 1,
    .wrr_weights = { 1, 1, 1, 1, 1, 1, 1, 1 },
  };
  hqos_sched_port_params port_params = {
    .rate = 1000000000,
    .mtu = 1500,
    .n_subports_per_port = 1,
    .subport_profiles = &subport_profile,
    .n_subport_profiles = 1,
    .n_max_subport_profiles = 1,
    .n_pipes_per_subport = 1,
    .n_queue_size = queue_size,
    .n_burst_size = 16,
  };
  hqos_sched_subport_params subport_params = {
    .n_pipes_per_subport_enabled = 1,
    .qsize = { queue_size, queue_size, queue_size, queue_size, queue_size,
               queue_size, queue_size, queue_size, queue_size },
    .pipe_profiles = &pipe_profile,
    .n_pipe_profiles = 1,
    .n_max_pipe_profiles = 1,
    .cman_params = cman,
  };
  hqos_sched_port *port = hqos_sched_port_config (&port_params);

  ALWAYS_ASSERT (port != 0);
  ALWAYS_ASSERT (hqos_sched_subport_config (port, 0, &subport_params, 0) == 0);
  ALWAYS_ASSERT (hqos_sched_pipe_config (port, 0, 0, 0) == 0);
  return port;
}

static void
test_hqos_cman_buffers (vlib_main_t *vm, vlib_buffer_t **pkts,
                        u32 *buffer_indices, u32 count)
{
  u32 i;

  ALWAYS_ASSERT (vlib_buffer_alloc (vm, buffer_indices, count) == count);
  for (i = 0; i < count; i++)
    {
      pkts[i] = vlib_get_buffer (vm, buffer_indices[i]);
      pkts[i]->current_length = 64;
      vlib_buffer_hqos_queue_set (pkts[i], 0);
      vlib_buffer_hqos_color_set (pkts[i], HQOS_COLOR_GREEN);
    }
}

static clib_error_t *
test_hqos_scheduler_cman_time_command_fn (vlib_main_t *vm,
                                          unformat_input_t *input,
                                          vlib_cli_command_t *cmd)
{
  hqos_sched_cman_params cman = { 0 };
  hqos_sched_port *port;
  vlib_buffer_t *pkts[2];
  u32 buffer_indices[2];
  hqos_red *red;
  hqos_pie *pie;
  u64 cycles, before, idle_bytes;
  u32 color, tc;

  cman.cman_mode = HQOS_SCHED_CMAN_RED;
  for (color = 0; color < HQOS_COLORS; color++)
    {
      cman.red_params[0][color].min_th = 1;
      cman.red_params[0][color].max_th = 2;
      cman.red_params[0][color].maxp_inv = 1;
      cman.red_params[0][color].wq_log2 = 1;
    }
  port = test_hqos_cman_port_config (&cman, 16);
  test_hqos_cman_buffers (vm, pkts, buffer_indices, 1);
  red = port->subports[0]->queue_cman.red;
  red->avg = 32 << HQOS_RED_SCALING;
  red->q_time = port->time;
  idle_bytes = (u64) HQOS_RED_2POW16 * HQOS_RED_S;
  cycles = port->time_cpu_cycles +
           ((idle_bytes * port->cycles_per_byte) >> HQOS_SCHED_TIME_SHIFT);
  ALWAYS_ASSERT (cycles > port->time_cpu_cycles);
  ALWAYS_ASSERT (hqos_sched_port_enqueue_at (port, pkts, 1, cycles) == 1);
  ALWAYS_ASSERT (port->time - red->q_time >= idle_bytes);
  ALWAYS_ASSERT (red->avg == 0);
  hqos_sched_port_free (port);

  clib_memset (&cman, 0, sizeof (cman));
  cman.cman_mode = HQOS_SCHED_CMAN_PIE;
  for (tc = 0; tc < HQOS_SCHED_TRAFFIC_CLASSES_PER_PIPE; tc++)
    {
      cman.pie_params[tc].qdelay_ref = 1;
      cman.pie_params[tc].dp_update_interval = 1;
      cman.pie_params[tc].max_burst = 100;
      cman.pie_params[tc].tailq_th = 100;
    }
  port = test_hqos_cman_port_config (&cman, 256);
  test_hqos_cman_buffers (vm, pkts, buffer_indices, 2);
  cycles = port->time_cpu_cycles;
  ALWAYS_ASSERT (hqos_sched_port_enqueue_at (port, pkts, 1, cycles) == 1);
  pie = port->subports[0]->queue_cman.pie;
  pie->active = 1;
  pie->last_measurement = port->time_cpu_cycles;
  pie->burst_allowance = port->subports[0]->pie_config[0].max_burst;
  before = pie->last_measurement;
  cycles = before + 2 * port->subports[0]->pie_config[0].dp_update_interval;
  ALWAYS_ASSERT (hqos_sched_port_enqueue_at (port, pkts + 1, 1, cycles) == 1);
  ALWAYS_ASSERT (pie->last_measurement == port->time_cpu_cycles);
  ALWAYS_ASSERT (pie->last_measurement - before >=
                 port->subports[0]->pie_config[0].dp_update_interval);
  hqos_sched_port_free (port);

  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_scheduler_cman_time_command, static) = {
  .path = "test hqos scheduler-cman-time",
  .short_help = "test HQoS RED idle and PIE elapsed-time resynchronization",
  .function = test_hqos_scheduler_cman_time_command_fn,
};

static clib_error_t *
test_hqos_worker_port_vectors_command_fn (vlib_main_t *vm,
                                          unformat_input_t *input,
                                          vlib_cli_command_t *cmd)
{
  hqos_main_t *hm = &hqos_main;
  vlib_thread_main_t *tm = vlib_get_thread_main ();
  u32 thread_index, port_id;

  if (vec_len (hm->hqos_sched_worker_ports) != tm->n_thread_stacks ||
      vec_len (hm->hqos_postprocess_worker_ports) != tm->n_thread_stacks)
    return clib_error_return (0, "worker port vector count mismatch");
  if (clib_atomic_load_acq_n (&hm->hqos_sched_thread_pause_request) != 0)
    return clib_error_return (0, "private scheduler remained paused");
  for (thread_index = hm->hqos_sched_thread_first;
       thread_index < hm->hqos_sched_thread_first + hm->hqos_sched_thread_num;
       thread_index++)
    if (clib_atomic_load_acq_n (&hm->hqos_sched_thread_pause_ack[thread_index]) !=
        hm->hqos_sched_thread_pause_generation)
      return clib_error_return (0, "private scheduler %u missed pause generation",
                                thread_index);

  for (thread_index = 0; thread_index < tm->n_thread_stacks; thread_index++)
    {
      u32 *sched_ports = hm->hqos_sched_worker_ports[thread_index];
      u32 *post_ports = hm->hqos_postprocess_worker_ports[thread_index];
      u8 is_worker = thread_index >= hm->hqos_sched_worker_first &&
                     thread_index < hm->hqos_sched_worker_first +
                                      hm->hqos_sched_worker_num;
      u32 *id;

      if (!is_worker && (vec_len (sched_ports) != 0 || vec_len (post_ports) != 0))
        return clib_error_return (0, "non-worker thread %u owns ports",
                                  thread_index);
      if (vec_len (sched_ports) != vec_len (post_ports))
        return clib_error_return (0, "worker %u vector lengths differ",
                                  thread_index);

      vec_foreach (id, sched_ports)
        {
          if (*id >= hm->hqos_node_port_max ||
              !clib_bitmap_get_no_check (hm->hqos_port_bitmap, *id) ||
              hm->hqos_port_sched_mapping_worker[*id] != thread_index)
            return clib_error_return (0, "invalid scheduler port %u on worker %u",
                                      *id, thread_index);
        }
      vec_foreach (id, post_ports)
        {
          if (*id >= hm->hqos_node_port_max ||
              !clib_bitmap_get_no_check (hm->hqos_port_bitmap, *id) ||
              hm->hqos_port_sched_mapping_worker[*id] != thread_index)
            return clib_error_return (0, "invalid postprocess port %u on worker %u",
                                      *id, thread_index);
        }
    }

  for (port_id = 0; port_id < hm->hqos_node_port_max; port_id++)
    {
      u32 expected = clib_bitmap_get_no_check (hm->hqos_port_bitmap, port_id) != 0;
      u32 sched_count = 0, post_count = 0;
      u32 *id;

      for (thread_index = hm->hqos_sched_worker_first;
           thread_index < hm->hqos_sched_worker_first +
                            hm->hqos_sched_worker_num;
           thread_index++)
        {
          vec_foreach (id, hm->hqos_sched_worker_ports[thread_index])
            sched_count += *id == port_id;
          vec_foreach (id, hm->hqos_postprocess_worker_ports[thread_index])
            post_count += *id == port_id;
        }
      if (sched_count != expected || post_count != expected)
        return clib_error_return (
          0, "port %u ownership mismatch: expected %u, sched %u, post %u",
          port_id, expected, sched_count, post_count);
    }

  vlib_cli_output (vm, "Test succeeded... private pause generation %u\n",
                   hm->hqos_sched_thread_pause_generation);
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_worker_port_vectors_command, static) = {
  .path = "test hqos worker-port-vectors",
  .short_help = "test HQoS worker-local scheduler and postprocess port vectors",
  .function = test_hqos_worker_port_vectors_command_fn,
};

static clib_error_t *
test_hqos_port_queued_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                  vlib_cli_command_t *cmd)
{
  hqos_main_t *hm = &hqos_main;
  hqos_port_fifo_t *fifo;
  u32 port_id;
  u64 queued;

  if (!unformat (input, "%u", &port_id) ||
      port_id >= hm->hqos_node_port_max ||
      !clib_bitmap_get_no_check (hm->hqos_port_bitmap, port_id))
    return clib_error_return (0, "expected an active HQoS port index");

  fifo = &hm->hqos_port_fifo_vec[port_id];
  queued = hm->hqos_port_ptr_vec[port_id]->n_pkts_queued;
  vlib_cli_output (vm, "queued=%llu in_fifo=%u out_fifo=%u\n", queued,
                   hqos_fifo_count (fifo->in_fifo),
                   hqos_fifo_count (fifo->out_fifo));
  if (queued + hqos_fifo_count (fifo->in_fifo) +
        hqos_fifo_count (fifo->out_fifo) ==
      0)
    return clib_error_return (0, "HQoS port has no queued state");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_port_queued_command, static) = {
  .path = "test hqos port-queued",
  .short_help = "test that an HQoS port has scheduler or FIFO queued state",
  .function = test_hqos_port_queued_command_fn,
};

static clib_error_t *
test_hqos_sched_state_command_fn (vlib_main_t *vm, unformat_input_t *input,
                                  vlib_cli_command_t *cmd)
{
  hqos_main_t *hm = &hqos_main;
  vlib_global_main_t *vgm = vlib_get_global_main ();
  hqos_port_fifo_t *fifo;
  u32 port_id, thread_index, capacity = 0;
  int enable;

  if (!unformat (input, "%u", &port_id) ||
      port_id >= hm->hqos_node_port_max ||
      !clib_bitmap_get_no_check (hm->hqos_port_bitmap, port_id))
    return clib_error_return (0, "expected an active HQoS port index");
  if (unformat (input, "disable"))
    enable = 0;
  else if (unformat (input, "enable"))
    enable = 1;
  else
    return clib_error_return (0, "expected enable or disable");
  if (hm->hqos_sched_thread_num != 0)
    return clib_error_return (0, "private scheduler has no worker node state");

  thread_index = hm->hqos_port_sched_mapping_worker[port_id];
  fifo = &hm->hqos_port_fifo_vec[port_id];
  if (!enable && unformat (input, "fifo-capacity %u", &capacity))
    {
      if (capacity == 0 || capacity > fifo->in_fifo->capacity ||
          !hqos_fifo_empty (fifo->in_fifo))
        return clib_error_return (0, "invalid nonempty FIFO capacity change");
      fifo->in_fifo->capacity = capacity;
    }

  vlib_worker_thread_barrier_sync (vm);
  vlib_node_set_state (vgm->vlib_mains[thread_index], hqos_sched_node.index,
                       enable ? VLIB_NODE_STATE_POLLING :
                                VLIB_NODE_STATE_DISABLED);
  vlib_worker_thread_barrier_release (vm);
  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_sched_state_command, static) = {
  .path = "test hqos sched-state",
  .short_help = "test HQoS scheduler node state and deterministic FIFO capacity",
  .function = test_hqos_sched_state_command_fn,
};

static clib_error_t *
test_hqos_sched_tx_no_queue_command_fn (vlib_main_t *vm,
                                        unformat_input_t *input,
                                        vlib_cli_command_t *cmd)
{
  hqos_main_t *hm = &hqos_main;
  vnet_main_t *vnm = vnet_get_main ();
  vnet_hw_interface_t *hi;
  vnet_hw_if_output_node_runtime_t *r;
  vlib_node_runtime_t *node;
  vlib_buffer_t *buffers[1];
  u32 buffer_index;
  u32 sw_if_index = ~0;

  if (!unformat (input, "%u", &sw_if_index))
    return clib_error_return (0, "expected software interface index");
  if (sw_if_index >= vec_len (hm->sw_if_sched_tx_node_next_index))
    return clib_error_return (0, "HQoS scheduler TX next map is not registered");

  hi = vnet_get_sup_hw_interface (vnm, sw_if_index);
  if (hi->output_node_thread_runtimes == 0)
    return clib_error_return (0, "interface has no output thread runtimes");
  r = vec_elt_at_index (hi->output_node_thread_runtimes, vm->thread_index);
  if (r->n_queues != 0)
    return clib_error_return (0, "interface has %u TX queues on thread %u",
                              r->n_queues, vm->thread_index);

  if (vlib_buffer_alloc (vm, &buffer_index, 1) != 1)
    return clib_error_return (0, "buffer allocation failed");
  buffers[0] = vlib_get_buffer (vm, buffer_index);
  vnet_buffer (buffers[0])->sw_if_index[VLIB_TX] = sw_if_index;
  vnet_buffer2 (buffers[0])->actual_tx_sw_if_index = sw_if_index;

  node = vlib_node_get_runtime (vm, hqos_sched_node.index);
  if (!vlib_trace_buffer (vm, node, 0, buffers[0], 1))
    {
      vlib_buffer_free (vm, &buffer_index, 1);
      return clib_error_return (0, "tracing is not enabled");
    }
  hqos_postprocess_tx_burst (vm, node, buffers, 1,
                             hm->sw_if_sched_tx_node_next_index);

  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_sched_tx_no_queue_command, static) = {
  .path = "test hqos sched-tx-no-queue",
  .short_help = "test fused HQoS scheduler TX with no queue on this thread",
  .function = test_hqos_sched_tx_no_queue_command_fn,
};

static clib_error_t *
test_hqos_group_tag_bounds_command_fn (vlib_main_t *vm,
                                       unformat_input_t *input,
                                       vlib_cli_command_t *cmd)
{
  struct
  {
    u8 tag[64];
  } source;
  hqos_main_t *hm = &hqos_main;
  hqos_user_group_t *group;
  clib_error_t *error = 0;
  u32 group_id = ~0;
  u32 i;
  int rv;

  clib_memset (&source, 'x', sizeof (source));
  rv = hqos_user_group_add (source.tag, &group_id);
  if (rv != 0)
    return clib_error_return (0, "group creation failed: %d", rv);

  group = pool_elt_at_index (hm->user_group_pool, group_id);
  for (i = sizeof (group->tag) - 1; i < sizeof (group->tag); i++)
    if (group->tag[i] != 0)
      {
        error = clib_error_return (0, "group tag was not zero-terminated");
        break;
      }
  hqos_user_group_del (group_id);
  if (error)
    return error;

  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_group_tag_bounds_command, static) = {
  .path = "test hqos group-tag-bounds",
  .short_help = "test bounded copies of full-width HQoS group tags",
  .function = test_hqos_group_tag_bounds_command_fn,
};

static clib_error_t *
test_hqos_postprocess_errors_command_fn (vlib_main_t *vm,
                                         unformat_input_t *input,
                                         vlib_cli_command_t *cmd)
{
  if (hqos_postprocess_node.n_errors != HQOS_N_ERROR ||
      hqos_postprocess_node.error_counters == 0)
    return clib_error_return (0, "postprocess HQoS errors are not registered");

  vlib_cli_output (vm, "Test succeeded...\n");
  return 0;
}

VLIB_CLI_COMMAND (test_hqos_postprocess_errors_command, static) = {
  .path = "test hqos postprocess-errors",
  .short_help = "test HQoS postprocess error counter registration",
  .function = test_hqos_postprocess_errors_command_fn,
};
