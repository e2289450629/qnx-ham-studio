/*
 * QNX-HAM Studio — Shared Target Protocol & Native QNX devctl() Definitions
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#ifndef AEGIS_PROTO_H
#define AEGIS_PROTO_H

#include <devctl.h>
#include <stdint.h>

#define AEGIS_DEFAULT_MOUNT       "/dev/aegis/telemetry"
#define AEGIS_ENTITY_PRIMARY      "aegis_sensor_rm"
#define AEGIS_ENTITY_FALLBACK     "aegis_fallback_ctl"
#define AEGIS_STATE_FILE          "/tmp/aegis_restart_state.txt"
#define AEGIS_EVENT_LOG           "/tmp/aegis_events.jsonl"

/* Custom QNX Pulse codes delivered by HAM (ham_action_notify_pulse) */
#define AEGIS_PULSE_RM_DEATH       (_PULSE_CODE_MINAVAIL + 10)
#define AEGIS_PULSE_HB_MISSED      (_PULSE_CODE_MINAVAIL + 11)
#define AEGIS_PULSE_ESCALATED      (_PULSE_CODE_MINAVAIL + 12)
#define AEGIS_PULSE_STATE_DEGRADED (_PULSE_CODE_MINAVAIL + 13)
#define AEGIS_PULSE_FAULT_RAISED   (_PULSE_CODE_MINAVAIL + 14)

/* HAM Entity State Machine constants (used with ham_condition_state / ham_entity_condition_state) */
#define AEGIS_HSTATE_INIT          1U
#define AEGIS_HSTATE_HEALTHY       2U
#define AEGIS_HSTATE_DEGRADED      3U
#define AEGIS_HSTATE_ESCALATED     4U

/* HAM Raised Condition constants (used with ham_condition_raise / ham_entity_condition_raise) */
#define AEGIS_RAISE_TYPE_DRIFT     1U
#define AEGIS_RAISE_CLASS_SENSOR   1U
#define AEGIS_RAISE_SEV_WARN       2U

#define AEGIS_DEFAULT_CONFIG_GAIN 100U

/* Telemetry frame returned over QNX native I/O read() / devctl() */
typedef struct aegis_telemetry_frame {
    uint32_t magic;         /* 0xAE615001 */
    uint32_t seq;           /* Monotonic sample sequence */
    int32_t  server_pid;    /* Current Resource Manager PID */
    uint32_t generation;    /* Monotonic restart generation counter */
    uint32_t mode;          /* 0 = PRIMARY_ACTIVE, 1 = SAFE_FALLBACK */
    int32_t  sensor_milli;  /* Deterministic synthetic sensor reading */
    uint32_t hb_count;      /* Successful ham_heartbeat() calls */
    uint32_t config_gain;   /* Client-configured gain restored via qnx_ha recovery callback */
} aegis_telemetry_frame_t;

/* Pulse subscriber descriptor validated via ConnectClientInfoExt() */
typedef struct aegis_pulse_sub {
    int32_t pid;
    int32_t chid;
} aegis_pulse_sub_t;

#define AEGIS_FRAME_MAGIC         0xAE615001U
#define AEGIS_MODE_PRIMARY        0U
#define AEGIS_MODE_SAFE_FALLBACK  1U

/* Native QNX devctl() commands handled by io_devctl in aegis_sensor_rm */
#define _DCMD_AEGIS               _DCMD_MISC
#define DCMD_AEGIS_GET_FRAME      __DIOF(_DCMD_AEGIS, 0x41, aegis_telemetry_frame_t)
#define DCMD_AEGIS_FREEZE_HB      __DION(_DCMD_AEGIS, 0x42)
#define DCMD_AEGIS_TRIGGER_SEGV   __DION(_DCMD_AEGIS, 0x43)
#define DCMD_AEGIS_RESUME_HB      __DION(_DCMD_AEGIS, 0x44)
#define DCMD_AEGIS_SET_CONFIG      __DIOT(_DCMD_AEGIS, 0x45, uint32_t)
#define DCMD_AEGIS_SUBSCRIBE_PULSE __DIOT(_DCMD_AEGIS, 0x46, aegis_pulse_sub_t)
#define DCMD_AEGIS_RAISE_FAULT     __DION(_DCMD_AEGIS, 0x47)

#endif /* AEGIS_PROTO_H */
