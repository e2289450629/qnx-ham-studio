# QNX-HAM Studio — QNX OS 8.0 Target Build System
# Requires QNX SDP 8.0 (qnxsdp-env.bat / qnxsdp-env.sh) and QSC package:
#   com.qnx.qnx800.target.os_services.ham

QCC ?= qcc
ARCH ?= gcc_ntox86_64
HARDEN_CFLAGS ?= -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -Wformat -Wformat-security
HARDEN_LDFLAGS ?= -pie -Wl,-z,relro,-z,now
CFLAGS ?= -V$(ARCH) -Wall -Wextra -O2 -std=gnu11 $(HARDEN_CFLAGS) -Itarget/include -Iinclude
LDFLAGS ?= $(HARDEN_LDFLAGS)
OUT_DIR ?= build/$(ARCH)

BINS = $(OUT_DIR)/aegis_sensor_rm $(OUT_DIR)/aegis_fallback_ctl $(OUT_DIR)/aegis_ctrl_client $(OUT_DIR)/ham_studio_agent $(OUT_DIR)/test_qnx_ha_client

.PHONY: all clean

all: $(BINS)

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(OUT_DIR)/aegis_sensor_rm: src/aegis_sensor_rm.c include/aegis_proto.h | $(OUT_DIR)
	$(QCC) $(CFLAGS) -o $@ src/aegis_sensor_rm.c $(LDFLAGS) -lham

$(OUT_DIR)/aegis_fallback_ctl: src/aegis_fallback_ctl.c include/aegis_proto.h | $(OUT_DIR)
	$(QCC) $(CFLAGS) -o $@ src/aegis_fallback_ctl.c $(LDFLAGS)

$(OUT_DIR)/aegis_ctrl_client: src/aegis_ctrl_client.c include/aegis_proto.h include/qnx_ha_client.h | $(OUT_DIR)
	$(QCC) $(CFLAGS) -o $@ src/aegis_ctrl_client.c $(LDFLAGS)

$(OUT_DIR)/ham_studio_agent: src/ham_studio_agent.c include/aegis_proto.h | $(OUT_DIR)
	$(QCC) $(CFLAGS) -o $@ src/ham_studio_agent.c $(LDFLAGS) -lham -lsocket

$(OUT_DIR)/test_qnx_ha_client: tests/test_qnx_ha_client.c include/qnx_ha_client.h | $(OUT_DIR)
	$(QCC) $(CFLAGS) -o $@ tests/test_qnx_ha_client.c $(LDFLAGS)

clean:
	rm -rf build
