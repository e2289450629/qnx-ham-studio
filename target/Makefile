# QNX-HAM Studio — QNX OS 8.0 Target Build System
# Requires QNX SDP 8.0 (qnxsdp-env.bat / qnxsdp-env.sh) and QSC package:
#   com.qnx.qnx800.target.os_services.ham

QCC ?= qcc
ARCH ?= gcc_ntox86_64
CFLAGS ?= -V$(ARCH) -Wall -Wextra -O2 -std=gnu11 -Itarget/include -Iinclude
OUT_DIR ?= build/$(ARCH)

BINS = $(OUT_DIR)/aegis_sensor_rm $(OUT_DIR)/aegis_fallback_ctl $(OUT_DIR)/aegis_ctrl_client $(OUT_DIR)/ham_studio_agent

all: $(OUT_DIR) $(BINS)

$(OUT_DIR):
	mkdir -p $(OUT_DIR)

$(OUT_DIR)/aegis_sensor_rm: src/aegis_sensor_rm.c include/aegis_proto.h
	$(QCC) $(CFLAGS) -o $@ src/aegis_sensor_rm.c -lham

$(OUT_DIR)/aegis_fallback_ctl: src/aegis_fallback_ctl.c include/aegis_proto.h
	$(QCC) $(CFLAGS) -o $@ src/aegis_fallback_ctl.c

$(OUT_DIR)/aegis_ctrl_client: src/aegis_ctrl_client.c include/aegis_proto.h include/qnx_ha_client.h
	$(QCC) $(CFLAGS) -o $@ src/aegis_ctrl_client.c

$(OUT_DIR)/ham_studio_agent: src/ham_studio_agent.c include/aegis_proto.h
	$(QCC) $(CFLAGS) -o $@ src/ham_studio_agent.c -lham -lsocket

clean:
	rm -rf build
