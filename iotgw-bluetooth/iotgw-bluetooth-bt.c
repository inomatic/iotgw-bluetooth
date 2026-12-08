// SPDX-License-Identifier: GPL-2.0-or-later
/*
 *  BlueZ - Bluetooth protocol stack for Linux
 *
 *  Copyright (C) 2014  Google Inc.
 *
 *  Copyright (C) 2025  Inomatic GmbH
 *
 *
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <stdlib.h>
#include <getopt.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <sys/stat.h>
#include <math.h>

#include "lib/bluetooth.h"
#include "lib/hci.h"
#include "lib/hci_lib.h"
#include "lib/l2cap.h"
#include "lib/uuid.h"
#include "monitor/bt.h"

#include "src/shared/mainloop.h"
#include "src/shared/util.h"
#include "src/shared/att.h"
#include "src/shared/queue.h"
#include "src/shared/gatt-db.h"
#include "src/shared/gatt-server.h"

#include "mosquitto/mqttclient.h"

uint64_t debugFlags = 0;

const bdaddr_t bdaddr_any = {{0, 0, 0, 0, 0, 0}};
const bdaddr_t bdaddr_all = {{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};
const bdaddr_t bdaddr_local = {{0, 0, 0, 0xff, 0xff, 0xff}};

#include "iotgw-bluetooth-bt.h"

void ERRLOG(const char *format, ...) {
	do {
		va_list args;
		va_start(args, format);
		vfprintf(stderr, format, args);
		va_end(args);
		fflush(stderr);
	} while (0);
}

void STDLOG(uint64_t flag, const char *format, ...) {
	if (debugFlags & (flag)) {
		va_list args;
		va_start(args, format);
		vfprintf(stdout, format, args);
		va_end(args);
		fflush(stdout);
	}
}

void PRLOG(const char *format, ...) {
	if (debugFlags & (debugFlag_HCI)) {
		va_list args;
		va_start(args, format);
		vfprintf(stdout, format, args);
		va_end(args);
		fflush(stdout);
	}
}

bt_uuid_t uuidDeviceGAP;
bt_uuid_t uuidDeviceGATT;
bt_uuid_t uuidDataService;
bt_uuid_t uuidReceiveAck;
bt_uuid_t uuidTransmit;
bt_uuid_t uuidReceiveNoAck;

bt_uuid_t uuidDeviceInformationService;
bt_uuid_t uuidSerial;
bt_uuid_t uuidManufacturerName;

#define ATT_CID 4

#define BLE_CONN_INTERVAL_MIN 6   /* 7.5 ms */
#define BLE_CONN_INTERVAL_MAX 12  /* 15 ms */
#define BLE_CONN_LATENCY 0
#define BLE_CONN_SUPERVISION_TIMEOUT 200 /* 2 s */

#define COLOR_OFF	"\x1B[0m"
#define COLOR_RED	"\x1B[0;91m"
#define COLOR_GREEN	"\x1B[0;92m"
#define COLOR_YELLOW	"\x1B[0;93m"
#define COLOR_BLUE	"\x1B[0;94m"
#define COLOR_MAGENTA	"\x1B[0;95m"
#define COLOR_BOLDGRAY	"\x1B[1;30m"
#define COLOR_BOLDWHITE	"\x1B[1;37m"

uint32_t HAL_GetTick() {
	long            ms;
	time_t          s;
	struct timespec spec;
	clock_gettime(CLOCK_MONOTONIC_RAW, &spec);

	s  = spec.tv_sec;
	ms = round(spec.tv_nsec / 1.0e6); // Convert nanoseconds to milliseconds
	if (ms > 999) {
			s++;
			ms = 0;
	}

	return s * 1000 + ms;
}

uint32_t HAL_GetSeconds() {
	struct timespec spec;
	clock_gettime(CLOCK_MONOTONIC_RAW, &spec);
	return spec.tv_sec;
}

int dev_id;
int dev_sock;

static const char *device_name_format = BUILDVAR_GWBTNAME;

static int verbose = 1;

server_t* g_servers[MaxServers] = {0};
pthread_mutex_t g_server_lock;

static void server_destroy(server_t *server, uint8_t i);
static int advertisingFailCount = 0;
static int advertisingSetpoint = 0;
static int advertisingActual = 0;
static uint32_t deviceCount = 0;
static uint32_t connectionCount = 0;
static uint32_t connectionStat = 0;
static uint32_t connectionStatTimestamp = 0;
static uint32_t uiLastDisconnect = 0;
static bool bLongConnectionRestart = false;
uint32_t uiBtSetpoint = 0x06;

void exit_with_rebind(const char* cause) {
	ERRLOG("Exiting with rebind due to: %s\n", cause);
	system("/usr/bin/systemctl --no-block start bluetooth-rebind");
	exit(42);
}

static void restart_hci_advertising() {
	static uint32_t lastRun = 0;
	if (HAL_GetSeconds() - 3 < lastRun) {
		return;
	}
	lastRun = HAL_GetSeconds();

	if ((uiBtSetpoint & 6) == 6 && deviceCount < MaxServers) {
		advertisingSetpoint = 1;
	} else {
		advertisingSetpoint = 0;
	}

	if (advertisingActual == advertisingSetpoint) {
		return;
	}

	uint8_t status = 0;
	int timeout = 1000;
	int res = hci_le_set_advertise_enable(dev_sock, advertisingSetpoint, timeout, &status);
	if (res != 0) {
		advertisingFailCount++;
		ERRLOG("!!!!! Failed to set LE advertising %s %d %d %d %d\n", advertisingSetpoint ? "on" : "off", res, status, errno, advertisingFailCount);
		if(advertisingFailCount > 10) {
			ERRLOG("!!!!!!!!!! Advertising failed after multiple attempts\n");
			exit_with_rebind("Advertising failed after multiple attempts");
		}
	} else {
		if (advertisingFailCount > 0) {
			ERRLOG("!!!!! Fail recovered. HCI LE Advertising set %s successfully!!!\n", advertisingSetpoint ? "on" : "off");
		} else {
			STDLOG(debugFlag_ADVERTISING, "HCI LE Advertising set %s successfully!!!\n", advertisingSetpoint ? "on" : "off");
		}
		advertisingActual = advertisingSetpoint;
		advertisingFailCount = 0;
	}
}

static void att_disconnect_cb(int err, void *user_data)
{
	STDLOG(debugFlag_CONNECTION, "Device disconnected: %s\n", strerror(err));

	//advertisingActual = -1;

	mqttpublish(BUILDVAR_GWBTCONNECT, "-");

	server_t *server = user_data;
	for(uint8_t i = 0; i < MaxServers; i++) {
		if (g_servers[i] == server) {
			g_servers[i]->lastReceivedBtPacketTime = 0;
			server_destroy(g_servers[i], i);
		}
	}
}

static void att_debug_cb(const char *str, void *user_data)
{
	const char *prefix = (const char *)(user_data);

	PRLOG(COLOR_BOLDGRAY "%s" COLOR_BOLDWHITE "%s\n" COLOR_OFF, prefix,
									str);
}

static void gatt_debug_cb(const char *str, void *user_data)
{
	const char *prefix = (const char *)(user_data);

	PRLOG(COLOR_GREEN "%s%s\n" COLOR_OFF, prefix, str);
}

static void gap_device_name_read_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	server_t *server = (server_t *)(user_data);
	uint8_t error = 0;
	size_t len = 0;
	const uint8_t *value = NULL;

	PRLOG("GAP Device Name Read called\n");

	len = server->name_len;

	if (offset > len) {
		error = BT_ATT_ERROR_INVALID_OFFSET;
		goto done;
	}

	len -= offset;
	value = len ? &server->device_name[offset] : NULL;

done:
	gatt_db_attribute_read_result(attrib, id, error, value, len);
}

static void gap_device_name_ext_prop_read_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	uint8_t value[2];

	PRLOG("Device Name Extended Properties Read called\n");

	value[0] = BT_GATT_CHRC_EXT_PROP_RELIABLE_WRITE;
	value[1] = 0;

	gatt_db_attribute_read_result(attrib, id, 0, value, sizeof(value));
}

static void gatt_service_changed_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	PRLOG("Service Changed Read called\n");

	gatt_db_attribute_read_result(attrib, id, 0, NULL, 0);
}

static void gatt_svc_chngd_ccc_read_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	server_t *server = (server_t *)(user_data);
	uint8_t value[2];

	PRLOG("Service Changed CCC Read called\n");

	value[0] = server->svc_chngd_enabled ? 0x02 : 0x00;
	value[1] = 0x00;

	gatt_db_attribute_read_result(attrib, id, 0, value, sizeof(value));
}

static void gatt_svc_chngd_ccc_write_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					const uint8_t *value, size_t len,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	server_t *server = (server_t *)(user_data);
	uint8_t ecode = 0;

	PRLOG("Service Changed CCC Write called\n");

	if (!value || len != 2) {
		ecode = BT_ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LEN;
		goto done;
	}

	if (offset) {
		ecode = BT_ATT_ERROR_INVALID_OFFSET;
		goto done;
	}

	if (value[0] == 0x00)
		server->svc_chngd_enabled = false;
	else if (value[0] == 0x02)
		server->svc_chngd_enabled = true;
	else
		ecode = 0x80;

	PRLOG("Service Changed Enabled: %s\n",
				server->svc_chngd_enabled ? "true" : "false");

done:
	gatt_db_attribute_write_result(attrib, id, ecode);
}

static void iotgw_data_ccc_read_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	server_t *server = (server_t *)(user_data);
	uint8_t value[2];

	value[0] = server->iotgw_data_enabled ? 0x01 : 0x00;
	value[1] = 0x00;

	gatt_db_attribute_read_result(attrib, id, 0, value, 2);
}

static void iotgw_data_ccc_write_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					const uint8_t *value, size_t len,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	server_t *server = (server_t *)(user_data);
	uint8_t ecode = 0;

	if (!value || len != 2) {
		ecode = BT_ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LEN;
		goto done;
	}

	if (offset) {
		ecode = BT_ATT_ERROR_INVALID_OFFSET;
		goto done;
	}

	if (value[0] == 0x00)
		server->iotgw_data_enabled = false;
	else if (value[0] == 0x01) {
		if (server->iotgw_data_enabled) {
			PRLOG("Data Already Enabled\n");
			goto done;
		}

		server->iotgw_data_enabled = true;
	} else
		ecode = 0x80;

	PRLOG("Data Enabled: %s\n",
				server->iotgw_data_enabled ? "true" : "false");

done:
	gatt_db_attribute_write_result(attrib, id, ecode);
}

static void iotgw_data_write_c20_rx_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					const uint8_t *value, size_t len,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	STDLOG(debugFlag_PACKET,"iotgw_data_write_cb called with offset: %d, len: %zu\n", offset, len);
	server_t *server = (server_t *)(user_data);
	uint8_t ecode = 0;

	if (!value) {
		ecode = BT_ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LEN;
		goto done;
	}

	if (offset) {
		ecode = BT_ATT_ERROR_INVALID_OFFSET;
		goto done;
	}

	for(uint8_t i = 0; i < MaxServers; i++) {
		if (g_servers[i] == server) {
			server->lastReceivedBtPacketTime = HAL_GetSeconds();
			server->c20_enabled = true;
			receivedBtC20PacketRx(value, len, server);
			break;
		}
	}

done:
	gatt_db_attribute_write_result(attrib, id, ecode);
}

static void iotgw_data_write_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					const uint8_t *value, size_t len,
					uint8_t opcode, struct bt_att *att,
					void *user_data)
{
	STDLOG(debugFlag_PACKET,"iotgw_data_write_cb called with offset: %d, len: %zu\n", offset, len);
	server_t *server = (server_t *)(user_data);
	uint8_t ecode = 0;

	if (!value) {
		ecode = BT_ATT_ERROR_INVALID_ATTRIBUTE_VALUE_LEN;
		goto done;
	}

	if (offset) {
		ecode = BT_ATT_ERROR_INVALID_OFFSET;
		goto done;
	}

	for(uint8_t i = 0; i < MaxServers; i++) {
		if (g_servers[i] == server) {
			g_servers[i]->lastReceivedBtPacketTime = HAL_GetSeconds();
		}
	}

	receivedBtPacket(value, len);

done:
	gatt_db_attribute_write_result(attrib, id, ecode);
}

static void populate_gap_service(server_t *server)
{
	struct gatt_db_attribute *service, *tmp;
	uint16_t appearance;

	/* Add the GAP service */
	service = gatt_db_add_service(server->db, &uuidDeviceGAP, true, 6);

	/*
	 * Device Name characteristic. Make the value dynamically read and
	 * written via callbacks.
	 */
	bt_uuid_t uuid;
	bt_uuid16_create(&uuid, GATT_CHARAC_DEVICE_NAME);
	gatt_db_service_add_characteristic(service, &uuid,
					BT_ATT_PERM_READ | BT_ATT_PERM_WRITE,
					BT_GATT_CHRC_PROP_READ |
					BT_GATT_CHRC_PROP_EXT_PROP,
					gap_device_name_read_cb,
					NULL,
					server);

	bt_uuid16_create(&uuid, GATT_CHARAC_EXT_PROPER_UUID);
	gatt_db_service_add_descriptor(service, &uuid, BT_ATT_PERM_READ,
					gap_device_name_ext_prop_read_cb,
					NULL, server);

	/*
	 * Appearance characteristic. Reads and writes should obtain the value
	 * from the database.
	 */
	bt_uuid16_create(&uuid, GATT_CHARAC_APPEARANCE);
	tmp = gatt_db_service_add_characteristic(service, &uuid,
							BT_ATT_PERM_READ,
							BT_GATT_CHRC_PROP_READ,
							NULL, NULL, server);

	/*
	 * Write the appearance value to the database, since we're not using a
	 * callback.
	 */
	put_le16(128, &appearance);
	gatt_db_attribute_write(tmp, 0, (uint8_t *) &appearance,
							sizeof(appearance),
							BT_ATT_OP_WRITE_REQ,
							NULL, NULL,
							NULL);

	gatt_db_service_set_active(service, true);
}

static void populate_gatt_service(server_t *server)
{
	struct gatt_db_attribute *service, *svc_chngd;

	/* Add the GATT service */
	service = gatt_db_add_service(server->db, &uuidDeviceGATT, true, 4);

	bt_uuid_t uuid;
	bt_uuid16_create(&uuid, GATT_CHARAC_SERVICE_CHANGED);
	svc_chngd = gatt_db_service_add_characteristic(service, &uuid,
			BT_ATT_PERM_READ,
			BT_GATT_CHRC_PROP_READ | BT_GATT_CHRC_PROP_INDICATE,
			gatt_service_changed_cb,
			NULL, server);
	server->gatt_svc_chngd_handle = gatt_db_attribute_get_handle(svc_chngd);

	bt_uuid16_create(&uuid, GATT_CLIENT_CHARAC_CFG_UUID);
	gatt_db_service_add_descriptor(service, &uuid,
				BT_ATT_PERM_READ | BT_ATT_PERM_WRITE,
				gatt_svc_chngd_ccc_read_cb,
				gatt_svc_chngd_ccc_write_cb, server);

	gatt_db_service_set_active(service, true);
}

#define inomatic_serialno_OtpPosition 0x140

static char inomatic_serialno[20] = {0};
static char *inomatic_name = "inomatic GmbH";

void readSerial() {
	int fd = open("/sys/bus/nvmem/devices/stm32-romem0/nvmem", O_RDONLY);
	if (fd < 0) {
		ERRLOG("Could not open nvmem device for inomatic_serialno\n");
		snprintf(inomatic_serialno, sizeof(inomatic_serialno), "000000a");
		return;
	}
	off_t pos = lseek(fd, inomatic_serialno_OtpPosition, SEEK_SET);
	if (pos != inomatic_serialno_OtpPosition) {
		ERRLOG("Could not seek to inomatic_serialno position\n");
		snprintf(inomatic_serialno, sizeof(inomatic_serialno), "000000b");
		close(fd);
		return;
	}
	uint32_t sn = 0;
	uint32_t serialno;
	ssize_t count = read (fd, &sn, sizeof(serialno));
	if (count == sizeof(serialno)) {
		serialno = sn;
		snprintf(inomatic_serialno, sizeof(inomatic_serialno), "%02d%02d%03d", (serialno >> 24) & 0xff, (serialno >> 16) & 0xff, serialno & 0xffff);
		printf("inomatic_serialno: %s\n", inomatic_serialno);
	} else {
		ERRLOG("Could not read inomatic_serialno\n");
		snprintf(inomatic_serialno, sizeof(inomatic_serialno), "000000c");
	}
	close(fd);
}

void read_userdata_cb(struct gatt_db_attribute *attrib,
					unsigned int id, uint16_t offset,
					uint8_t opcode, struct bt_att *att,
					void *user_data) {

	if (inomatic_serialno[0] == '\0') {
		readSerial();
	}
	
	uint8_t error = 0;
	size_t len = 0;
	const uint8_t *value = NULL;

	PRLOG("GAP Serial Read called\n");

	len = strlen((char *)user_data);

	if (offset > len) {
		error = BT_ATT_ERROR_INVALID_OFFSET;
		goto done;
	}

	len -= offset;
	value = &((uint8_t*)user_data)[offset];

done:
	gatt_db_attribute_read_result(attrib, id, error, value, len);
}

static void populate_iotgw_service(server_t *server)
{
	if (inomatic_serialno[0] == '\0') {
		readSerial();
	}

	struct gatt_db_attribute *serviceDevInfo;
	serviceDevInfo = gatt_db_add_service(server->db, &uuidDeviceInformationService, true, 8);
	server->iotgw_devinfo_handle = gatt_db_attribute_get_handle(serviceDevInfo);

	gatt_db_service_add_characteristic(serviceDevInfo, &uuidSerial, BT_ATT_PERM_READ, BT_GATT_CHRC_PROP_READ, read_userdata_cb, NULL, inomatic_serialno);
	gatt_db_service_add_characteristic(serviceDevInfo, &uuidManufacturerName, BT_ATT_PERM_READ, BT_GATT_CHRC_PROP_READ, read_userdata_cb, NULL, (void*)inomatic_name);

	gatt_db_service_set_active(serviceDevInfo, true);



	struct gatt_db_attribute *serviceData = {0};
	struct gatt_db_attribute *iotgw_data = {0};
	struct gatt_db_attribute *iotgw_data_ccc = {0};
	struct gatt_db_attribute *iotgw_receive_ack = {0};
	struct gatt_db_attribute *iotgw_receive_no_ack = {0};
	struct gatt_db_attribute *iotgw_receive_c20_rx = {0};
	struct gatt_db_attribute *iotgw_receive_c20_tx = {0};

	serviceData = gatt_db_add_service(server->db, &uuidDataService, true, 14);
	if (serviceData == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add serviceData service\n");
		exit_with_rebind("Failed to add serviceData service");
	}
	server->iotgw_dataservice_handle = gatt_db_attribute_get_handle(serviceData);


	bt_uuid_t uuidReceiveC20Tx = {0};
	bt_uuid_t uuidReceiveC20Rx = {0};
	const uint128_t zero_uuid = {0};
	if (bt_string_to_uuid(&uuidReceiveC20Tx, BUILDVAR_GWBT_C20_TX_UUID) < 0 ||
			uuidReceiveC20Tx.type != BT_UUID128 ||
			memcmp(&uuidReceiveC20Tx.value.u128, &zero_uuid, sizeof(zero_uuid)) == 0) {
		ERRLOG("Invalid C20 TX UUID: '%s'\n", BUILDVAR_GWBT_C20_TX_UUID);
		exit_with_rebind("Invalid C20 TX UUID");
	}
	if (bt_string_to_uuid(&uuidReceiveC20Rx, BUILDVAR_GWBT_C20_RX_UUID) < 0 ||
			uuidReceiveC20Rx.type != BT_UUID128 ||
			memcmp(&uuidReceiveC20Rx.value.u128, &zero_uuid,
					sizeof(zero_uuid)) == 0) {
		ERRLOG("Invalid C20 RX UUID: '%s'\n", BUILDVAR_GWBT_C20_RX_UUID);
		exit_with_rebind("Invalid C20 RX UUID");
	}

	iotgw_receive_c20_rx = gatt_db_service_add_characteristic(serviceData, &uuidReceiveC20Rx,
						BT_ATT_PERM_WRITE,
						BT_GATT_CHRC_PROP_WRITE |
						BT_GATT_CHRC_PROP_WRITE_WITHOUT_RESP,
						NULL, iotgw_data_write_c20_rx_cb,
						server);

	if (iotgw_receive_c20_rx == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add iotgw_receive_c20_rx characteristic\n");
		exit_with_rebind("Failed to add iotgw_receive_c20_rx characteristic");
	}

	bt_uuid_t uuid1;
	bt_uuid16_create(&uuid1, GATT_CLIENT_CHARAC_CFG_UUID);

	iotgw_receive_c20_tx = gatt_db_service_add_characteristic(serviceData, &uuidReceiveC20Tx,
						BT_ATT_PERM_NONE,
						BT_GATT_CHRC_PROP_NOTIFY,
						NULL, NULL, NULL);

	if (iotgw_receive_c20_tx == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add iotgw_receive_c20_tx characteristic\n");
		exit_with_rebind("Failed to add iotgw_receive_c20_tx characteristic");
	}
	server->iotgw_data_handle_c20_tx = gatt_db_attribute_get_handle(iotgw_receive_c20_tx);

	iotgw_data_ccc = gatt_db_service_add_descriptor(serviceData, &uuid1,
					BT_ATT_PERM_READ | BT_ATT_PERM_WRITE,
					iotgw_data_ccc_read_cb,
					iotgw_data_ccc_write_cb, server);

	if (iotgw_data_ccc == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add iotgw_data_ccc descriptor\n");
		exit_with_rebind("Failed to add iotgw_data_ccc descriptor");
	}

	iotgw_data = gatt_db_service_add_characteristic(serviceData, &uuidTransmit,
						BT_ATT_PERM_NONE,
						BT_GATT_CHRC_PROP_NOTIFY,
						NULL, NULL, NULL);

	if (iotgw_data == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add iotgw_data characteristic\n");
		exit_with_rebind("Failed to add iotgw_data characteristic");
	}
	server->iotgw_data_handle_aes256 = gatt_db_attribute_get_handle(iotgw_data);

	iotgw_data_ccc = gatt_db_service_add_descriptor(serviceData, &uuid1,
					BT_ATT_PERM_READ | BT_ATT_PERM_WRITE,
					iotgw_data_ccc_read_cb,
					iotgw_data_ccc_write_cb, server);

	if (iotgw_data_ccc == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add iotgw_data_ccc descriptor\n");
		exit_with_rebind("Failed to add iotgw_data_ccc descriptor");
	}

	iotgw_receive_ack = gatt_db_service_add_characteristic(serviceData, &uuidReceiveAck,
						BT_ATT_PERM_WRITE,
						BT_GATT_CHRC_PROP_WRITE,
						NULL, iotgw_data_write_cb,
						server);

	if (iotgw_receive_ack == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add iotgw_receive_ack characteristic\n");
		exit_with_rebind("Failed to add iotgw_receive_ack characteristic");
	}

	iotgw_receive_no_ack = gatt_db_service_add_characteristic(serviceData, &uuidReceiveNoAck,
						BT_ATT_PERM_WRITE,
						BT_GATT_CHRC_PROP_WRITE |
						BT_GATT_CHRC_PROP_WRITE_WITHOUT_RESP,
						NULL, iotgw_data_write_cb,
						server);

	if (iotgw_receive_no_ack == NULL) {
		ERRLOG("!!!!!!!!!! Failed to add iotgw_receive_no_ack characteristic\n");
		exit_with_rebind("Failed to add iotgw_receive_no_ack characteristic");
	}

	gatt_db_service_set_active(serviceData, true);
}

static void populate_db(server_t *server)
{
	populate_gap_service(server);
	populate_gatt_service(server);
	populate_iotgw_service(server);
}

static uint32_t serverid = 1;
static server_t *server_create(int fd, uint16_t mtu)
{
	server_t *server = NULL;

	server = new0(server_t, 1);
	if (server == NULL) {
		ERRLOG("!!!!!!!!!! Failed to allocate memory for server\n");
		goto fail;
	}

	server->serverid = ++serverid;
	server->uiConnectTime = HAL_GetSeconds();

	deviceCount++;
	connectionCount++;
	connectionStat++;
	STDLOG(debugFlag_DETAILED, "Connection count: %d, Connection stat: %d\n", connectionCount, connectionStat);
	STDLOG(debugFlag_CONNECTION, "Creating server with serverid %u, device count: %d\n", server->serverid, deviceCount);

	server->att = bt_att_new(fd, false);
	if (!server->att) {
		ERRLOG("Failed to initialze ATT transport layer\n");
		goto fail;
	}

	if (!bt_att_set_close_on_unref(server->att, true)) {
		ERRLOG("Failed to set up ATT transport layer\n");
		goto fail;
	}

	if (!bt_att_register_disconnect(server->att, att_disconnect_cb, server, NULL)) {
		ERRLOG("Failed to set ATT disconnect handler\n");
		goto fail;
	}

	if (inomatic_serialno[0] == '\0') {
		readSerial();
	}
	snprintf((char *)server->device_name, sizeof(server->device_name), "%s-%s", device_name_format, inomatic_serialno);
	server->name_len = strlen((char *)server->device_name) + 1;

	server->fd = fd;
	server->db = gatt_db_new();
	if (!server->db) {
		ERRLOG("Failed to create GATT database\n");
		goto fail;
	}

	server->gatt = bt_gatt_server_new(server->db, server->att, 512 + 5, 0);
	if (!server->gatt) {
		ERRLOG("Failed to create GATT server\n");
		goto fail;
	}

	if (verbose & 2) {
		bt_att_set_debug(server->att, BT_ATT_DEBUG_VERBOSE,
						att_debug_cb, "att: ", NULL);
	}
	if (verbose & 1) {
		bt_gatt_server_set_debug(server->gatt, gatt_debug_cb,
							"server: ", NULL);
	}

	/* Random seed for generating fake Heart Rate measurements */
	srand(time(NULL));

	/* bt_gatt_server already holds a reference */
	populate_db(server);

	return server;

fail:
	if (server != NULL) {
		if (server->db != NULL) {
			gatt_db_unref(server->db);
		}
		if (server->gatt != NULL) {
			bt_gatt_server_unref(server->gatt);
		}
		if (server->att != NULL) {
			bt_att_unref(server->att);
		}
		free(server);
	}

	exit(-1);
	return NULL;
}

static void server_destroy(server_t *server, uint8_t i)
{
	pthread_mutex_lock(&g_server_lock);
	if (server != NULL) {
		if (server->fd >= 0) {
			close(server->fd);
			server->fd = -1;
		}
		uint32_t uiConnectTime = server->uiConnectTime;
		bt_gatt_server_unref(server->gatt);
		gatt_db_unref(server->db);
		bt_att_unref(server->att);
		free(server);

		if (deviceCount == 0) {
			ERRLOG("Device count went below zero\n");
		} else {
			deviceCount--;
			STDLOG(debugFlag_CONNECTION, "Device count after disconnection: %d\n", deviceCount);
		}
		if (!bLongConnectionRestart && HAL_GetSeconds() - uiConnectTime > 60 * 60) {
			STDLOG(debugFlag_CONNECTION, "Device was connected for more than an hour\n");
			bLongConnectionRestart = true;
		}
		uiLastDisconnect = (uint32_t)HAL_GetSeconds();
	}
	g_servers[i] = NULL;
	pthread_mutex_unlock(&g_server_lock);
}

void servers_destroy()
{
	for(uint8_t i = 0; i < MaxServers; i++) {
		server_destroy(g_servers[i], i);
	}
}

static int sockL2CAP = -1;

static int l2cap_le_att_listen(bdaddr_t *src, int sec,
							uint8_t src_type)
{
	struct sockaddr_l2 srcaddr;
	struct bt_security btsec;

	sockL2CAP = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BTPROTO_L2CAP);
	if (sockL2CAP < 0) {
		ERRLOG("Failed to create L2CAP socket\n");
		return -1;
	}

	/* Set up source address */
	memset(&srcaddr, 0, sizeof(srcaddr));
	srcaddr.l2_family = AF_BLUETOOTH;
	srcaddr.l2_cid = htobs(ATT_CID);
	srcaddr.l2_bdaddr_type = src_type;
	bacpy(&srcaddr.l2_bdaddr, src);

	if (bind(sockL2CAP, (struct sockaddr *) &srcaddr, sizeof(srcaddr)) < 0) {
		ERRLOG("Failed to bind L2CAP socket\n");
		goto fail;
	}

	/* Set the security level */
	memset(&btsec, 0, sizeof(btsec));
	btsec.level = sec;
	if (setsockopt(sockL2CAP, SOL_BLUETOOTH, BT_SECURITY, &btsec,
							sizeof(btsec)) != 0) {
		ERRLOG("Failed to set L2CAP security level\n");
		goto fail;
	}

	fcntl(sockL2CAP, F_SETFL, O_NONBLOCK);

	if (listen(sockL2CAP, 10) < 0) {
		ERRLOG("Listening on socket failed\n");
		goto fail;
	}

	STDLOG(debugFlag_CONNECTION, "Started listening on ATT channel. Waiting for connections\n");
	return 0;

fail:
	close(sockL2CAP);
	return -1;
}

static int l2cap_le_att_accept(bdaddr_t *src, int sec,
							uint8_t src_type)
{
	struct sockaddr_l2 addr;
	socklen_t optlen;
	char ba[18];

	memset(&addr, 0, sizeof(addr));
	optlen = sizeof(addr);
	int sockConn = accept(sockL2CAP, (struct sockaddr *) &addr, &optlen);
	if (sockConn < 0) {
		return -1;
	}

	ba2str(&addr.l2_bdaddr, ba);

	mqttpublish(BUILDVAR_GWBTCONNECT, ba);

	return sockConn;
}

uint64_t getMicroSecs() {
	long            ms;
	uint64_t        s;
	struct timespec spec;
	clock_gettime(CLOCK_MONOTONIC_RAW, &spec);

	s  = spec.tv_sec;
	ms = round(spec.tv_nsec / 1000);
	if (ms > 999999) {
			s++;
			ms = 0;
	}

	return s * 1000000 + ms;
}


void sendBtNotification(const uint8_t *value, size_t length) {
	static uint64_t uiLastSentUs = 0;
	for(uint8_t i = 0; i < MaxServers; i++) {
		pthread_mutex_lock(&g_server_lock);
		if (g_servers[i] != NULL) {
			if (g_servers[i]->iotgw_data_enabled) {

				int64_t diff = getMicroSecs() - uiLastSentUs;
				if (diff > 100 && diff <= 20000) {
					pthread_mutex_unlock(&g_server_lock);
					ERRLOG("!!!!! Delaying for next packet: %lld us !!!\n", diff);
					usleep(diff);
					pthread_mutex_lock(&g_server_lock);
				}

				if (g_servers[i] != NULL) {
					if (g_servers[i]->iotgw_data_enabled) {
						if (!bt_gatt_server_send_notification(g_servers[i]->gatt, g_servers[i]->iotgw_data_handle_aes256, value, length, false)) {
							ERRLOG("Failed to initiate notification\n");
						}
						uiLastSentUs = getMicroSecs();
					}
				}
			}
		}
		pthread_mutex_unlock(&g_server_lock);
	}
}

void sendBtNotificationServerid(const uint8_t *value, size_t length, uint32_t serverid) {
	static uint64_t uiLastSentUs = 0;
	for(uint8_t i = 0; i < MaxServers; i++) {
		pthread_mutex_lock(&g_server_lock);
		if (g_servers[i] != NULL) {
			if (g_servers[i]->serverid == serverid) {
				if (g_servers[i]->iotgw_data_enabled) {
					STDLOG(debugFlag_PACKET, "Sending notification to serverid: %u, fd: %d\n", g_servers[i]->serverid, g_servers[i]->fd);
					int64_t diff = getMicroSecs() - uiLastSentUs;
					if (diff > 100 && diff <= 20000) {
						pthread_mutex_unlock(&g_server_lock);
						ERRLOG("!!!!! Delaying for next packet: %lld us !!!\n", diff);
						usleep(diff);
						pthread_mutex_lock(&g_server_lock);
					}

					if (g_servers[i] != NULL) {
						if (true || g_servers[i]->iotgw_data_enabled) {
							if (!bt_gatt_server_send_notification(g_servers[i]->gatt, g_servers[i]->iotgw_data_handle_c20_tx, value, length, false)) {
								ERRLOG("Failed to initiate notification\n");
							} else {
								STDLOG(debugFlag_PACKET,"Notification sent successfully\n");
								//fflush(stderr);
							}
							uiLastSentUs = getMicroSecs();
						}
					}
				} else {
					ERRLOG("Failed to send notification to serverid: %u, iotgw_data_enabled: %d\n", g_servers[i]->serverid, g_servers[i]->iotgw_data_enabled);
				}
			} else {
				//fprintf(stderr, "Serverid mismatch: expected %u, got %u\n", serverid, g_servers[i]->serverid);
				//fflush(stderr);
			}
		}
		pthread_mutex_unlock(&g_server_lock);
	}
}

char btaddr[19];
void get_bt_mac_addr() {
	bdaddr_t bdaddr;
	if (hci_devba(dev_id, &bdaddr) < 0) {
		sprintf(btaddr, "00:00:00:00:00:02");
	}

	ba2str(&bdaddr, btaddr);
}

int btinit()
{
	dev_id = hci_get_route(NULL);
	if (dev_id < 0) {
		return EXIT_FAILURE;
	}

	dev_sock = hci_open_dev(dev_id);
	if (dev_sock < 0) {
		return EXIT_FAILURE;
	}
	fcntl(dev_sock, F_SETFL, O_NONBLOCK);

	pthread_mutexattr_t mutex_attr;
	pthread_mutexattr_init(&mutex_attr);
	pthread_mutexattr_settype(&mutex_attr, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&g_server_lock, &mutex_attr);

	get_bt_mac_addr();

	// max 31 bytes advertisement packet!!!
	uint8_t raw_adv_data[] = {
			2, 0x01, 0x06,             // Flags: LE General Discoverable Mode, BR/EDR Not Supported
			//9, 0x09, 'I','n','o','I','o','T','G','W', // Complete Local Name
			0x11, 0x06, 0x1B, 0xC5, 0xD5, 0xA5, 0x02, 0x00, 0x3D, 0x95, 0xE5, 0x11, 0x52, 0xC3, 0x01, 0x00, 0x40, 0x6E  //incomplete service list
			//			6E400001-C352-11E5-953D-0002A5D5C51B
	};

	le_set_advertising_data_cp adv_data_cp = {0};
	
	// The length of the actual payload
	adv_data_cp.length = sizeof(raw_adv_data);
	
	// Copy payload into the 31-byte data array inside the struct
	memcpy(adv_data_cp.data, raw_adv_data, sizeof(raw_adv_data));

	// 3. Build the HCI Request to set the data
	struct hci_request rq;
	memset(&rq, 0, sizeof(rq));
	rq.ogf = OGF_LE_CTL;
	rq.ocf = OCF_LE_SET_ADVERTISING_DATA;
	rq.cparam = &adv_data_cp;
	rq.clen = LE_SET_ADVERTISING_DATA_CP_SIZE;
	rq.rparam = NULL;
	rq.rlen = 0;

	// Send the "Set Advertising Data" command
	if (hci_send_req(dev_sock, &rq, 1000) < 0) {
			ERRLOG("Failed to set advertising data\n");
			close(dev_sock);
			return EXIT_FAILURE;
	}

	
	mainloop_init();

	bt_uuid16_create(&uuidDeviceGAP, 0x1800);
	bt_uuid16_create(&uuidDeviceGATT, 0x1801);
	bt_string_to_uuid(&uuidDataService, BUILDVAR_GWBTSERVICEUUID);
	bt_string_to_uuid(&uuidReceiveAck, BUILDVAR_GWBTRECEIVEACKUUID);
	bt_string_to_uuid(&uuidTransmit, BUILDVAR_GWBTTRANSMITUUID);
	bt_string_to_uuid(&uuidReceiveNoAck, BUILDVAR_GWBTRECEIVENOACKUUID);

	bt_uuid16_create(&uuidDeviceInformationService, 0x180A);
	bt_uuid16_create(&uuidSerial, 0x2A25);
	bt_uuid16_create(&uuidManufacturerName, 0x2A29);

	/*struct hci_filter flt;
	hci_filter_clear(&flt);
	hci_filter_set_ptype(HCI_EVENT_PKT, &flt);

	hci_filter_set_event(EVT_LE_META_EVENT, &flt);
	hci_filter_set_event(EVT_DISCONN_COMPLETE, &flt);

	if (setsockopt(dev_sock, SOL_HCI, HCI_FILTER, &flt, sizeof(flt)) < 0) {
		perror("Failed to set HCI filter");
		close(dev_sock);
		return EXIT_FAILURE;
	}*/

	sockL2CAP = -1;

	//servers_destroy();

	fprintf(stderr,"Running GATT server\n");

	return EXIT_SUCCESS;
}

bool bHwaddrSent = false;

int btloop() {
	if (bLongConnectionRestart && deviceCount == 0 && uiLastDisconnect > 0 && HAL_GetSeconds() - uiLastDisconnect > 60) {
		STDLOG(debugFlag_CONNECTION, "Long connection restart triggered\n");
		exit_with_rebind("Long connection restart triggered");
		return EXIT_FAILURE;
	}


	const uint32_t now = HAL_GetSeconds();
	if (now - connectionStatTimestamp > 60) {
		connectionStatTimestamp = now;
		if (connectionStat >= 2) {
			connectionStat -= 2;
			STDLOG(debugFlag_DETAILED, "Connection stat decreased, new value: %d\n", connectionStat);
		} else if (connectionStat >= 1) {
			connectionStat -= 1;
			STDLOG(debugFlag_DETAILED, "Connection stat decreased, new value: %d\n", connectionStat);
		}
		if (connectionStat >= 6) {
			ERRLOG("Connection stat too high: %d\n", connectionStat);
			exit_with_rebind("Connection stat too high");
			return EXIT_FAILURE;
		}
	}
	
	restart_hci_advertising();

	unsigned char buf[HCI_MAX_EVENT_SIZE];
	struct pollfd fds[1];
	fds[0].fd = dev_sock;
	fds[0].events = POLLIN;
	
	int ret = poll(fds, 1, 1);
	if (ret < 0) {
			ERRLOG("!!!!! Poll error\n");
			return EXIT_FAILURE;
	} else if (ret > 0) {
		if (fds[0].revents & POLLIN) {
			STDLOG(debugFlag_DETAILED, "HCI Event received\n");
			ssize_t len = read(dev_sock, buf, sizeof(buf));
			if (len < 0) {
				ERRLOG("Error reading HCI socket\n");
				return EXIT_FAILURE;
			}
	
			// 3. Parse the HCI Event Packet
			// buf[0] is the packet type (HCI_EVENT_PKT)
			// buf[1] is the event code
			// buf[2] is the parameter length
			// buf[3...] is the actual event data
	
			hci_event_hdr *hdr = (hci_event_hdr *)(buf + 1);
			uint8_t *ptr = buf + 1 + HCI_EVENT_HDR_SIZE;
	
			if (hdr->evt == EVT_LE_META_EVENT) {
					evt_le_meta_event *meta = (evt_le_meta_event *)ptr;
					
					if (meta->subevent == EVT_LE_CONN_COMPLETE) {
							evt_le_connection_complete *cc = (evt_le_connection_complete *)(meta->data);
							
							if (cc->status == 0) { // 0 means success
									uint16_t handle = btohs(cc->handle);
									//request_fast_connection(handle);
									//advertisingActual = -1;
									//deviceCount++;
									STDLOG(debugFlag_CONNECTION, "Client Connected! Handle: 0x%04X, device count: %d\n", handle, deviceCount);
									ERRLOG("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!! 1");
							}
					}
			} else if (hdr->evt == EVT_DISCONN_COMPLETE) {
					evt_disconn_complete *dc = (evt_disconn_complete *)ptr;
					
					if (dc->status == 0) {
							STDLOG(debugFlag_CONNECTION, "Client Disconnected! Handle: 0x%04X, Reason: 0x%02X\n", dc->handle, dc->reason);
							ERRLOG("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!! 2");
							//if (deviceCount == 0) {
							//	ERRLOG("Device count went below zero\n");
							//} else {
							//  deviceCount--;
							//	STDLOG(debugFlag_CONNECTION, "Device count after disconnection: %d\n", deviceCount);
							//}
					}
			} else if (hdr->evt == EVT_HARDWARE_ERROR) {
				ERRLOG("!!!!!!!!!! Hardware error occurred\n");
				exit_with_rebind("Hardware error occurred");
			} else {
				ERRLOG("!!!!! Unhandled HCI Event: 0x%02X\n", hdr->evt);
			}
		}
	}

	if (sockL2CAP < 0) {
		bdaddr_t src_addr;
		int dev_id = -1;
		int sec = BT_SECURITY_LOW;
		uint8_t src_type = BDADDR_LE_PUBLIC;

		if (dev_id == -1)
			bacpy(&src_addr, BDADDR_ANY);
		else if (hci_devba(dev_id, &src_addr) < 0) {
			ERRLOG("Adapter not available\n");
			return EXIT_FAILURE;
		}

		int res = l2cap_le_att_listen(&src_addr, sec, src_type);
		if (res != 0) {
			ERRLOG("Failed to listen for L2CAP ATT connection\n");
			return EXIT_FAILURE;
		}
	} else {
		bdaddr_t src_addr;
		int dev_id = -1;
		int sec = BT_SECURITY_LOW;
		uint8_t src_type = BDADDR_LE_PUBLIC;
		uint16_t mtu = 0;

		if (dev_id == -1)
			bacpy(&src_addr, BDADDR_ANY);
		else if (hci_devba(dev_id, &src_addr) < 0) {
			ERRLOG("Adapter not available\n");
			return EXIT_FAILURE;
		}

		int fdL2CAP = l2cap_le_att_accept(&src_addr, sec, src_type);
		if (fdL2CAP >= 0) {

			server_t *server = server_create(fdL2CAP, mtu);
			if (!server) {
				close(fdL2CAP);
				return EXIT_FAILURE;
			}

			pthread_mutex_lock(&g_server_lock);
			for(uint8_t i = 0; i < MaxServers; i++) {
				if (g_servers[i] == NULL) {
					g_servers[i] = server;
					g_servers[i]->lastReceivedBtPacketTime = HAL_GetSeconds();
					break;
				}
			}
			pthread_mutex_unlock(&g_server_lock);

			advertisingActual = 0;
		}
	}

	for(uint8_t i = 0; i < MaxServers; i++) {
		pthread_mutex_lock(&g_server_lock);
		if (g_servers[i] != NULL) {
			if (g_servers[i]->lastReceivedBtPacketTime != 0 && HAL_GetSeconds() - g_servers[i]->lastReceivedBtPacketTime > 10) {
				ERRLOG("No data received for 10 seconds, disconnecting\n");
				mqttpublish(BUILDVAR_GWBTCONNECT, "-");
				server_destroy(g_servers[i], i);
			}
		}
		pthread_mutex_unlock(&g_server_lock);
	}

	if (mainloop_iteration()) {
		return EXIT_FAILURE;
	}

	if (!bHwaddrSent) {
		if (mqttpublish("bluetooth/hwaddr", btaddr) > 0) {
			bHwaddrSent = true;
		}
	}

	return EXIT_SUCCESS;
}

void bt_at_exit() {
	fprintf(stdout,"Destroying servers...\n");
	servers_destroy();
	if (sockL2CAP >= 0) {
		fprintf(stdout,"Closing socket...\n");
		close(sockL2CAP);
		sockL2CAP = -1;
	}
	fflush(stdout);
}

int btquit() {
	fprintf(stdout,"\n\nShutting down...\n");

	mainloop_finish();

	bt_at_exit();

	pthread_mutex_destroy(&g_server_lock);

	return EXIT_SUCCESS;
}
