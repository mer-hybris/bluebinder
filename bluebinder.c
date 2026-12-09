/*
 *
 *  bluebinder is a simple proxy for using android binder based bluetooth
 *  through vhci (based on btproxy from bluez5/tools/btproxy.c).
 *
 *  Contact: <franz.haider@jolla.com>
 *
 *  Copyright (C) 2018-2022  Jolla Ltd.
 *
 *  Based on bluez5/tools/btproxy.c:
 *  Copyright (C) 2011-2012  Intel Corporation
 *  Copyright (C) 2004-2010  Marcel Holtmann <marcel@holtmann.org>
 *
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 *
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#include <bluetooth/hci_lib.h>

#include <linux/rfkill.h>
#include <sys/ioctl.h>

#if USE_SYSTEMD
#include <systemd/sd-daemon.h>
#endif

#include <gbinder.h>

#include <glib-unix.h>

#if __BYTE_ORDER == __LITTLE_ENDIAN
#define cpu_to_le16(val) (val)
#elif __BYTE_ORDER == __BIG_ENDIAN
#define cpu_to_le16(val) bswap_16(val)
#else
#error "unknown byte order"
#endif

// For compatibility with old bluetooth/hci.h
#ifndef HCI_ISO_HDR_SIZE
typedef struct {
    uint16_t handle;
    uint16_t dlen;
} __attribute__ ((packed)) hci_iso_hdr;
#endif

#define HCI_PRIMARY    0x00

#define BINDER_BLUETOOTH_SERVICE_DEVICE "/dev/hwbinder"
#define BINDER_BLUETOOTH_SERVICE_IFACE "android.hardware.bluetooth@1.0::IBluetoothHci"
#define BINDER_BLUETOOTH_SERVICE_IFACE_CALLBACKS "android.hardware.bluetooth@1.0::IBluetoothHciCallbacks"
#define BINDER_BLUETOOTH_SERVICE_SLOT "default"

#define BINDER_BLUETOOTH_AIDL_SERVICE_IFACE "android.hardware.bluetooth.IBluetoothHci"
#define BINDER_BLUETOOTH_AIDL_SERVICE_IFACE_CALLBACKS "android.hardware.bluetooth.IBluetoothHciCallbacks"

// Priority for wait packet processed must be higher than the gio channel (PRIORITY_HOST_READ_PACKETS)
// otherwise we might process a second command
// before the first one was accepted.
// but it must be lower than the binder reply callback since otherwise we might send more packets
// than the remote can handle.
// it is defined in libgbinder as G_PRIORITY_DEFAULT and must stay in sync with this
#define PRIORITY_WAIT_PACKET_PROCESSED (G_PRIORITY_DEFAULT + 1)
// After bluetooth has been enabled we need to process pending packets (vhci -> HAL)
// immediately before anything else for example turning bluetooth on/off can interfere.
// but it still must be lower than the wait packet processed priority.
#define PRIORITY_PROCESS_PACKETS_ONCE (G_PRIORITY_DEFAULT + 2)
#define PRIORITY_HOST_READ_PACKETS (G_PRIORITY_DEFAULT + 3) // HAL -> vhci
#define PRIORITY_CHECK_BT_STATE (G_PRIORITY_DEFAULT + 4)
// This one is to be executed after the setup procedure to potentially turn bluetooth off
// after the setup is complete if it was off before reboot for example.
// Needs to be higher than the rfkill channel otherwise an event from the user
// to turn bluetooth on/off might sneak in before we are done.
#define PRIORITY_CHECK_BT_STATE_DONE (G_PRIORITY_DEFAULT + 5)

// Priority of turning bluetooth on and off, should wait until binder callbacks
// are completely handled.
#define PRIORITY_RFKILL_CHANNEL (G_PRIORITY_DEFAULT + 6)

enum bluetooth_hidl_codes {
    INITIALIZE = GBINDER_FIRST_CALL_TRANSACTION,
    SEND_HCI_COMMAND,
    SEND_ACL_DATA,
    SEND_SCO_DATA,
    CLOSE,
};

enum bluetooth_aidl_codes {
    AIDL_CLOSE = GBINDER_FIRST_CALL_TRANSACTION,
    AIDL_INITIALIZE,
    AIDL_SEND_ACL_DATA,
    AIDL_SEND_HCI_COMMAND,
    AIDL_SEND_ISO_DATA,
    AIDL_SEND_SCO_DATA,
};

enum bluetooth_hidl_callback_codes {
    INITIALIZATION_COMPLETE = GBINDER_FIRST_CALL_TRANSACTION,
    HCI_EVENT_RECEIVED,
    ACL_DATA_RECEIVED,
    SCO_DATA_RECEIVED,
};

enum bluetooth_aidl_callback_codes {
    AIDL_ACL_DATA_RECEIVED = GBINDER_FIRST_CALL_TRANSACTION,
    AIDL_HCI_EVENT_RECEIVED,
    AIDL_INITIALIZATION_COMPLETE,
    AIDL_ISO_DATA_RECEIVED,
    AIDL_SCO_DATA_RECEIVED,
};

enum bluetooth_hidl_status {
    STATUS_SUCCESS,
    STATUS_TRANSPORT_ERROR,
    STATUS_INITIALIZATION_ERROR,
    STATUS_UNKNOWN,
};

enum bluetooth_aidl_status {
    AIDL_STATUS_SUCCESS,
    AIDL_STATUS_ALREADY_INITIALIZED,
    AIDL_STATUS_UNABLE_TO_OPEN_INTERFACE,
    AIDL_STATUS_HARDWARE_INITIALIZATION_ERROR,
    AIDL_STATUS_UNKNOWN,
};

enum binder_rpc_protocol {
    BINDER_RPC_PROTOCOL_HIDL = 0,
    BINDER_RPC_PROTOCOL_AIDL
};

struct bluetooth_hal_protocol {
    const char *service_name;
    const char *service_iface;
    const char *callback_iface;
    const char *service_slot;
    enum binder_rpc_protocol rpc_protocol;

    int tx_initialize;
    int tx_close;
    int tx_send_cmd;
    int tx_send_acl;
    int tx_send_sco;
    int tx_send_iso;

    int rx_init_complete;
    int rx_hci_event;
    int rx_acl_data;
    int rx_sco_data;
    int rx_iso_data;
};

static const struct bluetooth_hal_protocol protocol_hidl = {
    .service_name = BINDER_BLUETOOTH_SERVICE_IFACE,
    .service_iface = BINDER_BLUETOOTH_SERVICE_IFACE,
    .callback_iface = BINDER_BLUETOOTH_SERVICE_IFACE_CALLBACKS,
    .service_slot = BINDER_BLUETOOTH_SERVICE_SLOT,
    .rpc_protocol = BINDER_RPC_PROTOCOL_HIDL,
    .tx_initialize = INITIALIZE,
    .tx_close = CLOSE,
    .tx_send_cmd = SEND_HCI_COMMAND,
    .tx_send_acl = SEND_ACL_DATA,
    .tx_send_sco = SEND_SCO_DATA,
    .tx_send_iso = -1,
    .rx_init_complete = INITIALIZATION_COMPLETE,
    .rx_hci_event = HCI_EVENT_RECEIVED,
    .rx_acl_data = ACL_DATA_RECEIVED,
    .rx_sco_data = SCO_DATA_RECEIVED,
    .rx_iso_data = -1,
};

static const struct bluetooth_hal_protocol protocol_aidl = {
    .service_name = BINDER_BLUETOOTH_AIDL_SERVICE_IFACE,
    .service_iface = BINDER_BLUETOOTH_AIDL_SERVICE_IFACE,
    .callback_iface = BINDER_BLUETOOTH_AIDL_SERVICE_IFACE_CALLBACKS,
    .service_slot = BINDER_BLUETOOTH_SERVICE_SLOT,
    .rpc_protocol = BINDER_RPC_PROTOCOL_AIDL,
    .tx_initialize = AIDL_INITIALIZE,
    .tx_close = AIDL_CLOSE,
    .tx_send_cmd = AIDL_SEND_HCI_COMMAND,
    .tx_send_acl = AIDL_SEND_ACL_DATA,
    .tx_send_sco = AIDL_SEND_SCO_DATA,
    .tx_send_iso = AIDL_SEND_ISO_DATA,
    .rx_init_complete = AIDL_INITIALIZATION_COMPLETE,
    .rx_hci_event = AIDL_HCI_EVENT_RECEIVED,
    .rx_acl_data = AIDL_ACL_DATA_RECEIVED,
    .rx_sco_data = AIDL_SCO_DATA_RECEIVED,
    .rx_iso_data = AIDL_ISO_DATA_RECEIVED,
};

struct pending_packet {
    uint8_t *packet;
    unsigned int size;
};

struct proxy {
    /* Receive commands, ACL and SCO data */
    int host_fd;
    gchar host_buf[4096];
    uint16_t host_len;

    GMainLoop *loop;
    GIOChannel *channel;
    GBinderClient *binder_client;
    int gio_channel_event_id;

    int binder_replies_pending;

    int rfkill_fd;
    GIOChannel *rfkill_channel;
    int rfkill_watch_id;
    int own_hci_index;
    int global_bt_rfkill_index;
    bool bluetooth_powered;
    bool bluetooth_powered_known;

    GBinderLocalObject *local_callbacks_object;
    GBinderRemoteObject *remote;
    GBinderServiceManager *sm;
    const struct bluetooth_hal_protocol *protocol;

    bool bluetooth_hal_initialized;
    gulong config_id;
    bool config_on;
    bool config_requested_on;
    bool initializing;
    bool stopping;

    int death_id;

    GList *pending_packets;

    /* ACL setups whose link-key events are held until Connection Complete
     * has been written to VHCI. Delivering the key earlier makes the kernel
     * abort a connection that is still BT_CONNECT. */
    GHashTable *pending_acls;
};

static
gboolean
process_packets(
    struct proxy *proxy);

static
void
binder_remote_died(
    GBinderRemoteObject* obj,
    void* user_data);

static void configure_bt(struct proxy *proxy, gboolean bluetooth_on);
static void stop_bt(struct proxy *proxy);
static gboolean process_packets_once(gpointer user_data);

static
gboolean
read_rfkill_name(
    int idx,
    char *name,
    size_t size)
{
    char path[64];
    FILE *file;

    if (idx < 0 || !name || size < 2) {
        return FALSE;
    }

    snprintf(path, sizeof(path), "/sys/class/rfkill/rfkill%d/name", idx);
    file = fopen(path, "r");
    if (!file || !fgets(name, size, file)) {
        if (file) {
            fclose(file);
        }
        return FALSE;
    }
    fclose(file);

    name[strcspn(name, "\n")] = '\0';

    return TRUE;
}

static
gboolean
is_global_bt_rfkill_index(
    struct proxy *proxy,
    int idx)
{
    char name[32];

    if (!proxy || idx < 0) {
        return FALSE;
    }

    if (proxy->global_bt_rfkill_index >= 0) {
        return proxy->global_bt_rfkill_index == idx;
    }

    if (!read_rfkill_name(idx, name, sizeof(name))
            || strcmp(name, "bluetooth")) {
        return FALSE;
    }

    proxy->global_bt_rfkill_index = idx;
    return TRUE;
}

void
handle_binder_reply(
    GBinderClient* client,
    GBinderRemoteReply* reply,
    int status,
    void* user_data)
{
    struct proxy *proxy = user_data;

    proxy->binder_replies_pending--;

    if (status != GBINDER_STATUS_OK || !reply) {
        fprintf(stderr, "%s: binder transaction has failed: status = %d reply = %p\n", __func__, status, reply);
        stop_bt(proxy);
    }
}

gboolean
waiting_for_binder_reply(
    gpointer user_data
)
{
    struct proxy *proxy = user_data;
    return proxy->binder_replies_pending > 0;
}

static
void
host_write_packet(
    struct proxy *proxy,
    void *buf,
    uint16_t len)
{
    GBinderLocalRequest *local_request = NULL;
    GBinderWriter writer;
    uint8_t packet_type = ((uint8_t*)buf)[0];
    int tx_code = -1;

    local_request = gbinder_client_new_request(proxy->binder_client);
    if (!local_request) {
        fprintf(stderr, "Failed to allocate local gbinder request\n");
        stop_bt(proxy);
        return;
    }

    gbinder_local_request_init_writer(local_request, &writer);

    // data, without the package type.
    if (proxy->protocol->rpc_protocol == BINDER_RPC_PROTOCOL_AIDL) {
        gbinder_writer_append_byte_array(&writer, (void*)((char*)buf + 1), len - 1);
    } else {
        gbinder_writer_append_hidl_vec(&writer, (void*)((char*)buf + 1), len - 1, sizeof(uint8_t));
    }

    proxy->binder_replies_pending++;
    g_idle_add_full(PRIORITY_WAIT_PACKET_PROCESSED, waiting_for_binder_reply, proxy, NULL);

    if (packet_type == HCI_COMMAND_PKT) {
        tx_code = proxy->protocol->tx_send_cmd;
    } else if (packet_type == HCI_ACLDATA_PKT) {
        tx_code = proxy->protocol->tx_send_acl;
    } else if (packet_type == HCI_SCODATA_PKT) {
        tx_code = proxy->protocol->tx_send_sco;
    } else if (packet_type == HCI_ISODATA_PKT) {
        tx_code = proxy->protocol->tx_send_iso;
    } else {
        fprintf(stderr, "Received incorrect packet type from HCI client.\n");
        stop_bt(proxy);
    }

    if (tx_code != -1) {
        gbinder_client_transact(proxy->binder_client, tx_code, 0, local_request, handle_binder_reply, NULL, proxy);
    }

    gbinder_local_request_unref(local_request);
}

static
void
dev_write_packet(
    struct proxy *proxy,
    void *buf,
    uint16_t len)
{
    while (len > 0) {
        gsize written;
        GError *error = NULL;

        GIOStatus status = g_io_channel_write_chars(
            proxy->channel,
            buf,
            len,
            &written,
            &error);

        if (status == G_IO_STATUS_ERROR) {
            fprintf(stderr, "Writing packet from HAL to vhci device failed: %s\n", error->message);
            // do not quit here, since this might happen if the user switches off
            // bt but the hw still wants to send a final event.
            return;
        }

        buf += written;
        len -= written;
    }
}

static
void
clear_pending_acls(
    struct proxy *proxy)
{
    g_clear_pointer(&proxy->pending_acls, g_hash_table_unref);
}

/* Returns true if the packet was deferred or forwarded with its held keys. */
static
bool
filter_acl_packet(
    struct proxy *proxy,
    uint8_t *packet,
    uint16_t len)
{
    const uint8_t *addr, *params;
    uint8_t event = 0;
    GBytes *address;
    GPtrArray *keys;
    bool handled = false;

    if (len >= 4 && packet[0] == HCI_COMMAND_PKT) {
        if ((packet[1] | (packet[2] << 8)) != cmd_opcode_pack(OGF_LINK_CTL, OCF_CREATE_CONN) ||
            packet[3] < CREATE_CONN_CP_SIZE || len < 4 + packet[3])
            return false;
        addr = packet + 4;
    } else if (len >= 3 && packet[0] == HCI_EVENT_PKT && len >= 3 + packet[2]) {
        event = packet[1];
        params = packet + 3;
        switch (event) {
        case EVT_CONN_REQUEST:
            if (packet[2] < EVT_CONN_REQUEST_SIZE || params[9] != ACL_LINK)
                return false;
            addr = params;
            break;
        case EVT_LINK_KEY_NOTIFY:
            if (packet[2] < EVT_LINK_KEY_NOTIFY_SIZE)
                return false;
            addr = params;
            break;
        case EVT_CONN_COMPLETE:
            if (packet[2] < EVT_CONN_COMPLETE_SIZE || params[9] != ACL_LINK)
                return false;
            addr = params + 3;
            break;
        case EVT_CMD_COMPLETE:
            if (packet[2] >= EVT_CMD_COMPLETE_SIZE + 1 &&
                (params[1] | (params[2] << 8)) == cmd_opcode_pack(OGF_HOST_CTL, OCF_RESET) &&
                !params[3])
                clear_pending_acls(proxy);
            return false;
        default:
            return false;
        }
    } else {
        return false;
    }

    address = g_bytes_new(addr, sizeof(bdaddr_t));
    keys = proxy->pending_acls ? g_hash_table_lookup(proxy->pending_acls, address) : NULL;
    if (!event || event == EVT_CONN_REQUEST) {
        if (!proxy->pending_acls)
            proxy->pending_acls = g_hash_table_new_full(g_bytes_hash, g_bytes_equal,
                (GDestroyNotify) g_bytes_unref, (GDestroyNotify) g_ptr_array_unref);
        if (!keys)
            g_hash_table_insert(proxy->pending_acls, g_bytes_ref(address),
                g_ptr_array_new_with_free_func((GDestroyNotify) g_bytes_unref));
    } else if (keys) {
        if (event == EVT_LINK_KEY_NOTIFY) {
            g_ptr_array_add(keys, g_bytes_new(packet, len));
        } else {
            /* Cancel is only a request. Keep keys until Connection Complete
             * confirms success or failure, including when cancellation races. */
            dev_write_packet(proxy, packet, len);
            if (!params[0]) {
                guint i;

                for (i = 0; i < keys->len; i++) {
                    gsize size;
                    const void *key = g_bytes_get_data(g_ptr_array_index(keys, i), &size);

                    dev_write_packet(proxy, (void *) key, size);
                }
            }
            g_hash_table_remove(proxy->pending_acls, address);
        }
        handled = true;
    }
    g_bytes_unref(address);
    return handled;
}

static void
config_reply(GBinderClient *client, GBinderRemoteReply *reply,
             int status, void *user_data)
{
    struct proxy *proxy = user_data;

    proxy->config_id = 0;
    if (status != GBINDER_STATUS_OK || !reply) {
        fprintf(stderr, "ERROR: %s reply: %p, %d\n",
                proxy->config_on ? "init" : "close", reply, status);
        proxy->bluetooth_hal_initialized = FALSE;
        proxy->initializing = FALSE;
        proxy->stopping = TRUE;
        // A transaction failure is not a death notification. Do not recurse
        // through reconnect/close if the still-registered HAL rejects calls.
        g_main_loop_quit(proxy->loop);
    } else if (proxy->config_on != proxy->config_requested_on) {
        configure_bt(proxy, proxy->config_requested_on);
    } else if (proxy->stopping) {
        g_main_loop_quit(proxy->loop);
    } else if (proxy->bluetooth_hal_initialized) {
        g_idle_add_full(PRIORITY_PROCESS_PACKETS_ONCE, process_packets_once, proxy, NULL);
    }
}

static void
configure_bt(struct proxy *proxy, gboolean bluetooth_on)
{
    GBinderLocalRequest *request = NULL;

    if (proxy->stopping)
        bluetooth_on = FALSE;
    proxy->config_requested_on = bluetooth_on;
    // Serialise HAL calls and coalesce repeated requests while initialising.
    if (proxy->config_id || (bluetooth_on && proxy->initializing))
        return;

    clear_pending_acls(proxy);
    proxy->bluetooth_hal_initialized = FALSE;
    proxy->config_on = bluetooth_on;
    proxy->initializing = bluetooth_on;
    fprintf(stderr, "Turning bluetooth %s\n", bluetooth_on ? "on" : "off");

    if (bluetooth_on) {
        request = gbinder_client_new_request(proxy->binder_client);
        if (!request) {
            config_reply(proxy->binder_client, NULL, GBINDER_STATUS_FAILED, proxy);
            return;
        }
        gbinder_local_request_append_local_object(request, proxy->local_callbacks_object);
    }
    proxy->config_id = gbinder_client_transact(proxy->binder_client,
        bluetooth_on ? proxy->protocol->tx_initialize : proxy->protocol->tx_close,
        0, request, config_reply, NULL, proxy);
    gbinder_local_request_unref(request);
    if (!proxy->config_id)
        config_reply(proxy->binder_client, NULL, GBINDER_STATUS_FAILED, proxy);
}

static void
stop_bt(struct proxy *proxy)
{
    if (!proxy->stopping) {
        proxy->stopping = TRUE;
        if (proxy->config_id || proxy->config_on || proxy->bluetooth_hal_initialized)
            configure_bt(proxy, FALSE);
        else
            g_main_loop_quit(proxy->loop);
    }
}

static
gboolean
host_read_callback(
    GIOChannel *channel,
    GIOCondition io_conditions,
    gpointer user_data)
{
    struct proxy *proxy = user_data;
    GError *error = NULL;
    gsize len;

    if (io_conditions & (G_IO_ERR | G_IO_NVAL)) {
        fprintf(stderr, "Error from host descriptor\n");
        stop_bt(proxy);
        proxy->gio_channel_event_id = 0;
        return G_SOURCE_REMOVE;
    }

    if (io_conditions & (G_IO_HUP)) {
        fprintf(stderr, "Remote hangup of host descriptor\n");
        stop_bt(proxy);
        proxy->gio_channel_event_id = 0;
        return G_SOURCE_REMOVE;
    }

    GIOStatus status = g_io_channel_read_chars(
        proxy->channel,
        proxy->host_buf + proxy->host_len,
        sizeof(proxy->host_buf) - proxy->host_len, &len,
        &error);

    if (status == G_IO_STATUS_AGAIN) {
        return G_SOURCE_CONTINUE;
    }

    if (status == G_IO_STATUS_ERROR) {
        fprintf(stderr, "Read from host descriptor failed: %s\n", error->message);
        stop_bt(proxy);
        proxy->gio_channel_event_id = 0;
        return G_SOURCE_REMOVE;
    }

    proxy->host_len += len;

    if (!proxy->bluetooth_hal_initialized || proxy->config_id ||
        !proxy->config_requested_on || proxy->stopping) {
        fprintf(stderr, "delaying writing host command to controller until bt is up\n");
        return G_SOURCE_CONTINUE;
    }

    return process_packets(proxy);
}

static
gboolean
process_packets(
    struct proxy *proxy)
{
    hci_command_hdr *cmd_hdr;
    hci_acl_hdr *acl_hdr;
    hci_sco_hdr *sco_hdr;
    hci_iso_hdr *iso_hdr;
    uint16_t pktlen;

    if (!proxy->bluetooth_hal_initialized || proxy->config_id ||
        !proxy->config_requested_on || proxy->stopping)
        return G_SOURCE_CONTINUE;

process_packet:
    if (proxy->host_len < 1) {
        return G_SOURCE_CONTINUE;
    }

    switch ((guint8)proxy->host_buf[0]) {
        case HCI_COMMAND_PKT:
            if (proxy->host_len < 1 + sizeof(*cmd_hdr))
                return G_SOURCE_CONTINUE;

            cmd_hdr = (void *) (proxy->host_buf + 1);
            pktlen = 1 + sizeof(*cmd_hdr) + cmd_hdr->plen;
            break;
        case HCI_ACLDATA_PKT:
            if (proxy->host_len < 1 + sizeof(*acl_hdr))
                return G_SOURCE_CONTINUE;

            acl_hdr = (void *) (proxy->host_buf + 1);
            pktlen = 1 + sizeof(*acl_hdr) + cpu_to_le16(acl_hdr->dlen);
            break;
        case HCI_SCODATA_PKT:
            if (proxy->host_len < 1 + sizeof(*sco_hdr))
                return G_SOURCE_CONTINUE;

            sco_hdr = (void *) (proxy->host_buf + 1);
            pktlen = 1 + sizeof(*sco_hdr) + sco_hdr->dlen;
            break;
        case HCI_ISODATA_PKT:
            if (proxy->host_len < 1 + sizeof(*iso_hdr))
                return G_SOURCE_CONTINUE;

            iso_hdr = (void *) (proxy->host_buf + 1);
            pktlen = 1 + sizeof(*iso_hdr) + iso_hdr->dlen;
            break;
        case 0xff:
            /* Notification packet from /dev/vhci - ignore */
            memmove(proxy->host_buf, proxy->host_buf + 4,
                proxy->host_len - 4);
            proxy->host_len -= 4;
            goto process_packet;
        default:
            fprintf(stderr, "Received unknown host packet type 0x%02x\n",
                proxy->host_buf[0]);
            stop_bt(proxy);
            proxy->gio_channel_event_id = 0;
            return G_SOURCE_REMOVE;
    }

    if (proxy->host_len < pktlen) {
        return G_SOURCE_CONTINUE;
    }

    filter_acl_packet(proxy, (uint8_t *) proxy->host_buf, pktlen);
    host_write_packet(proxy, proxy->host_buf, pktlen);

    if (proxy->host_len > pktlen) {
        memmove(proxy->host_buf, proxy->host_buf + pktlen,
            proxy->host_len - pktlen);
        proxy->host_len -= pktlen;
        goto process_packet;
    }

    proxy->host_len = 0;

    return G_SOURCE_CONTINUE;
}

static
bool
setup_watch(
    struct proxy *proxy)
{
    proxy->channel = g_io_channel_unix_new(proxy->host_fd);

    g_io_channel_set_encoding(proxy->channel, NULL, NULL);
    g_io_channel_set_buffered(proxy->channel, FALSE);

    proxy->gio_channel_event_id = g_io_add_watch_full(
        proxy->channel,
        PRIORITY_HOST_READ_PACKETS, // see host_write_packet
        G_IO_IN | G_IO_NVAL | G_IO_HUP | G_IO_ERR,
        host_read_callback,
        proxy,
        NULL);

    return TRUE;
}

static
int
open_vhci(
    uint8_t type)
{
    uint8_t create_req[2] = { 0xff, type };
    ssize_t written;
    int fd;

    fd = open("/dev/vhci", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "Failed to open /dev/vhci device");
        return -1;
    }

    written = write(fd, create_req, sizeof(create_req));
    if (written < 0) {
        fprintf(stderr, "Failed to set device type");
        close(fd);
        return -1;
    }

    return fd;
}

static
gboolean
signal_callback(
    void *user_data)
{
    struct proxy *proxy = user_data;

    fprintf(stderr, "Received signal, quitting\n");
    stop_bt(proxy);

    return G_SOURCE_CONTINUE;
}

static
void
binder_remote_died(
    GBinderRemoteObject* obj,
    void* user_data)
{
    struct proxy *proxy = user_data;
    char *fqname = NULL;
    int status;

    if (proxy->config_id) {
        gbinder_client_cancel(proxy->binder_client, proxy->config_id);
        proxy->config_id = 0;
    }
    proxy->bluetooth_hal_initialized = FALSE;
    proxy->initializing = FALSE;
    proxy->config_on = FALSE;
    if (proxy->stopping) {
        g_main_loop_quit(proxy->loop);
        return;
    }

    fprintf(stderr, "Remote has died, trying to reconnect...\n");
    clear_pending_acls(proxy);

    gbinder_client_unref(proxy->binder_client);
    proxy->binder_client = NULL;

    gbinder_remote_object_remove_handler(proxy->remote, proxy->death_id);
    gbinder_remote_object_unref(proxy->remote);

    fqname = g_strdup_printf("%s/%s", proxy->protocol->service_name, proxy->protocol->service_slot);

    int retries = 0;
    while (retries < 10) {
        proxy->remote = gbinder_remote_object_ref
            (gbinder_servicemanager_get_service_sync(proxy->sm, fqname, &status));

        if (proxy->remote) {
            proxy->death_id = gbinder_remote_object_add_death_handler
                    (proxy->remote, binder_remote_died, proxy);
            break;
        }

        sleep(1);
        retries++;
    }

    g_free(fqname);

    if (!proxy->remote) goto failed;

    proxy->binder_client = gbinder_client_new(proxy->remote, proxy->protocol->service_iface);

    configure_bt(proxy, FALSE);

    return;

failed:
    stop_bt(proxy);
}

static
gboolean
setup_vhci(
    struct proxy* proxy)
{
    bool ret = FALSE;
    GList *previous_devices = NULL;
    int rfkill_fd = -1;

    rfkill_fd = open("/dev/rfkill", O_RDONLY);
    proxy->own_hci_index = -1;

    if (rfkill_fd < 0) {
        fprintf(stderr, "Failed to open /dev/rfkill %d: %s\n", errno, strerror(errno));
        goto exit;
    }

    fcntl(rfkill_fd, F_SETFL, O_NONBLOCK);

    for (;;) {
        struct rfkill_event event;
        int len;

        if ((len = read(rfkill_fd, &event, sizeof(event))) < 0) {
            if (errno == EAGAIN) {
                break;
            } else {
                fprintf(stderr, "Reading from rfkill failed\n");
                goto exit;
            }
        }

        if (event.type == RFKILL_TYPE_BLUETOOTH) {
            previous_devices = g_list_append(previous_devices, GINT_TO_POINTER(event.idx));
        }
    }

    close(rfkill_fd);
    rfkill_fd = -1;

    proxy->host_fd = open_vhci(HCI_PRIMARY);
    if (proxy->host_fd < 0) {
        fprintf(stderr, "Unable to open virtual device\n");
        goto exit;
    }

    if (!setup_watch(proxy)) {
        fprintf(stderr, "Unable to setup watch\n");
        goto exit;
    }

    rfkill_fd = open("/dev/rfkill", O_RDONLY);

    if (rfkill_fd < 0) {
        fprintf(stderr, "Failed to open /dev/rfkill %d: %s\n", errno, strerror(errno));
        goto exit;
    }

    fcntl(rfkill_fd, F_SETFL, O_NONBLOCK);

    for (;;) {
        struct rfkill_event event;
        int len;

        if ((len = read(rfkill_fd, &event, sizeof(event))) < 0) {
            if (errno == EAGAIN) {
                break;
            } else {
                fprintf(stderr, "Reading from rfkill failed\n");
                goto exit;
            }
        }

        if (event.type == RFKILL_TYPE_BLUETOOTH && !g_list_find(previous_devices, GINT_TO_POINTER(event.idx))) {
            if (proxy->own_hci_index == -1) {
                proxy->own_hci_index = event.idx;
            } else {
                fprintf(stderr, "Found multiple new hci devices, couldn't determine own hci index for rfkill handling.\n");
                goto exit;
            }
        }
    }

    if (proxy->own_hci_index >= 0) {
        fprintf(stderr, "Own hci index: %d\n", proxy->own_hci_index);
        ret = TRUE;
    } else {
        fprintf(stderr, "Could not find own hci index\n");
    }

exit:
    g_list_free(previous_devices);
    if (rfkill_fd >= 0) close(rfkill_fd);
    return ret;
}

gboolean
turn_on_bt_after_startup(
    gpointer user_data)
{
    struct proxy *proxy = user_data;
    proxy->bluetooth_powered_known = TRUE;
    proxy->bluetooth_powered = TRUE;
    configure_bt(proxy, TRUE);
    return G_SOURCE_REMOVE;
}

static gboolean
check_bt_state(
    gpointer user_data)
{
    struct proxy *proxy = user_data;
    char hciname[PATH_MAX];
    int hci_index = -1;
    int sk = -1;
    struct hci_dev_info di;

    if (proxy->stopping)
        return G_SOURCE_REMOVE;

    if (!read_rfkill_name(proxy->own_hci_index, hciname, sizeof(hciname))) {
        fprintf(stderr, "Couldn't read rfkill name for idx %d!\n", proxy->own_hci_index);
        stop_bt(proxy);
        return G_SOURCE_REMOVE;
    }

    sscanf(hciname, "hci%d", &hci_index);
    if (hci_index < 0) {
        fprintf(stderr, "Couldn't get hci index %s!\n", hciname);
        stop_bt(proxy);
        return G_SOURCE_REMOVE;
    }

    sk = socket(PF_BLUETOOTH, SOCK_RAW | SOCK_CLOEXEC, BTPROTO_HCI);
    if (sk < 0) {
        fprintf(stderr, "Couldn't open bt socket %s!\n", strerror(errno));
        stop_bt(proxy);
        return G_SOURCE_REMOVE;
    }

    di.dev_id = hci_index;

    if (ioctl(sk, HCIGETDEVINFO, (void *) &di) < 0) {
        fprintf(stderr, "Couldn't get hci dev info!\n");
        stop_bt(proxy);
        return G_SOURCE_REMOVE;
    }
    close(sk);


    bdaddr_t zero_bdaddr;
    memset(&zero_bdaddr, 0, sizeof(bdaddr_t));

    if ((hci_test_bit(HCI_UP, &di.flags) && !hci_test_bit(HCI_INIT, &di.flags))
        || (!hci_test_bit(HCI_RUNNING, &di.flags) && (memcmp(&zero_bdaddr, &di.bdaddr, sizeof(bdaddr_t)) != 0))) {
        fprintf(stderr, "Successfully initialized vhci bluetooth\n");
#if USE_SYSTEMD
        sd_notify(0, "READY=1");
#endif
        return G_SOURCE_REMOVE;
    }

    return G_SOURCE_CONTINUE;
}

static
gboolean
process_packets_once(
    gpointer user_data)
{
    struct proxy *proxy = user_data;
    process_packets(proxy);
    return G_SOURCE_REMOVE;
}

static
GBinderLocalReply*
bluebinder_callbacks_transact(
    GBinderLocalObject* obj,
    GBinderRemoteRequest* req,
    guint code,
    guint flags,
    int* status,
    void* user_data)
{
    static unsigned long long local_features_mask = 0;
    static unsigned long long local_ext_features_page_2_mask = 0;
    static int env_gotten = 0;
    struct proxy *proxy = user_data;
    const char* iface = gbinder_remote_request_interface(req);

    if (!env_gotten) {
        const char *value = getenv("BLUEBINDER_LOCAL_FEATURES_MASK");
        if (value)
            local_features_mask = strtoull(value, 0, 16);
        fprintf(stderr, "Got BLUEBINDER_LOCAL_FEATURES_MASK 0x%llx\n", local_features_mask);
        const char *ext_value = getenv("BLUEBINDER_LOCAL_EXT_FEATURES_PAGE_2_MASK");
        if (ext_value)
            local_ext_features_page_2_mask = strtoull(ext_value, 0, 16);
        fprintf(stderr, "Got BLUEBINDER_LOCAL_EXT_FEATURES_PAGE_2_MASK 0x%llx\n", local_ext_features_page_2_mask);
        env_gotten = 1;
    }

    if (flags & GBINDER_TX_FLAG_ONEWAY) {
        fprintf(stderr, "Expected non-oneway transaction\n");
        return NULL;
    }

    if (!g_strcmp0(iface, proxy->protocol->callback_iface)) {

        gboolean is_init_complete = (code == proxy->protocol->rx_init_complete);
        gboolean is_data_received = (code == proxy->protocol->rx_hci_event ||
                                     code == proxy->protocol->rx_acl_data ||
                                     code == proxy->protocol->rx_sco_data ||
                                     (proxy->protocol->rx_iso_data != -1 && code == proxy->protocol->rx_iso_data));

        if (is_init_complete) {
            int result = 0;
            bool is_success = TRUE;

            gbinder_remote_request_read_int32(req, &result);

            if (proxy->protocol->rpc_protocol == BINDER_RPC_PROTOCOL_AIDL && result > AIDL_STATUS_ALREADY_INITIALIZED) {
                is_success = FALSE;
            } else if (proxy->protocol->rpc_protocol == BINDER_RPC_PROTOCOL_HIDL && result != STATUS_SUCCESS) {
                is_success = FALSE;
            }

            proxy->initializing = FALSE;
            if (!is_success) {
                proxy->bluetooth_hal_initialized = FALSE;
                fprintf(stderr, "Bluetooth binder service failed\n");
                /* we need to tell BT service that we properly handled Status::INITIALIZATION_ERROR */
            } else if (proxy->config_on && !proxy->stopping) {
                proxy->bluetooth_hal_initialized = TRUE;
                fprintf(stderr, "Bluetooth binder initialized successfully\n");
                if (!proxy->config_id)
                    g_idle_add_full(PRIORITY_PROCESS_PACKETS_ONCE, process_packets_once, proxy, NULL);
            }

            *status = GBINDER_STATUS_OK;
            return gbinder_local_reply_append_int32(gbinder_local_object_new_reply(obj), 0);
        } else if (is_data_received) {
            gsize count, elemsize;
            GBinderReader reader;
            const uint8_t *vec;
            uint8_t *packet;

            gbinder_remote_request_init_reader(req, &reader);

            if (proxy->protocol->rpc_protocol == BINDER_RPC_PROTOCOL_AIDL) {
                vec = gbinder_reader_read_byte_array(&reader, &count);
                if (!vec) {
                    fprintf(stderr, "Failed to read byte array from AIDL transaction\n");
                    stop_bt(proxy);
                    *status = GBINDER_STATUS_FAILED;
                    return NULL;
                }
            } else {
                vec = gbinder_reader_read_hidl_vec(&reader, &count, &elemsize);
                if (elemsize != 1) {
                    fprintf(stderr, "Received unexpected array element size, expected sizeof(uint8_t)\n");
                    stop_bt(proxy);
                    *status = GBINDER_STATUS_FAILED;
                    return NULL;
                }
            }

            // first byte will be the type
            packet = malloc(count + 1);
            memcpy(packet + 1, vec, count);

            if (code == proxy->protocol->rx_hci_event) {
                packet[0] = HCI_EVENT_PKT;
            } else if (code == proxy->protocol->rx_acl_data) {
                packet[0] = HCI_ACLDATA_PKT;
            } else if (code == proxy->protocol->rx_sco_data) {
                packet[0] = HCI_SCODATA_PKT;
            } else if (code == proxy->protocol->rx_iso_data) {
                packet[0] = HCI_ISODATA_PKT;
            } else {
                /* unknown? */
                packet[0] = 0xFF;
            }

            if (local_features_mask) {
                // Command complete
                if (packet[0] == HCI_EVENT_PKT && count >= 14 && packet[1] == 0x0e) {
                    // HCI_Read_Local_Supported_Features
                    if (((packet[5] << 8) | packet[4]) == 0x1003) {
                        for (int l = 0; l < 8; l++) {
                            uint8_t data_in = packet[7+l];
                            uint8_t mask = local_features_mask >> (7 - l) * 8;
                            uint8_t data_out = data_in & ~mask;
                            packet[7+l] = data_out;
                        }
                    }
                }
            }
            if (local_ext_features_page_2_mask) {
                // Command complete
                if (packet[0] == HCI_EVENT_PKT && count >= 16 && packet[1] == 0x0e) {
                    // HCI_Read_Local_Extended_Features page 2
                    if (((packet[5] << 8) | packet[4]) == 0x1004 && packet[7] == 0x02) {
                        for (int l = 0; l < 8; l++) {
                            uint8_t data_in = packet[9+l];
                            uint8_t mask = local_ext_features_page_2_mask >> (7 - l) * 8;
                            uint8_t data_out = data_in & ~mask;
                            packet[9+l] = data_out;
                        }
                    }
                }
            }

            if (!filter_acl_packet(proxy, packet, count + 1))
                dev_write_packet(proxy, packet, count + 1);

            free(packet);

            *status = GBINDER_STATUS_OK;
            return gbinder_local_reply_append_int32(gbinder_local_object_new_reply(obj), 0);
        } else {
            fprintf(stderr, "Unknown binder transaction.\n");
            stop_bt(proxy);
            *status = GBINDER_STATUS_FAILED;
            return NULL;
        }
    } else {
        fprintf(stderr, "Unknown binder interface.\n");
        stop_bt(proxy);
        *status = GBINDER_STATUS_FAILED;
        return NULL;
    }
}

static
gboolean
rfkill_callback(
    GIOChannel *channel,
    GIOCondition condition,
    gpointer user_data)
{
    struct proxy *proxy = (struct proxy*)user_data;
    bool configured_power_event = false;

    if (condition & (G_IO_NVAL | G_IO_HUP | G_IO_ERR)) {
        proxy->rfkill_watch_id = 0;
        return G_SOURCE_REMOVE;
    }

    if (condition & G_IO_IN) {
        GIOStatus status;
        struct rfkill_event event;
        gsize read;

        status = g_io_channel_read_chars(channel,
                                          (char *) &event,
                                          sizeof(event),
                                          &read,
                                          NULL);

        while (status == G_IO_STATUS_NORMAL && read == sizeof(event)) {
            if (event.type == RFKILL_TYPE_BLUETOOTH) {
                gboolean bluetooth_on = !(event.soft || event.hard);
                if (is_global_bt_rfkill_index(proxy, event.idx)) {
                    /*
                     * The global "bluetooth" rfkill is the requested host power
                     * state, so mirror changes to binder. An on event also
                     * retries HAL initialization if binder is still not ready.
                     */
                    gboolean power_changed =
                        !proxy->bluetooth_powered_known ||
                        proxy->bluetooth_powered != bluetooth_on;
                    gboolean retry_init =
                        bluetooth_on &&
                        !configured_power_event &&
                        !proxy->bluetooth_hal_initialized;

                    if (power_changed || retry_init) {
                        proxy->bluetooth_powered_known = TRUE;
                        proxy->bluetooth_powered = bluetooth_on;
                        configure_bt(proxy, bluetooth_on);
                        configured_power_event = true;
                    }
                } else {
                    /*
                     * Per-controller unblocked events are recovery hints: if
                     * binder should already be powered but HAL init has not
                     * completed, retry once for this rfkill batch.
                     */
                    if (bluetooth_on &&
                        !configured_power_event &&
                        !proxy->bluetooth_hal_initialized &&
                        (!proxy->bluetooth_powered_known ||
                            proxy->bluetooth_powered)) {
                        configure_bt(proxy, TRUE);
                        configured_power_event = true;
                    }
                }
            }

            status = g_io_channel_read_chars(channel,
                                              (char *) &event,
                                              sizeof(event),
                                              &read,
                                              NULL);
        }
    } else {
        fprintf(stderr, "No data received in rfkill_callback!\n");
        proxy->rfkill_watch_id = 0;
        return G_SOURCE_REMOVE;
    }

    return G_SOURCE_CONTINUE;
}

void stop_watch(struct proxy *proxy) {
    g_io_channel_shutdown(proxy->channel, TRUE, NULL);
    g_io_channel_unref(proxy->channel);
    proxy->channel = NULL;
}

int main(int argc, char *argv[])
{
    char *fqname = NULL;
    struct proxy proxy;
    int status = 0;
    int err = 0;

    guint sigtrm = 0;
    guint sigint = 0;

    memset(&proxy, 0, sizeof(struct proxy));
    proxy.own_hci_index = -1;
    proxy.global_bt_rfkill_index = -1;

    proxy.sm = gbinder_servicemanager_new(GBINDER_DEFAULT_BINDER);
    if (!proxy.sm) {
        fprintf(stderr, "Failed to connect to %s servicemanager\n", GBINDER_DEFAULT_BINDER);
        return 1;
    }

    fqname = g_strdup_printf("%s/%s", protocol_aidl.service_name, protocol_aidl.service_slot);
    proxy.remote = gbinder_remote_object_ref
        (gbinder_servicemanager_get_service_sync(proxy.sm, fqname, &status));
    g_free(fqname);

    if (proxy.remote) {
        printf("Connected to AIDL bluetooth service\n");
        proxy.protocol = &protocol_aidl;
        proxy.binder_client = gbinder_client_new(proxy.remote, protocol_aidl.service_iface);
    } else {
        gbinder_servicemanager_unref(proxy.sm);
        proxy.sm = gbinder_servicemanager_new(BINDER_BLUETOOTH_SERVICE_DEVICE);

        fqname = g_strdup_printf("%s/%s", protocol_hidl.service_name, protocol_hidl.service_slot);
        proxy.remote = gbinder_remote_object_ref
            (gbinder_servicemanager_get_service_sync(proxy.sm, fqname, &status));
        g_free(fqname);

        if (proxy.remote) {
            printf("Connected to HIDL bluetooth service\n");
            proxy.protocol = &protocol_hidl;
            proxy.binder_client = gbinder_client_new(proxy.remote, protocol_hidl.service_iface);
        }
    }

    if (!proxy.binder_client) {
        fprintf(stderr, "Failed to connect to bluetooth binder service\n");
        goto unref;
    }

    proxy.local_callbacks_object = gbinder_servicemanager_new_local_object(
        proxy.sm,
        proxy.protocol->callback_iface,
        bluebinder_callbacks_transact,
        &proxy);

    if (proxy.protocol->rpc_protocol == BINDER_RPC_PROTOCOL_AIDL) {
        gbinder_local_object_set_stability(proxy.local_callbacks_object, GBINDER_STABILITY_VINTF);
    }

    sigtrm = g_unix_signal_add(SIGTERM, signal_callback, &proxy);
    sigint = g_unix_signal_add(SIGINT, signal_callback, &proxy);

    proxy.death_id = gbinder_remote_object_add_death_handler
            (proxy.remote, binder_remote_died, &proxy);

    if (setup_vhci(&proxy)) {
        gboolean bluetooth_on = FALSE;
        gboolean bluetooth_state_known = FALSE;

        proxy.rfkill_fd = open("/dev/rfkill", O_RDONLY);
        proxy.rfkill_channel = g_io_channel_unix_new(proxy.rfkill_fd);
        g_io_channel_set_encoding(proxy.rfkill_channel, NULL, NULL);
        g_io_channel_set_buffered(proxy.rfkill_channel, FALSE);

        fcntl(proxy.rfkill_fd, F_SETFL, O_NONBLOCK);

        for (;;) {
            struct rfkill_event event;
            int len;

            if ((len = read(proxy.rfkill_fd, &event, sizeof(event))) < 0) {
                if (errno == EAGAIN) {
                    break;
                } else {
                    fprintf(stderr, "Reading from rfkill failed\n");
                    return 1;
                }
            }

            if (event.type == RFKILL_TYPE_BLUETOOTH &&
                is_global_bt_rfkill_index(&proxy, event.idx)) {
                bluetooth_on = !(event.soft || event.hard);
                bluetooth_state_known = TRUE;
            }
        }

        if (bluetooth_state_known) {
            proxy.bluetooth_powered_known = TRUE;
            proxy.bluetooth_powered = bluetooth_on;
        }


        g_idle_add_full(PRIORITY_CHECK_BT_STATE, turn_on_bt_after_startup, &proxy, NULL);
        g_idle_add_full(PRIORITY_CHECK_BT_STATE, check_bt_state, &proxy, NULL);

        proxy.rfkill_watch_id = g_io_add_watch_full(proxy.rfkill_channel,
                                    PRIORITY_RFKILL_CHANNEL,
                                    (GIOCondition)(G_IO_IN | G_IO_HUP | G_IO_ERR),
                                    (GIOFunc)rfkill_callback, (gpointer)&proxy,
                                    NULL);
        g_io_channel_set_flags(proxy.rfkill_channel, G_IO_FLAG_NONBLOCK, NULL);

        proxy.loop = g_main_loop_new(NULL, FALSE);
        g_main_loop_run(proxy.loop);
    }

    if (sigtrm) {
        g_source_remove(sigtrm);
    }

    if (sigint) {
        g_source_remove(sigint);
    }

    gbinder_remote_object_remove_handler(proxy.remote, proxy.death_id);

unref:

    if (proxy.config_id)
        gbinder_client_cancel(proxy.binder_client, proxy.config_id);
    gbinder_client_unref(proxy.binder_client);
    if (proxy.loop)
        g_main_loop_unref(proxy.loop);

    gbinder_local_object_unref(proxy.local_callbacks_object);

    gbinder_remote_object_unref(proxy.remote);

    gbinder_servicemanager_unref(proxy.sm);

    if (proxy.gio_channel_event_id) {
        g_source_remove(proxy.gio_channel_event_id);
    }
    if (proxy.rfkill_watch_id) {
        g_source_remove(proxy.rfkill_watch_id);
    }

    clear_pending_acls(&proxy);
    stop_watch(&proxy);

    close(proxy.host_fd);

#if USE_SYSTEMD
    sd_notify(0,
        "STATUS=Exiting.\n"
        "ERRNO=19");
#endif

    return err;
}

/*
 * Local Variables:
 * mode: C
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
