

#include "tun2http.h"

// Get the DHCP message type (option 53), 0 if not found
static uint8_t get_dhcp_message_type(const uint8_t *options, size_t len) {
    size_t idx = 0;
    while (idx < len && options[idx] != DHCP_OPTION_END) {
        if (options[idx] == DHCP_OPTION_PAD) {
            idx++;
            continue;
        }
        if (idx + 1 >= len || idx + 2 + options[idx + 1] > len) {
            break; // truncated
        }
        if (options[idx] == DHCP_OPTION_MESSAGE_TYPE && options[idx + 1] == 1) {
            return options[idx + 2];
        }
        idx += 2 + options[idx + 1];
    }
    return 0;
}

int check_dhcp(const struct arguments *args, const struct udp_session *u,
               const uint8_t *data, const size_t datalen) {

    // This is untested
    // Android routing of DHCP is erroneous

    log_android(ANDROID_LOG_WARN, "DHCP check");

    if (u->version != 4) {
        log_android(ANDROID_LOG_WARN, "DHCP unsupported IP version %d", u->version);
        return -1;
    }

    if (datalen < sizeof(struct dhcp_packet)) {
        log_android(ANDROID_LOG_WARN, "DHCP packet size %d", datalen);
        return -1;
    }

    const struct dhcp_packet *request = (struct dhcp_packet *) data;

    if (ntohl(request->option_format) != DHCP_OPTION_MAGIC_NUMBER) {
        log_android(ANDROID_LOG_WARN, "DHCP invalid magic %x", request->option_format);
        return -1;
    }

    if (request->htype != 1 || request->hlen != 6) {
        log_android(ANDROID_LOG_WARN, "DHCP unknown hardware htype %d hlen %d",
                    request->htype, request->hlen);
        return -1;
    }

    log_android(ANDROID_LOG_WARN, "DHCP opcode", request->opcode);

    // Discover: source 0.0.0.0:68 destination 255.255.255.255:67
    // Offer: source 10.1.10.1:67 destination 255.255.255.255:68
    // Request: source 0.0.0.0:68 destination 255.255.255.255:67
    // Ack: source: 10.1.10.1 destination: 255.255.255.255

    if (request->opcode == 1) { // Discover/request
        uint8_t type = get_dhcp_message_type(data + sizeof(struct dhcp_packet),
                                             datalen - sizeof(struct dhcp_packet));
        if (type != DHCP_DISCOVER && type != DHCP_REQUEST) {
            log_android(ANDROID_LOG_WARN, "DHCP ignored message type %d", type);
            return 0;
        }

        struct dhcp_packet *response = calloc(500, 1);

        // Reply from 10.1.10.1 to 255.255.255.255
        // write_udp sends from daddr to saddr, use a copy to keep the session addresses
        struct udp_session reply = *u;
        inet_pton(AF_INET, "10.1.10.1", &reply.daddr.ip4);
        inet_pton(AF_INET, "255.255.255.255", &reply.saddr.ip4);

        /*
        Discover:
            DHCP option 53: DHCP Discover
            DHCP option 50: 192.168.1.100 requested
            DHCP option 55: Parameter Request List:
            Request Subnet Mask (1), Router (3), Domain Name (15), Domain Name Server (6)

        Request
            DHCP option 53: DHCP Request
            DHCP option 50: 192.168.1.100 requested
            DHCP option 54: 192.168.1.1 DHCP server.
        */

        memcpy(response, request, sizeof(struct dhcp_packet));
        response->opcode = 2; // Reply, both for offer and ack
        response->secs = 0;
        response->flags = 0;
        memset(&response->ciaddr, 0, sizeof(response->ciaddr));
        inet_pton(AF_INET, "10.1.10.2", &response->yiaddr);
        inet_pton(AF_INET, "10.1.10.1", &response->siaddr);
        memset(&response->giaddr, 0, sizeof(response->giaddr));

        // https://tools.ietf.org/html/rfc2132
        uint8_t *options = (uint8_t *) (response + 1);

        int idx = 0;
        *(options + idx++) = 53; // Message type
        *(options + idx++) = 1;
        *(options + idx++) = (uint8_t) (type == DHCP_DISCOVER ? DHCP_OFFER : DHCP_ACK);
        /*
             1     DHCPDISCOVER
             2     DHCPOFFER
             3     DHCPREQUEST
             4     DHCPDECLINE
             5     DHCPACK
             6     DHCPNAK
             7     DHCPRELEASE
             8     DHCPINFORM
         */

        *(options + idx++) = 1; // subnet mask
        *(options + idx++) = 4; // IP4 length
        inet_pton(AF_INET, "255.255.255.0", options + idx);
        idx += 4;

        *(options + idx++) = 3; // gateway
        *(options + idx++) = 4; // IP4 length
        inet_pton(AF_INET, "10.1.10.1", options + idx);
        idx += 4;

        *(options + idx++) = 51; // lease time
        *(options + idx++) = 4; // quad
        uint32_t lease = htonl(3600);
        memcpy(options + idx, &lease, sizeof(lease));
        idx += 4;

        *(options + idx++) = 54; // DHCP
        *(options + idx++) = 4; // IP4 length
        inet_pton(AF_INET, "10.1.10.1", options + idx);
        idx += 4;

        if (args->dhcpDnsCount > 0) {
            size_t dnslen = args->dhcpDnsCount * sizeof(args->dhcpDns[0]);
            *(options + idx++) = 6; // DNS
            *(options + idx++) = (uint8_t) dnslen; // IP4 length * count
            memcpy(options + idx, args->dhcpDns, dnslen);
            idx += dnslen;
        }

        *(options + idx++) = 255; // End

        /*
            DHCP option 53: DHCP Offer
            DHCP option 1: 255.255.255.0 subnet mask
            DHCP option 3: 192.168.1.1 router
            DHCP option 51: 86400s (1 day) IP address lease time
            DHCP option 54: 192.168.1.1 DHCP server
            DHCP option 6: DNS servers 9.7.10.15
         */

        write_udp(args, &reply, (uint8_t *) response, 500);

        free(response);
    }

    return 0;
}
