### TCP TRACEROUTE WITH GEOLOCATION ###
import select
import socket
import struct
import sys
import argparse
import time
import requests
from typing import Optional, Dict

### HELPER FUNCTIONS ###
def checksum(msg):
    if len(msg) % 2:
        msg += b'\x00'
    s = 0
    # loop taking 2 characters at a time
    for i in range(0, len(msg), 2):
        w = (msg[i] << 8) + (msg[i+1])
        s = s + w
    
    s = (s>>16) + (s & 0xffff);
    #s = s + (s >> 16);
    #complement and mask to 4 byte short
    s = ~s & 0xffff
    
    return s

def geolocate(ip_address: str) -> Dict[str, str]:
    """Get geolocation info for an IP address using ip-api.com"""
    try:
        url = f"http://ip-api.com/json/{ip_address}"
        response = requests.get(url, timeout=3)
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                res = {
                    "country": data.get("country", "Unknown"),
                    "region": data.get("regionName", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "isp": data.get("isp", "Unknown"),
                    "lat": data.get("lat", 0),
                    "lon": data.get("lon", 0)
                }
                return res
        return {"error": "Lookup failed"}
    except Exception as e:
        return {"error": str(e)}
    
### PACKET PROCESSING HELPER FUNCTIONS ###
def parse_icmp_header(pkt: bytes) -> bool:
    """
    Check if ICMP packet is type 11 (Time Exceeded)
    """
    type, code, checksum, unused = struct.unpack('!BBH4s', pkt[20:28])
    return type, code

def parse_icmp_packet(icmp_pkt: bytes):
    # original IP header
    ip_header = struct.unpack('!BBHHHBBH4s4s', icmp_pkt[28:48])
    sender_ip_addr = socket.inet_ntoa(ip_header[8])
    receiver_ip_addr = socket.inet_ntoa(ip_header[9])

    # original TCP header
    tcp_hdr = struct.unpack('!HHI', icmp_pkt[48:56])
    src_port, dst_port, seq_no = tcp_hdr

    return sender_ip_addr, receiver_ip_addr, src_port, dst_port


def is_synack_or_rst(tcp_packet: bytes) -> bool:
    """Check if TCP packet is either SYN-ACK or RST"""
    src_port, dst_port, seq, ack_seq, doff_reserved, flags, window, check, urg_ptr = struct.unpack('!HHLLBBHHH', tcp_packet[20:40])
    
    syn_ack = (flags & 0b00010010) == 0b00010010
    rst = (flags & 0b00000100) != 0
    
    return syn_ack or rst

def process_tcp_packet(tcp_pkt: bytes):
    ip_header = struct.unpack('!BBHHHBBH4s4s', tcp_pkt[:20])
    sender_ip_addr = socket.inet_ntoa(ip_header[8])
    receiver_ip_addr = socket.inet_ntoa(ip_header[9])

    tcp_header = struct.unpack('!HHLLBBHHH', tcp_pkt[20:40])
    src_port, dst_port = tcp_header[0], tcp_header[1]
    return sender_ip_addr, receiver_ip_addr, src_port, dst_port

def create_tcp_syn_packet(source_ip: str, dest_ip: str, source_port: int, 
                         dest_port: int, ttl: int) -> bytes:
    """Create a TCP SYN packet with given parameters"""
    ip_ver = 4
    ip_ihl = 5
    ip_tos = 0
    ip_tot_len = 40
    ip_id = 54321
    ip_frag_off = 0
    ip_ttl = ttl
    ip_proto = socket.IPPROTO_TCP
    ip_check = 0  # will be filled later
    ip_saddr = socket.inet_aton(source_ip)
    ip_daddr = socket.inet_aton(dest_ip)
    ip_ihl_ver = (ip_ver << 4) + ip_ihl
    
    # Pack the IP header
    ip_header = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off, ip_ttl,
    ip_proto, ip_check, ip_saddr, ip_daddr)
    
    # IP checksum
    ip_check = checksum(ip_header)
    ip_header = struct.pack('!BBHHHBBH4s4s', ip_ihl_ver, ip_tos, ip_tot_len, ip_id, ip_frag_off, ip_ttl,
    ip_proto, ip_check, ip_saddr, ip_daddr)
    
    # TCP Header fields
    tcp_seq = 0
    tcp_ack_seq = 0
    tcp_doff = 5
    tcp_flags = 0b00000010  # SYN flag
    tcp_window = 5840
    tcp_urg_ptr = 0
    tcp_check = 0  # will be filled later
    offset_res = (tcp_doff << 4) + 0
    tcp_header = struct.pack('!HHLLBBHHH' , source_port, dest_port, tcp_seq, tcp_ack_seq, offset_res,
    tcp_flags, tcp_window, tcp_check, tcp_urg_ptr)
    pseudo_header = struct.pack('!4s4sBBH', ip_saddr, ip_daddr, 0, socket.IPPROTO_TCP,
    len(tcp_header))
    psh = pseudo_header + tcp_header
    tcp_check = checksum(psh)
    tcp_header = struct.pack(
        '!HHLLBBHHH', 
        source_port, 
        dest_port, 
        tcp_seq, 
        tcp_ack_seq, 
        tcp_doff << 4, 
        tcp_flags, 
        tcp_window,
        tcp_check,
        tcp_urg_ptr
    )
    
    return ip_header + tcp_header

### TRACEROUTE FUNCTION ###

def tcp_traceroute(dest_ip: str, dest_port: int = 60998, max_hops: int = 30):
    """Perform TCP traceroute to destination"""
    try:
        send_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        send_sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        
        recv_icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) # ICMP rcv socket
        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)

        tcp_sock.settimeout(2.0)
        recv_icmp_sock.settimeout(2.0) # set timeout
        
        # Get source IP
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((dest_ip, 80))
            source_ip = s.getsockname()[0]

        source_port = 12345

        print(f"Started TCP Traceroute to {dest_ip}:{dest_port}, {max_hops} hops max\n")

        for ttl in range(1, max_hops + 1):
            min_rtt = float('inf')
            max_rtt = float('-inf')
            total_rtt = 0.0
            num_responses_received = 0

            received_response = False
            destination_reached = False
            ip_address: Optional[str] = None

            for _ in range(3):  # Send 3 packets per TTL
                packet = create_tcp_syn_packet(source_ip, dest_ip, source_port, dest_port, ttl)
                start_time = time.time()
                send_sock.sendto(packet, (dest_ip, 0)) # raw socket must send to port 0

                # buffer for both icmp and tcp sockets
                ready_to_read, _, _ = select.select(
                    [recv_icmp_sock, tcp_sock],
                    [],
                    [],
                    1
                )

                if not ready_to_read:
                    print("*")
                    continue

                for s in ready_to_read:
                    if s == recv_icmp_sock:
                        # process icmp packet
                        try:
                            icmp_data, addr = recv_icmp_sock.recvfrom(4096)
                            end_time = time.time()
                            type, code = parse_icmp_header(icmp_data)

                            if type == 11 and code == 0: # ICMP type 11 code 0
                                # extract original packet info from ICMP payload
                                sender_ip, receiver_ip, sender_src_port, receiver_dest_port = parse_icmp_packet(icmp_data)
                                is_corresponding_response = sender_ip == source_ip and receiver_ip == dest_ip and sender_src_port == source_port and receiver_dest_port == dest_port

                                if is_corresponding_response:
                                    rtt = end_time - start_time
                                    min_rtt = min(min_rtt, rtt)
                                    max_rtt = max(max_rtt, rtt)
                                    total_rtt += rtt
                                    num_responses_received += 1
                                    ip_address = socket.inet_ntoa(icmp_data[12:16])
                                    received_response = True

                        except Exception as e:
                            print(f"Error processing ICMP packet: {e}")
                            continue

                    elif s == tcp_sock:
                        try:
                            # process tcp packet
                            data, addr = tcp_sock.recvfrom(4096)
                            end_time = time.time()

                            sender_ip, receiver_ip, sender_src_port, receiver_dest_port = process_tcp_packet(data)

                            # only process SYN-ACK or RST packets from dest ip
                            if sender_ip == dest_ip:
                                if is_synack_or_rst(data):
                                    rtt = end_time - start_time
                                    total_rtt += rtt
                                    num_responses_received += 1
                                    ip_address = addr[0]
                                    received_response = True
                                    destination_reached = True
                                    break
                        except Exception as e:
                            print(f"Error processing TCP packet: {e}")
                            continue
                if destination_reached: # no further attempts once reach destination
                    break
                if not received_response:
                    print('', end='')

            if received_response: # process intermediate icmp packets
                location = geolocate(ip_address)
                print(f"Hop {ttl}: {ip_address}", end=' ')
                print(f"{location.get('country', 'N/A')}, {location.get('region', 'N/A')}, {location.get('isp', 'N/A')}", end=' - ')
                avg_rtt = total_rtt / num_responses_received if num_responses_received > 0 else 0
                min_str = f"{min_rtt*1000:.2f}" if min_rtt < float('inf') else "-"
                max_str = f"{max_rtt*1000:.2f}" if max_rtt > float('-inf') else "-"
                avg_str = f"{avg_rtt*1000:.2f}" if avg_rtt else "-"

                print(f"min/max/avg RTT: {min_str}/{max_str}/{avg_str} ms")
            if destination_reached: # print output
                print("----------------------------------------------------------------------")
                print(f"Total hops: {ttl}")
                break
        send_sock.close()
        recv_icmp_sock.close()
        tcp_sock.close()

    except PermissionError:
        print("Error: This script requires root/administrator privileges to create raw sockets")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    while True:
        command = input("> ")
        if len(command.split()) != 2:
            print("Invalid command. Usage: geolocate <hostname>")
            continue
        cmd, name = command.split()[0], command.split()[1]
        if cmd.lower() != "geolocate":
            print(f"Invalid command: {cmd.lower()}. Usage: geolocate <hostname>")
            continue
        dest_ip = socket.gethostbyname(name.split(":")[0])
        print(f"[ Destination - {dest_ip} ]")
        DEST_PORT = 443 # well-known port
        MAX_HOPS = 30
        tcp_traceroute(dest_ip, DEST_PORT, MAX_HOPS)
        break