import socket
import struct
import os
import sys

stun_urls = """
stun.l.google.com:19302
stun1.l.google.com:19302
stun2.l.google.com:19302
stun3.l.google.com:19302
stun4.l.google.com:19302
""".splitlines()

local_port = int(sys.argv[1]) if len(sys.argv) > 1 else 0

def get_ip_info(stun_host, stun_port, source_port):
    msg_type = 0x0001
    msg_len = 0x0000
    magic_cookie = 0x2112A442
    transaction_id = os.urandom(12)
    req_data = struct.pack('!HHI12s', msg_type, msg_len, magic_cookie, transaction_id)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3.0)

    sock.bind(('', source_port))
    local_port = sock.getsockname()[1]

    try:
        sock.sendto(req_data, (stun_host, stun_port))
        data, addr = sock.recvfrom(2048)
    except socket.timeout:
        return None, None, "サーバーからの応答がありません（タイムアウトまたはブロック）"

    resp_type, resp_len, resp_cookie, resp_trx = struct.unpack('!HHI12s', data[:20])

    if resp_type != 0x0101:
        return None, None, "不正なレスポンスを受信しました"
    
    external_port = None
    external_ip = None
    
    offset = 20
    while offset < len(data):
        attr_type, attr_len = struct.unpack('!HH', data[offset:offset+4])
        offset += 4

        if attr_type == 0x0020:
            _, family, xport, xip = struct.unpack('!BBHI', data[offset:offset+8])
            if family == 0x01: # IPv4
                # XORを使用して、STUNサーバーからの応答に含まれるIPアドレスとポート番号を復号化
                external_port = xport ^ (magic_cookie >> 16)
                external_ip = socket.inet_ntoa(struct.pack('!I', xip ^ magic_cookie))
                # return external_ip, external_port, f"成功 (使用したPC側ポート: {local_port})"
                break
        
        elif attr_type == 0x0001:
            _, family, port, ip = struct.unpack('!BBHI', data[offset:offset+8])
            if family == 0x01: # IPv4
                external_port = port
                external_ip = socket.inet_ntoa(struct.pack('!I', ip))
                # return external_ip, external_port, f"成功 (使用したPC側ポート: {local_port})"
                break

        offset += attr_len
    
    if not external_ip or not external_port:
        return None, None, "IPとポートの情報が見つかりませんでした"

    transaction_id2 = os.urandom(12)
    attr_type = 0x0003
    attr_len = 4
    attr_val = 0x00000006 
    change_req_attr = struct.pack('!HHI', attr_type, attr_len, attr_val)
    req2 = struct.pack('!HHI12s', msg_type, len(change_req_attr), magic_cookie, transaction_id2) + change_req_attr

    try:
        sock.sendto(req2, (stun_host, stun_port))
        data, addr = sock.recvfrom(2048)
        return external_ip, external_port, f"成功 (使用したPC側ポート: {local_port}) - フルコーンNAT"
    except socket.timeout:
        return external_ip, external_port, f"成功 (使用したPC側ポート: {local_port}) - フルコーンNATでない可能性"
    except Exception as e:
        return external_ip, external_port, f"成功 (使用したPC側ポート: {local_port}) - エラー: {str(e)}"
    finally:
        sock.close()


for url in stun_urls:
    url = url.strip()
    if not url:
        continue
    url = url.split(':')
    if len(url) != 2:
        continue
    stun_host, stun_port = url[0], int(url[1])
    external_ip, external_port, message = get_ip_info(stun_host, stun_port, local_port)
    print(f"STUNサーバー: {stun_host}:{stun_port} - 外部IP: {external_ip}, 外部ポート: {external_port} - {message}")
