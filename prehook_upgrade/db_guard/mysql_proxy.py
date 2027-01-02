# -*- coding: utf-8 -*-
"""
MySQL 协议透明拦截代理（纯 Python 标准库实现）
=============================================
工作方式：
1. 监听本地回环端口（默认 127.0.0.1:13306），把连接转发到真实 MySQL（如 127.0.0.1:3306）。
2. 认证阶段（握手、AuthSwitch、caching_sha2_password AuthMoreData）双向原样透传，
   代理【不接触也不存储任何数据库密码】。
   - 仅清除 CLIENT_SSL / CLIENT_COMPRESS 标志，确保回环代理链路为明文未压缩，以便解析 SQL 包。
   - 顺手从客户端握手响应中提取数据库用户名 username（明文第 32 字节起的 NUL 结尾字符串），用于账号白名单。
3. 进入命令阶段后，客户端每个数据包按 MySQL Packet 协议（3字节小端长度 + 1字节seq + payload）解析：
   - COM_QUERY (0x03) 与 COM_STMT_PREPARE (0x16) 交给判定回调 judge_cb(sql, context)；
   - 判为 block 时：【不向真实 MySQL 转发任何字节】，直接向客户端返回标准 MySQL ERR_Packet（code=1142, SQLSTATE=42000）。
     客户端驱动立即收到正常的数据库错误异常，服务端连接状态完全未受污染。
   - 服务端响应由独立线程持续泵回客户端，写客户端套接字加互斥锁，避免与 ERR 包交错。
4. 支持 MySQL 分包（单包长度 0xffffff 的续包）拼接；最大单 SQL 包保护 16MB。
"""
import socket
import struct
import threading
import time

COM_QUIT = 0x01
COM_INIT_DB = 0x02
COM_QUERY = 0x03
COM_STMT_PREPARE = 0x16

CLIENT_COMPRESS = 0x0020
CLIENT_SSL = 0x0800
MAX_PACKET = 0xFFFFFF
MAX_SQL_BYTES = 16 * 1024 * 1024


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_mysql_packet(sock):
    """读取一个完整逻辑包（自动拼接 0xffffff 续包），返回 (seq, payload) 或 None"""
    parts = bytearray()
    first_seq = 0
    first = True
    while True:
        hdr = _recv_exact(sock, 4)
        if not hdr:
            return None
        plen = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
        seq = hdr[3]
        if first:
            first_seq = seq
            first = False
        if sum(len(x) for x in parts) + plen > 128 * 1024 * 1024:
            return None
        body = _recv_exact(sock, plen)
        if body is None:
            return None
        parts.extend(body)
        if plen < MAX_PACKET:
            break
    return first_seq, bytes(parts)


def write_mysql_packet(sock, payload, seq, lock=None):
    """发送逻辑包（自动按 0xffffff 分包）"""
    mv = memoryview(payload)
    total = len(mv)
    pos = 0
    s = seq & 0xFF
    chunks = []
    while True:
        chunk = mv[pos:pos + MAX_PACKET]
        pos += len(chunk)
        hdr = bytes((len(chunk) & 0xFF, (len(chunk) >> 8) & 0xFF, (len(chunk) >> 16) & 0xFF, s))
        chunks.append(hdr + bytes(chunk))
        s = (s + 1) & 0xFF
        if len(chunk) < MAX_PACKET and pos >= total:
            break
    data = b''.join(chunks)
    if lock is not None:
        with lock:
            sock.sendall(data)
    else:
        sock.sendall(data)
    return s


def build_err_packet(code, sqlstate, msg):
    msg_b = msg.encode('utf-8', 'replace')[:400]
    state_b = sqlstate.encode('ascii', 'replace')[:5].ljust(5, b'0')
    return b'\xff' + struct.pack('<H', code & 0xFFFF) + b'#' + state_b + msg_b


def _strip_handshake_flags(payload):
    """清除服务端初始握手包中的 COMPRESS 与 SSL 能力位"""
    try:
        b = bytearray(payload)
        if not b or b[0] != 10:
            return bytes(b)
        pos = 1
        z = b.index(0, pos)
        off = z + 1 + 4 + 8 + 1  # cap_flags_1 起始偏移
        cap1 = b[off] | (b[off + 1] << 8)
        cap1 &= ~CLIENT_COMPRESS
        cap1 &= ~CLIENT_SSL
        b[off] = cap1 & 0xFF
        b[off + 1] = (cap1 >> 8) & 0xFF
        return bytes(b)
    except Exception:
        return payload


def _strip_response_flags(payload):
    b = bytearray(payload)
    if len(b) >= 4:
        flags = struct.unpack_from('<I', b, 0)[0]
        flags &= ~CLIENT_COMPRESS
        flags &= ~CLIENT_SSL
        struct.pack_into('<I', b, 0, flags)
    return bytes(b)


def _extract_username(payload):
    try:
        z = payload.index(b'\x00', 32)
        return payload[32:z].decode('utf-8', 'replace')
    except Exception:
        return ''


class MysqlProxyServer(object):
    """
    单实例 MySQL 透明代理服务器。
    on_event(evt: dict) 回调用于日志入库/告警：{type:'block'|'audit', sql, verdict, db_user, client_ip, ...}
    """

    def __init__(self, listen_host, listen_port, target_host, target_port,
                 judge_cb, on_event=None, name='mysql-proxy', connect_timeout=8.0):
        self.listen_host = listen_host or '127.0.0.1'
        self.listen_port = int(listen_port)
        self.target_host = target_host
        self.target_port = int(target_port)
        self.judge_cb = judge_cb
        self.on_event = on_event or (lambda e: None)
        self.name = name
        self.connect_timeout = float(connect_timeout)
        self._stop = threading.Event()
        self._sock = None
        self._thread = None
        self.stats = {'accepted': 0, 'blocked': 0, 'active_conns': 0, 'start_at': 0}
        self._lock = threading.Lock()

    def start(self):
        if self._thread and self._thread.is_alive():
            return True
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((self.listen_host, self.listen_port))
        s.listen(128)
        s.settimeout(1.0)
        self._sock = s
        self._stop.clear()
        self.stats['start_at'] = int(time.time())
        self._thread = threading.Thread(target=self._accept_loop, name=self.name, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3)

    def is_running(self):
        return bool(self._thread and self._thread.is_alive() and not self._stop.is_set())

    def _accept_loop(self):
        while not self._stop.is_set():
            try:
                cs, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            cs.settimeout(60.0)
            t = threading.Thread(target=self._handle_client, args=(cs, addr), daemon=True)
            t.start()

    def _handle_client(self, cs, addr):
        us = None
        with self._lock:
            self.stats['accepted'] += 1
            self.stats['active_conns'] += 1
        client_ip = '%s:%s' % (addr[0], addr[1])
        try:
            us = socket.create_connection((self.target_host, self.target_port), timeout=self.connect_timeout)
            us.settimeout(120.0)
            # 1. 读取并转发服务端握手包
            sp = read_mysql_packet(us)
            if not sp:
                return
            seq, shand = sp
            write_mysql_packet(cs, _strip_handshake_flags(shand), seq)
            # 2. 认证循环：转发客户端响应，直到服务端发 OK(0x00) 或 ERR(0xff)
            username = ''
            authed = False
            while not authed and not self._stop.is_set():
                cp = read_mysql_packet(cs)
                if not cp:
                    return
                cseq, cpay = cp
                if len(cpay) >= 32 and not cpay[:4] == b'\x00\x00\x00\x00':
                    username = _extract_username(cpay) or username
                if cpay and cpay[0] == 0x21:  # COM_CONNECT_ATTR? 不属于握手阶段则忽略特殊处理
                    pass
                write_mysql_packet(us, _strip_response_flags(cpay) if len(cpay) > 32 else cpay, cseq)
                while True:
                    sp = read_mysql_packet(us)
                    if not sp:
                        return
                    sseq, spay = sp
                    if not spay:
                        return
                    write_mysql_packet(cs, spay, sseq)
                    code = spay[0]
                    if code == 0xFF:  # ERR，认证失败，服务端随后关闭
                        return
                    if code == 0x00:  # OK，认证成功
                        authed = True
                        break
                    # 0xfe AuthSwitchRequest / 0x01 AuthMoreData → 跳出内层循环继续读客户端下一包
                    break

            # 3. 命令阶段：服务端→客户端由后台线程流式泵送
            server_alive = threading.Event()
            server_alive.set()

            def pump_server_to_client():
                try:
                    while server_alive.is_set() and not self._stop.is_set():
                        data = us.recv(65536)
                        if not data:
                            break
                        with write_lock:
                            cs.sendall(data)
                except Exception:
                    pass
                finally:
                    server_alive.clear()
                    try:
                        cs.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass

            write_lock = threading.Lock()
            pt = threading.Thread(target=pump_server_to_client, daemon=True)
            pt.start()

            ctx = {'db_user': username, 'client_ip': client_ip, 'engine': 'mysql', 'prepared_map': {}}
            while server_alive.is_set() and not self._stop.is_set():
                cp = read_mysql_packet(cs)
                if not cp:
                    break
                cseq, cpay = cp
                if not cpay:
                    continue
                cmd = cpay[0]
                if cmd == COM_QUIT:
                    try:
                        write_mysql_packet(us, cpay, cseq)
                    except Exception:
                        pass
                    break
                if cmd in (COM_QUERY, COM_STMT_PREPARE):
                    sql = cpay[1:].decode('utf-8', 'replace')
                    try:
                        v = self.judge_cb(sql, ctx) or {'verdict': 'allow'}
                    except Exception as e:
                        v = {'verdict': 'allow', 'reason': 'judge error: %s' % e}
                    verdict = v.get('verdict', 'allow')
                    # 记录 SQL 层 PREPARE 映射，供后续 EXECUTE 判定
                    if verdict != 'block' and cmd == COM_QUERY and sql.lstrip().upper().startswith('PREPARE'):
                        mname = sql.split()[1] if len(sql.split()) >= 2 else ''
                        if mname:
                            ctx['prepared_map'][mname] = sql
                    if verdict == 'block':
                        with self._lock:
                            self.stats['blocked'] += 1
                        msg = '[Tamper Guard] SQL blocked: %s' % (v.get('reason') or 'blocked by firewall')
                        err_pay = build_err_packet(1142, '42000', msg)
                        try:
                            write_mysql_packet(cs, err_pay, (cseq + 1) & 0xFF, lock=write_lock)
                        except Exception:
                            break
                        try:
                            self.on_event({
                                'type': 'sql_block', 'engine': 'mysql', 'verdict': 'block',
                                'sql': sql, 'reason': v.get('reason', ''), 'rule_key': v.get('rule_key', ''),
                                'db_user': username, 'client_ip': client_ip,
                            })
                        except Exception:
                            pass
                        continue
                    elif verdict == 'audit':
                        try:
                            self.on_event({
                                'type': 'sql_audit', 'engine': 'mysql', 'verdict': 'audit',
                                'sql': sql, 'reason': v.get('reason', ''), 'rule_key': v.get('rule_key', ''),
                                'db_user': username, 'client_ip': client_ip,
                            })
                        except Exception:
                            pass

                # 其余命令或放行的 SQL 原样转发给真实 MySQL
                try:
                    write_mysql_packet(us, cpay, cseq)
                except Exception:
                    break
            server_alive.clear()
        except Exception:
            pass
        finally:
            with self._lock:
                self.stats['active_conns'] = max(0, self.stats['active_conns'] - 1)
            for s in (cs, us):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
