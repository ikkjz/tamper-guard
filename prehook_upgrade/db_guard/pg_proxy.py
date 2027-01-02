# -*- coding: utf-8 -*-
"""
PostgreSQL 协议透明拦截代理（纯 Python 标准库实现）
=================================================
工作方式：
1. 监听本地回环端口（默认 127.0.0.1:15432），转发至真实 PostgreSQL（如 127.0.0.1:5432）。
2. 启动与认证阶段：
   - SSLRequest (code=80877103) 与 GSSENCRequest (80877104) 回 'N' 拒绝加密/ SSL 包装（回环链路基线明文以便审计 SQL），
     客户端随后自动发起普通 StartupMessage (Protocol 3.0)。
   - 启动参数含明文数据库用户名 user（StartupMessage 的 key/value 对），解析用于账号白名单。
   - 透传密码 / MD5 / SASL(SCRAM-SHA-256) 认证消息（R 码 2,3,5,6,7,8,9,10,11 后紧跟一次客户端 p 消息），
     代理【不接触也不存储任何数据库密码】，直到收到后端 ReadyForQuery('Z')。
3. 命令阶段：
   - 简单查询协议 'Q'：判定 SQL 文本。block 时直接回 ErrorResponse + ReadyForQuery，【不转发给 PG 后端】。
   - 扩展查询协议 'P'(Parse)：解析 stmt_name 与 query 文本并判定。block 时立即回 ErrorResponse，
     并进入 skip_until_sync 状态（与 PG 真实 Parse 出错行为完全一致：吞掉随后的 Bind/Describe/Execute/Flush，
     直到收到 'S'(Sync) 时回 ReadyForQuery），后端从未收到该 Parse，协议状态始终干净！
   - 后端响应由独立线程按消息帧泵回客户端，并持续记录最新 'Z' 中的事务状态字节 ('I'/'T'/'E')，
     保证合成响应中的事务状态与后端真实状态一致。
"""
import socket
import struct
import threading
import time

SSL_REQUEST_CODE = 80877103
GSSENC_REQUEST_CODE = 80877104
CANCEL_REQUEST_CODE = 80877102
PROTOCOL_3_0 = 196608
MAX_MSG_BYTES = 128 * 1024 * 1024


def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_pg_msg(sock):
    """读取后端/常规消息帧: (type_char_bytes, full_raw_bytes, payload_bytes)"""
    hdr = _recv_exact(sock, 5)
    if not hdr:
        return None
    mtype = hdr[0:1]
    mlen = struct.unpack('>I', hdr[1:5])[0]
    if mlen < 4 or mlen > MAX_MSG_BYTES:
        return None
    body = _recv_exact(sock, mlen - 4)
    if body is None:
        return None
    return mtype, hdr + body, body


def read_pg_startup(sock):
    """读取启动阶段首包（无类型字节）：返回 (code, full_raw_bytes)"""
    raw_len = _recv_exact(sock, 4)
    if not raw_len:
        return None
    total = struct.unpack('>I', raw_len)[0]
    if total < 8 or total > 65536:
        return None
    rest = _recv_exact(sock, total - 4)
    if rest is None:
        return None
    code = struct.unpack('>I', rest[:4])[0]
    return code, raw_len + rest


def send_pg_msg(sock, mtype, body=b'', lock=None):
    raw = mtype + struct.pack('>I', len(body) + 4) + body
    if lock is not None:
        with lock:
            sock.sendall(raw)
    else:
        sock.sendall(raw)
    return raw


def build_error_response(msg, code='42501', severity='ERROR'):
    fields = (
        b'S' + severity.encode('ascii') + b'\x00' +
        b'V' + severity.encode('ascii') + b'\x00' +
        b'C' + code.encode('ascii') + b'\x00' +
        b'M' + msg.encode('utf-8', 'replace')[:400] + b'\x00' +
        b'\x00'
    )
    return b'E' + struct.pack('>I', len(fields) + 4) + fields


def build_ready_for_query(tx_status=b'I'):
    st = tx_status[:1] if tx_status else b'I'
    if st not in (b'I', b'T', b'E'):
        st = b'I'
    return b'Z' + struct.pack('>I', 5) + st


def _parse_startup_user(payload):
    try:
        i = 4  # skip protocol version
        while i < len(payload) and payload[i] != 0:
            k_end = payload.index(b'\x00', i)
            k = payload[i:k_end].decode('utf-8', 'replace')
            v_start = k_end + 1
            v_end = payload.index(b'\x00', v_start)
            v = payload[v_start:v_end].decode('utf-8', 'replace')
            if k == 'user':
                return v
            i = v_end + 1
    except Exception:
        pass
    return ''


class PgProxyServer(object):
    """
    单实例 PostgreSQL 透明代理服务器。回调参数与 MysqlProxyServer 保持一致。
    """

    def __init__(self, listen_host, listen_port, target_host, target_port,
                 judge_cb, on_event=None, name='pg-proxy', connect_timeout=8.0):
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

    def _send_err_and_z(self, cs, msg, tx_status, wlock):
        blob = build_error_response(msg) + build_ready_for_query(tx_status)
        with wlock:
            cs.sendall(blob)

    def _handle_client(self, cs, addr):
        us = None
        with self._lock:
            self.stats['accepted'] += 1
            self.stats['active_conns'] += 1
        client_ip = '%s:%s' % (addr[0], addr[1])
        try:
            us = socket.create_connection((self.target_host, self.target_port), timeout=self.connect_timeout)
            us.settimeout(120.0)

            # 1. SSLRequest / GSSENCRequest 协商（本机回环代理拒绝包装）
            while True:
                st = read_pg_startup(cs)
                if not st:
                    return
                code, raw = st
                if code == SSL_REQUEST_CODE or code == GSSENC_REQUEST_CODE:
                    cs.sendall(b'N')
                    continue
                if code == CANCEL_REQUEST_CODE:
                    # 取消请求直接透传给后端，后端处理完关闭连接
                    us.sendall(raw)
                    return
                # StartupMessage
                us.sendall(raw)
                break

            # 2. 认证阶段双向透传直至 ReadyForQuery
            username = _parse_startup_user(raw[4:])
            tx_status = b'I'
            while not self._stop.is_set():
                msg = read_pg_msg(us)
                if not msg:
                    return
                mtype, full, body = msg
                cs.sendall(full)
                if mtype == b'Z':
                    tx_status = body[:1] or b'I'
                    break
                if mtype == b'R' and len(body) >= 4:
                    auth_code = struct.unpack('>I', body[:4])[0]
                    if auth_code in (2, 3, 5, 6, 7, 8, 9, 10, 11):
                        cmsg = read_pg_msg(cs)
                        if not cmsg:
                            return
                        us.sendall(cmsg[1])
                elif mtype == b'E':
                    # 认证失败，后端关闭连接
                    return

            # 3. 命令阶段
            server_alive = threading.Event()
            server_alive.set()
            write_lock = threading.Lock()
            tx_lock = threading.Lock()
            state = {'tx_status': tx_status}

            def pump_server():
                try:
                    while server_alive.is_set() and not self._stop.is_set():
                        msg = read_pg_msg(us)
                        if not msg:
                            break
                        mtype, full, body = msg
                        if mtype == b'Z':
                            with tx_lock:
                                state['tx_status'] = body[:1] or b'I'
                        with write_lock:
                            cs.sendall(full)
                except Exception:
                    pass
                finally:
                    server_alive.clear()
                    try:
                        cs.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass

            pt = threading.Thread(target=pump_server, daemon=True)
            pt.start()

            ctx = {'db_user': username, 'client_ip': client_ip, 'engine': 'postgres', 'prepared_map': {}}
            skip_until_sync = False

            while server_alive.is_set() and not self._stop.is_set():
                msg = read_pg_msg(cs)
                if not msg:
                    break
                mtype, full, body = msg

                if mtype == b'X':  # Terminate
                    try:
                        us.sendall(full)
                    except Exception:
                        pass
                    break

                if skip_until_sync:
                    if mtype == b'S':  # Sync 到达：结束跳过状态，回复合成 ReadyForQuery
                        skip_until_sync = False
                        with tx_lock:
                            st_now = state['tx_status']
                        try:
                            with write_lock:
                                cs.sendall(build_ready_for_query(st_now))
                        except Exception:
                            break
                    continue

                if mtype == b'Q':
                    sql = body.split(b'\x00', 1)[0].decode('utf-8', 'replace')
                    try:
                        v = self.judge_cb(sql, ctx) or {'verdict': 'allow'}
                    except Exception:
                        v = {'verdict': 'allow'}
                    verdict = v.get('verdict', 'allow')
                    if verdict == 'block':
                        with self._lock:
                            self.stats['blocked'] += 1
                        msg_txt = '[Tamper Guard] SQL blocked: %s' % (v.get('reason') or 'blocked by firewall')
                        with tx_lock:
                            st_now = state['tx_status']
                        try:
                            self._send_err_and_z(cs, msg_txt, st_now, write_lock)
                        except Exception:
                            break
                        try:
                            self.on_event({
                                'type': 'sql_block', 'engine': 'postgres', 'verdict': 'block',
                                'sql': sql, 'reason': v.get('reason', ''), 'rule_key': v.get('rule_key', ''),
                                'db_user': username, 'client_ip': client_ip,
                            })
                        except Exception:
                            pass
                        continue
                    elif verdict == 'audit':
                        try:
                            self.on_event({
                                'type': 'sql_audit', 'engine': 'postgres', 'verdict': 'audit',
                                'sql': sql, 'reason': v.get('reason', ''), 'rule_key': v.get('rule_key', ''),
                                'db_user': username, 'client_ip': client_ip,
                            })
                        except Exception:
                            pass

                elif mtype == b'P':  # Parse (扩展协议)
                    try:
                        z1 = body.index(b'\x00')
                        stmt_name = body[:z1].decode('utf-8', 'replace')
                        z2 = body.index(b'\x00', z1 + 1)
                        query = body[z1 + 1:z2].decode('utf-8', 'replace')
                    except ValueError:
                        stmt_name, query = '', ''
                    try:
                        v = self.judge_cb(query, ctx) or {'verdict': 'allow'}
                    except Exception:
                        v = {'verdict': 'allow'}
                    if v.get('verdict') == 'block':
                        with self._lock:
                            self.stats['blocked'] += 1
                        msg_txt = '[Tamper Guard] SQL blocked: %s' % (v.get('reason') or 'blocked by firewall')
                        try:
                            with write_lock:
                                cs.sendall(build_error_response(msg_txt))
                        except Exception:
                            break
                        skip_until_sync = True
                        try:
                            self.on_event({
                                'type': 'sql_block', 'engine': 'postgres', 'verdict': 'block',
                                'sql': query, 'reason': v.get('reason', ''), 'rule_key': v.get('rule_key', ''),
                                'db_user': username, 'client_ip': client_ip, 'proto': 'extended_parse',
                            })
                        except Exception:
                            pass
                        continue
                    if query and stmt_name:
                        ctx['prepared_map'][stmt_name] = query

                try:
                    us.sendall(full)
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
