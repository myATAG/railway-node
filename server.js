'use strict';

const http = require('http');
const net = require('net');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '8080', 10);
const UUID = process.env.UUID || '';
const SUB_CONTENT = process.env.SUB_CONTENT || '';
const GETIP_TOKEN = process.env.GETIP_TOKEN || '';
const GETIP_JSON_B64 = process.env.GETIP_JSON_B64 || '';

// Standard 8-4-4-4-12 UUID string to 16-byte buffer
function parseVlessUuid(str) {
  const hex = str.replace(/-/g, '');
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) return null;
  return Buffer.from(hex, 'hex');
}

function isValidUuidString(str) {
  return /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(str);
}

const UUID_BYTES = isValidUuidString(UUID) ? parseVlessUuid(UUID) : null;

// VLESS request header:
// 1 byte version
// 16 bytes UUID
// 1 byte addons length (M)
// M bytes addons (protobuf, may be empty)
// 1 byte command (0x01 TCP, 0x02 UDP, 0x03 MUX)
// 2 bytes port (big endian)
// 1 byte addr type: 0x01 IPv4, 0x02 domain, 0x03 IPv6
// addr
function parseVlessHeader(buffer) {
  if (buffer.length < 24) return null;
  const version = buffer[0];
  const uuid = buffer.slice(1, 17);
  const addonsLen = buffer[17];
  let offset = 18 + addonsLen;
  if (buffer.length < offset + 4) return null;
  const addons = buffer.slice(18, 18 + addonsLen);
  const command = buffer[offset];
  const port = buffer.readUInt16BE(offset + 1);
  const addrType = buffer[offset + 3];
  offset += 4;
  let address;
  if (addrType === 0x01) {
    if (buffer.length < offset + 4) return null;
    address = `${buffer[offset]}.${buffer[offset + 1]}.${buffer[offset + 2]}.${buffer[offset + 3]}`;
    offset += 4;
  } else if (addrType === 0x02) {
    if (buffer.length < offset + 1) return null;
    const domainLen = buffer[offset];
    offset += 1;
    if (buffer.length < offset + domainLen) return null;
    address = buffer.slice(offset, offset + domainLen).toString('utf8');
    offset += domainLen;
  } else if (addrType === 0x03) {
    if (buffer.length < offset + 16) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(buffer.readUInt16BE(offset + i).toString(16));
    }
    address = parts.join(':');
    offset += 16;
  } else {
    return null;
  }
  return {
    version,
    uuid,
    addons,
    command,
    port,
    address,
    rest: buffer.slice(offset),
  };
}

function handleUpgrade(req, socket) {
  const key = req.headers['sec-websocket-key'];
  if (!key) {
    socket.destroy();
    return;
  }
  const acceptKey = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  const headers = [
    'HTTP/1.1 101 Switching Protocols',
    'Upgrade: websocket',
    'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey}`,
  ];
  socket.write(headers.join('\r\n') + '\r\n\r\n');

  const ws = new WsConnection(socket);
  ws.onMessage((data, isBinary) => {
    // handled inside WsConnection via callback set below
  });
  ws.onOpen(() => {
    // First message should be the VLESS header
  });
  ws.onData((data) => {
    onWsData(ws, data);
  });
  ws.onClose(() => {
    if (ws.upstream) {
      ws.upstream.destroy();
      ws.upstream = null;
    }
  });
}

// Simple state per WS connection
function onWsData(ws, data) {
  if (!UUID_BYTES) {
    ws.close();
    return;
  }
  if (!ws.upstream) {
    if (ws.headerDone) return;
    const parsed = parseVlessHeader(data);
    if (!parsed) {
      ws.close();
      return;
    }
    if (!parsed.uuid.equals(UUID_BYTES)) {
      ws.close();
      return;
    }
    if (parsed.command !== 0x01) {
      // Only TCP supported; respond with VLESS error close
      ws.close();
      return;
    }
    ws.headerDone = true;
    ws.remoteVersion = parsed.version;
    // Connect upstream
    const upstream = net.connect({
      host: parsed.address,
      port: parsed.port,
    });
    ws.upstream = upstream;
    upstream.on('connect', () => {
      // VLESS response header: version + addon length (0) + addons
      const resp = Buffer.from([parsed.version, 0]);
      ws.send(resp);
      if (parsed.rest && parsed.rest.length > 0) {
        upstream.write(parsed.rest);
      }
    });
    upstream.on('data', (chunk) => {
      ws.send(chunk);
    });
    upstream.on('error', () => {
      ws.close();
    });
    upstream.on('close', () => {
      ws.close();
    });
  } else {
    if (ws.upstream.writable) {
      ws.upstream.write(data);
    }
  }
}

// Minimal RFC6455 WebSocket server implementation (zero-dependency)
class WsConnection {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.upstream = null;
    this.headerDone = false;
    this.closed = false;
    this.messageHandler = null;
    this.dataHandler = null;
    this.closeHandler = null;
    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('error', () => this.close());
    socket.on('close', () => {
      if (!this.closed) {
        this.closed = true;
        if (this.closeHandler) this.closeHandler();
      }
    });
    socket.on('end', () => {
      if (!this.closed) {
        this.closed = true;
        if (this.closeHandler) this.closeHandler();
      }
    });
  }

  onMessage(fn) { this.messageHandler = fn; }
  onData(fn) { this.dataHandler = fn; }
  onClose(fn) { this.closeHandler = fn; }
  onOpen(fn) { /* not needed */ }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    this._process();
  }

  _process() {
    while (true) {
      const buf = this.buffer;
      if (buf.length < 2) return;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let offset = 2;
      if (len === 126) {
        if (buf.length < offset + 2) return;
        len = buf.readUInt16BE(offset);
        offset += 2;
      } else if (len === 127) {
        if (buf.length < offset + 8) return;
        const big = buf.readBigUInt64BE(offset);
        if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
          this.close();
          return;
        }
        len = Number(big);
        offset += 8;
      }
      let maskKey = null;
      if (masked) {
        if (buf.length < offset + 4) return;
        maskKey = buf.slice(offset, offset + 4);
        offset += 4;
      }
      if (buf.length < offset + len) return;

      let payload = buf.slice(offset, offset + len);
      if (maskKey) {
        const unmasked = Buffer.alloc(len);
        for (let i = 0; i < len; i++) {
          unmasked[i] = payload[i] ^ maskKey[i % 4];
        }
        payload = unmasked;
      }
      this.buffer = buf.slice(offset + len);

      if (opcode === 0x8) {
        // Close frame
        this._sendFrame(Buffer.alloc(0), 0x8, false);
        this.close();
        return;
      } else if (opcode === 0x9) {
        // Ping -> Pong
        this._sendFrame(payload, 0xA, false);
        continue;
      } else if (opcode === 0xA) {
        // Pong, ignore
        continue;
      } else if (opcode === 0x1 || opcode === 0x2) {
        if (this.dataHandler) this.dataHandler(payload);
      }
      // continuation frames (opcode 0) not fully handled; treat same as data
      else if (opcode === 0x0) {
        if (this.dataHandler) this.dataHandler(payload);
      }
    }
  }

  send(data) {
    if (this.closed) return;
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
    this._sendFrame(buf, 0x2, false);
  }

  _sendFrame(payload, opcode, fin = true) {
    if (this.socket.destroyed) return;
    const len = payload.length;
    let header;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[1] = len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[1] = 127;
      header.writeBigUInt64BE(BigInt(len), 2);
    }
    header[0] = (fin ? 0x80 : 0x00) | opcode;
    this.socket.write(Buffer.concat([header, payload]));
  }

  close() {
    if (this.closed) return;
    this.closed = true;
    try {
      this._sendFrame(Buffer.alloc(0), 0x8, true);
    } catch (e) { /* ignore */ }
    if (this.upstream) {
      this.upstream.destroy();
      this.upstream = null;
    }
    try {
      this.socket.end();
      this.socket.destroy();
    } catch (e) { /* ignore */ }
    if (this.closeHandler) {
      const fn = this.closeHandler;
      this.closeHandler = null;
      fn();
    }
  }
}

const server = http.createServer((req, res) => {
  const path = (req.url || '/').split('?')[0];
  if (path === '/' || path === '') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ok');
  } else if (path === '/sub') {
    if (SUB_CONTENT) {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(Buffer.from(SUB_CONTENT, 'utf8').toString('base64'));
    } else {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(Buffer.from('placeholder: SUB_CONTENT not set', 'utf8').toString('base64'));
    }
  } else if (GETIP_TOKEN && GETIP_JSON_B64 && path === `/getip-${GETIP_TOKEN}/config.json`) {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(Buffer.from(GETIP_JSON_B64, 'base64').toString('utf8'));
  } else if (GETIP_TOKEN && GETIP_JSON_B64 && path === `/getip-${GETIP_TOKEN}/nekobox.json`) {
    // NekoBox only resolves sing-box "outbounds" from a subscription and
    // ignores the newer "endpoints" section, so the GetIP WireGuard node
    // never showed up. Serve the same node in legacy outbound form.
    try {
      const cfg = JSON.parse(Buffer.from(GETIP_JSON_B64, 'base64').toString('utf8'));
      const ep = (cfg.endpoints || []).find((e) => e.type === 'wireguard');
      const peer = ep && ep.peers && ep.peers[0];
      if (!ep || !peer) throw new Error('no wireguard endpoint');
      const body = JSON.stringify({
        outbounds: [{
          type: 'wireguard',
          tag: 'GetIP-Taipei-100G',
          server: peer.address,
          server_port: peer.port,
          local_address: ep.address,
          private_key: ep.private_key,
          peer_public_key: peer.public_key,
          ...(peer.pre_shared_key ? { pre_shared_key: peer.pre_shared_key } : {}),
          ...(peer.reserved ? { reserved: peer.reserved } : {}),
          mtu: ep.mtu || 1280,
        }],
      });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(body);
    } catch (e) {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('config error');
    }
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found');
  }
});

server.on('upgrade', (req, socket) => {
  const path = (req.url || '/').split('?')[0];
  if (path !== '/ws') {
    socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
    socket.destroy();
    return;
  }
  handleUpgrade(req, socket);
});

server.listen(PORT, () => {
  console.log(`server listening on port ${PORT}`);
});
