import { DurableObject } from "cloudflare:workers";

export interface Env {
  LAN_SWITCH: DurableObjectNamespace<LanSwitch>;
  ROOM_PASSWORD?: string;
}

interface PeerMeta {
  ip: string;
  name: string;
  clientId: string;
  joinedAt: number;
  lastSeen: number;
}

const MSG_PACKET = 0x01;
const MSG_PEERS = 0x02;
const MSG_PING = 0x03;
const MSG_PONG = 0x04;
const MSG_PEER_PING = 0x06;
const MSG_PEER_PONG = 0x07;

const STALE_TIMEOUT_MS = 35_000;
const ALARM_INTERVAL_MS = 15_000;
const TOUCH_THROTTLE_MS = 3_000;

const encoder = new TextEncoder();

async function sha256Bytes(input: string): Promise<Uint8Array> {
  const data = encoder.encode(input);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(hash);
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = await sha256Bytes(input);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function ipBytesToString(bytes: Uint8Array, offset: number): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function isBroadcastOrMulticast(bytes: Uint8Array, offset: number): boolean {
  const b0 = bytes[offset];
  const b3 = bytes[offset + 3];
  if (b0 >= 224 && b0 <= 239) return true;
  if (b0 === 255 && bytes[offset + 1] === 255 && bytes[offset + 2] === 255 && b3 === 255) return true;
  if (b0 === 10 && bytes[offset + 1] === 66 && bytes[offset + 2] === 0 && b3 === 255) return true;
  return false;
}

function isValidLanIp(ip: string): boolean {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;
  if (parts[0] !== "10" || parts[1] !== "66" || parts[2] !== "0") return false;
  const last = Number(parts[3]);
  return Number.isInteger(last) && last >= 1 && last <= 254;
}

function isMetaStale(meta: PeerMeta | null | undefined, now: number, timeoutMs = STALE_TIMEOUT_MS): boolean {
  if (!meta) return true;
  if (typeof meta.lastSeen !== "number" || !Number.isFinite(meta.lastSeen)) return true;
  return now - meta.lastSeen > timeoutMs;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/" || url.pathname === "/ping") {
      const cf = (request as Request & { cf?: { colo?: string } }).cf;
      return Response.json({
        ok: true,
        service: "cflan-switch",
        version: "1.3.2",
        colo: cf?.colo ?? "unknown",
        ts: Date.now(),
      });
    }

    if (url.pathname === "/ws" || url.pathname === "/reset") {
      const authHeader = request.headers.get("Authorization") || "";
      const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
      const password = bearer || url.searchParams.get("password") || "";

      if (!password) {
        return new Response("Missing password", { status: 401 });
      }

      if (env.ROOM_PASSWORD && password !== env.ROOM_PASSWORD) {
        return new Response("Invalid password", { status: 403 });
      }

      const roomHash = await sha256Hex(`cflan-room:${password}`);
      const id = env.LAN_SWITCH.idFromName(roomHash);
      const stub = env.LAN_SWITCH.get(id, { locationHint: "eeur" });

      if (url.pathname === "/ws" && request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket Upgrade", { status: 426 });
      }

      return stub.fetch(request);
    }

    return new Response("Not Found", { status: 404 });
  },
};

export class LanSwitch extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/reset") {
      let closed = 0;
      for (const ws of this.ctx.getWebSockets()) {
        try {
          ws.close(1000, "Room reset");
        } catch {
          // ignore
        }
        closed++;
      }
      return Response.json({ ok: true, cleared: closed });
    }

    const rawName = (url.searchParams.get("name") || "Player").trim().slice(0, 32);
    const name = rawName || "Player";
    const clientId = (url.searchParams.get("clientId") || name).trim().slice(0, 64);
    const requestedIp = (url.searchParams.get("ip") || "").trim();
    const now = Date.now();

    let reusedIp: string | null = null;
    const closingSockets = new Set<WebSocket>();

    for (const existing of this.ctx.getWebSockets()) {
      const meta = existing.deserializeAttachment() as PeerMeta | null;
      if (!meta || isMetaStale(meta, now)) {
        closingSockets.add(existing);
        try {
          existing.close(1000, "Inactive timeout");
        } catch {
          // ignore
        }
        continue;
      }

      const isSameClient = meta.clientId === clientId;
      const isStaleSameName = meta.name === name && now - meta.lastSeen > 4_000;

      if (isSameClient || isStaleSameName) {
        reusedIp = meta.ip;
        closingSockets.add(existing);
        try {
          existing.close(1000, "Replaced by new connection");
        } catch {
          // ignore
        }
      }
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    // Derive deterministic static IP from clientId (range 10.66.0.10..250) so peers never swap IPs
    const idHash = await sha256Bytes(`cflan-ip:${clientId}`);
    const deterministicOctet = 10 + (((idHash[0] << 8) | idHash[1]) % 241);
    const deterministicIp = `10.66.0.${deterministicOctet}`;
    const preferredIp = isValidLanIp(requestedIp) ? requestedIp : (reusedIp ?? deterministicIp);

    const assignedIp = this.allocateIp(preferredIp, deterministicOctet, closingSockets);
    if (!assignedIp) {
      return new Response("Virtual LAN is full (max 254 peers)", { status: 503 });
    }

    const meta: PeerMeta = {
      ip: assignedIp,
      name,
      clientId,
      joinedAt: now,
      lastSeen: now,
    };

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(meta);

    await this.ensureAlarm();
    this.broadcastPeers(closingSockets);

    return new Response(null, { status: 101, webSocket: client });
  }

  private async ensureAlarm(): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (current === null) {
      await this.ctx.storage.setAlarm(Date.now() + ALARM_INTERVAL_MS);
    }
  }

  async alarm(): Promise<void> {
    const now = Date.now();
    const closingSockets = new Set<WebSocket>();
    let remaining = 0;

    for (const ws of this.ctx.getWebSockets()) {
      const meta = ws.deserializeAttachment() as PeerMeta | null;
      if (isMetaStale(meta, now)) {
        closingSockets.add(ws);
        try {
          ws.close(1000, "Inactive timeout");
        } catch {
          // ignore
        }
      } else {
        remaining++;
      }
    }

    if (closingSockets.size > 0) {
      this.broadcastPeers(closingSockets);
    }

    if (remaining > 0) {
      await this.ctx.storage.setAlarm(now + ALARM_INTERVAL_MS);
    }
  }

  private allocateIp(preferredIp: string, startOctet: number, skip: Set<WebSocket>): string | null {
    const used = new Set<string>();
    for (const ws of this.ctx.getWebSockets()) {
      if (skip.has(ws) || ws.readyState !== WebSocket.OPEN) continue;
      const meta = ws.deserializeAttachment() as PeerMeta | null;
      if (meta?.ip) used.add(meta.ip);
    }

    if (preferredIp && !used.has(preferredIp)) {
      return preferredIp;
    }

    for (let offset = 0; offset < 241; offset++) {
      const octet = 10 + ((startOctet - 10 + offset) % 241);
      const candidate = `10.66.0.${octet}`;
      if (!used.has(candidate)) return candidate;
    }

    for (let i = 1; i <= 254; i++) {
      const candidate = `10.66.0.${i}`;
      if (!used.has(candidate)) return candidate;
    }
    return null;
  }

  private broadcastPeers(skip: Set<WebSocket> = new Set()): void {
    const now = Date.now();
    const sockets = this.ctx
      .getWebSockets()
      .filter((ws) => !skip.has(ws) && ws.readyState === WebSocket.OPEN);

    const peers: Array<{ ip: string; name: string; joinedAt: number }> = [];

    for (const ws of sockets) {
      const meta = ws.deserializeAttachment() as PeerMeta | null;
      if (meta && !isMetaStale(meta, now)) {
        peers.push({
          ip: meta.ip,
          name: meta.name,
          joinedAt: meta.joinedAt,
        });
      }
    }
    peers.sort((a, b) => a.joinedAt - b.joinedAt);

    for (const ws of sockets) {
      const meta = ws.deserializeAttachment() as PeerMeta | null;
      if (!meta || isMetaStale(meta, now)) continue;
      const payload = encoder.encode(
        JSON.stringify({
          selfIp: meta.ip,
          peers,
        })
      );
      const frame = new Uint8Array(1 + payload.length);
      frame[0] = MSG_PEERS;
      frame.set(payload, 1);
      try {
        ws.send(frame);
      } catch {
        // Ignore broken sockets; alarm/close cleans them up.
      }
    }
  }

  private touchPeer(ws: WebSocket, meta: PeerMeta): void {
    const now = Date.now();
    if (typeof meta.lastSeen !== "number" || now - meta.lastSeen >= TOUCH_THROTTLE_MS) {
      meta.lastSeen = now;
      ws.serializeAttachment(meta);
    }
  }

  async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string): Promise<void> {
    if (typeof message === "string") return;

    const bytes = new Uint8Array(message);
    if (bytes.length < 2) return;

    const senderMeta = ws.deserializeAttachment() as PeerMeta | null;
    if (!senderMeta) return;

    const msgType = bytes[0];

    if (msgType === MSG_PING) {
      senderMeta.lastSeen = Date.now();
      ws.serializeAttachment(senderMeta);

      const pong = new Uint8Array(bytes.length);
      pong.set(bytes);
      pong[0] = MSG_PONG;
      try {
        ws.send(pong);
      } catch {
        // ignore
      }
      return;
    }

    if (msgType === MSG_PEER_PING || msgType === MSG_PEER_PONG) {
      if (bytes.length !== 17) return;
      this.touchPeer(ws, senderMeta);

      const srcIp = ipBytesToString(bytes, 5);
      if (srcIp !== senderMeta.ip) return;

      const dstIp = ipBytesToString(bytes, 1);
      for (const target of this.ctx.getWebSockets()) {
        if (target === ws || target.readyState !== WebSocket.OPEN) continue;
        const targetMeta = target.deserializeAttachment() as PeerMeta | null;
        if (targetMeta && targetMeta.ip === dstIp) {
          try {
            target.send(bytes);
          } catch {
            // ignore
          }
          break;
        }
      }
      return;
    }

    if (msgType === MSG_PACKET) {
      if (bytes.length < 21) return;
      const version = bytes[1] >> 4;
      if (version !== 4) return;

      this.touchPeer(ws, senderMeta);

      const srcIp = ipBytesToString(bytes, 13);
      if (srcIp !== senderMeta.ip) return;

      const broadcast = isBroadcastOrMulticast(bytes, 17);
      const dstIp = broadcast ? "" : ipBytesToString(bytes, 17);

      for (const target of this.ctx.getWebSockets()) {
        if (target === ws || target.readyState !== WebSocket.OPEN) continue;
        if (broadcast) {
          try {
            target.send(bytes);
          } catch {
            // ignore
          }
        } else {
          const targetMeta = target.deserializeAttachment() as PeerMeta | null;
          if (targetMeta && targetMeta.ip === dstIp) {
            try {
              target.send(bytes);
            } catch {
              // ignore
            }
            break;
          }
        }
      }
    }
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    try {
      ws.close();
    } catch {
      // ignore
    }
    this.broadcastPeers(new Set([ws]));
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close();
    } catch {
      // ignore
    }
    this.broadcastPeers(new Set([ws]));
  }
}
