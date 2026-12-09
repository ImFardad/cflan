import { DurableObject } from "cloudflare:workers";

export interface Env {
  LAN_SWITCH: DurableObjectNamespace<LanSwitch>;
  ROOM_PASSWORD?: string;
}

interface PeerMeta {
  ip: string;
  name: string;
  joinedAt: number;
}

const MSG_PACKET = 0x01;
const MSG_PEERS = 0x02;
const MSG_PING = 0x03;
const MSG_PONG = 0x04;

const encoder = new TextEncoder();

async function sha256Hex(input: string): Promise<string> {
  const data = encoder.encode(input);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function ipBytesToString(bytes: Uint8Array, offset: number): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function isBroadcastOrMulticast(bytes: Uint8Array, offset: number): boolean {
  const b0 = bytes[offset];
  const b3 = bytes[offset + 3];
  // 255.255.255.255 or 10.66.0.255 or multicast 224.0.0.0/4
  if (b0 >= 224 && b0 <= 239) return true;
  if (b0 === 255 && bytes[offset + 1] === 255 && bytes[offset + 2] === 255 && b3 === 255) return true;
  if (b0 === 10 && bytes[offset + 1] === 66 && bytes[offset + 2] === 0 && b3 === 255) return true;
  return false;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/" || url.pathname === "/ping") {
      return Response.json({
        ok: true,
        service: "cflan-switch",
        ts: Date.now(),
      });
    }

    if (url.pathname === "/ws") {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket Upgrade", { status: 426 });
      }

      const authHeader = request.headers.get("Authorization") || "";
      const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
      const password = bearer || url.searchParams.get("password") || "";

      if (!password) {
        return new Response("Missing password", { status: 401 });
      }

      if (env.ROOM_PASSWORD && password !== env.ROOM_PASSWORD) {
        return new Response("Invalid password", { status: 403 });
      }

      // Derive isolated room ID from password so even without a global secret,
      // only peers with the same password share a virtual LAN.
      const roomHash = await sha256Hex(`cflan-room:${password}`);
      const id = env.LAN_SWITCH.idFromName(roomHash);
      const stub = env.LAN_SWITCH.get(id, { locationHint: "eeur" });

      return stub.fetch(request);
    }

    return new Response("Not Found", { status: 404 });
  },
};

export class LanSwitch extends DurableObject<Env> {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const rawName = (url.searchParams.get("name") || "Player").trim().slice(0, 32);
    const name = rawName || "Player";

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const assignedIp = this.allocateIp();
    if (!assignedIp) {
      return new Response("Virtual LAN is full (max 254 peers)", { status: 503 });
    }

    const meta: PeerMeta = {
      ip: assignedIp,
      name,
      joinedAt: Date.now(),
    };

    this.ctx.acceptWebSocket(server);
    server.serializeAttachment(meta);

    this.broadcastPeers();

    return new Response(null, { status: 101, webSocket: client });
  }

  private allocateIp(): string | null {
    const used = new Set<string>();
    for (const ws of this.ctx.getWebSockets()) {
      const meta = ws.deserializeAttachment() as PeerMeta | null;
      if (meta?.ip) used.add(meta.ip);
    }
    for (let i = 1; i <= 254; i++) {
      const candidate = `10.66.0.${i}`;
      if (!used.has(candidate)) return candidate;
    }
    return null;
  }

  private broadcastPeers(): void {
    const sockets = this.ctx.getWebSockets();
    const peers: PeerMeta[] = [];
    for (const ws of sockets) {
      const meta = ws.deserializeAttachment() as PeerMeta | null;
      if (meta) peers.push(meta);
    }
    peers.sort((a, b) => a.joinedAt - b.joinedAt);

    for (const ws of sockets) {
      const meta = ws.deserializeAttachment() as PeerMeta | null;
      if (!meta) continue;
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
        // Ignore broken sockets; close handler cleans them up.
      }
    }
  }

  async webSocketMessage(ws: WebSocket, message: ArrayBuffer | string): Promise<void> {
    if (typeof message === "string") return;

    const bytes = new Uint8Array(message);
    if (bytes.length < 2) return;

    const msgType = bytes[0];

    if (msgType === MSG_PING) {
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

    if (msgType === MSG_PACKET) {
      // Minimum IPv4 header is 20 bytes (+ 1 byte framing header = 21)
      if (bytes.length < 21) return;
      const version = bytes[1] >> 4;
      if (version !== 4) return;

      const senderMeta = ws.deserializeAttachment() as PeerMeta | null;
      if (!senderMeta) return;

      // Enforce source IP spoofing check: packet src IP (offset 1+12..15) must match senderMeta.ip
      const srcIp = ipBytesToString(bytes, 13);
      if (srcIp !== senderMeta.ip) return;

      const broadcast = isBroadcastOrMulticast(bytes, 17);
      const dstIp = broadcast ? "" : ipBytesToString(bytes, 17);

      for (const target of this.ctx.getWebSockets()) {
        if (target === ws) continue;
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
    this.broadcastPeers();
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close();
    } catch {
      // ignore
    }
    this.broadcastPeers();
  }
}
