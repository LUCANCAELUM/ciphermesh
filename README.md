# CipherMesh

A serverless, peer-to-peer encrypted chat web app built for zero middleman routing and strong operational security.

There is no central chat server between peers. Messages and compressed images travel directly over encrypted peer-to-peer data channels. Public Nostr relays (`wss://`) handle only blind, hashed signaling handshakes.

---

## How it works

### 1. No server in the middle
Peers talk to each other directly over WebRTC data channels. Nothing about the conversation is routed through, stored on, or forwarded by a chat server.

### 2. Layered encryption
Every packet is protected from the moment a message or image is created until it arrives.

| Layer | What it does |
|---|---|
| **AES-256-GCM** | Each payload is encrypted client-side before it leaves the device. |
| **PBKDF2-derived key** | The encryption key is derived with PBKDF2. |
| **Fresh IV per message** | Every message gets a new initialization vector. |
| **Authentication tag** | Tampered or mismatched packets fail verification and are silently dropped. |
| **DTLS** | WebRTC peer-to-peer traffic travels inside DTLS. |
| **HTTPS** | The app itself is served over HTTPS. |

Even if packets are intercepted mid-flight, their contents stay unreadable and tamper-evident.

### 3. Blind signaling
To find each other, peers use public Nostr relays over WSS. Room discovery uses a **SHA-256 hashed topic**, so the relays see only a hash. They never see names or messages. Once peers connect, the relays are no longer involved.

```
 You ──┐                                 ┌── Them
       │   hashed topic (SHA-256)        │
       └──────►  Nostr relays (wss://) ◄─┘      signaling only
       │                                 │
       └═══ WebRTC data channel (DTLS) ══┘      messages + images,
                AES-256-GCM payloads             direct and encrypted
```

---

## Tech summary

- AES-256-GCM, PBKDF2 key derivation, per-message IV, authentication tag
- SHA-256 hashed room topic
- Nostr public relays over WSS for signaling
- WebRTC data channels inside DTLS for messages and compressed images
- Delivered as a web app over HTTPS
