"""
DNScat3 protocol — shared constants and packet encode/decode.

Domain requirement: use a domain of 10 characters or fewer (e.g. 1337.codes, t.nl).
  FQDN = 214 + len(domain) chars.  With domain ≤ 10: 224 chars  <<  253 DNS limit.

Upstream  (client → server): data embedded in DNS query subdomains.
  FQDN format:  <hdr>.<chunk0>.<chunk1>.<chunk2>.<chunk3>.<domain>

  hdr  = 17 hex chars:  TSSSSSSSSQQQQCCCC
    T    = packet type   (1 hex char,  values 0x0-0x8)
    S    = session id    (8 hex chars, 4 bytes random)
    Q    = sequence num  (4 hex chars, 0-65535 per-channel, wraps)
    C    = channel id    (4 hex chars, 0=shell, 1-N=SOCKS5)

  chunk0-3 = base32-encoded ciphertext across 4 DNS labels.
  Each label: 48 chars (multiples of 8) → 30 raw bytes.
  4 labels  → 120 bytes ciphertext → 104 bytes plaintext (120 - 16 Poly1305 tag).

  Full FQDN with 10-char domain:
    17 + 1 + 48 + 1 + 48 + 1 + 48 + 1 + 48 + 1 + 10 = 224 chars  (< 253 limit ✓)

Downstream (server → client): raw binary in TXT record strings.
  Binary layout (9-byte header):
    byte 0:    ptype
    bytes 1-4: session id
    bytes 5-6: dn_seq (big-endian uint16, monotonic per session)
    bytes 7-8: channel_id (big-endian uint16)
    bytes 9+:  ciphertext (plaintext + 16-byte Poly1305 tag)

  With EDNS0 (udp_len=4096): up to 3800 bytes TXT
    max downstream plaintext = 3800 - 9 (hdr) - 16 (tag) = 3775 bytes/response

Compression:
  Upstream   (client → server): zstd if zstandard installed, else zlib level-1.
  Downstream (server → client): zlib level-1 always — Go client uses compress/zlib.
  maybe_decompress() detects zstd magic vs zlib header automatically.
"""

import base64
import struct
import zlib

try:
    import zstandard as _zstd
    _ZSTD_CCTX = _zstd.ZstdCompressor(level=1)
    _ZSTD_DCTX = _zstd.ZstdDecompressor()
    _USE_ZSTD   = True
except ImportError:
    _USE_ZSTD = False

# ── Domain constraint ─────────────────────────────────────────────────────────
MAX_DOMAIN_LEN = 10   # enforce at startup; keeps FQDN ≤ 224 chars

# ── Packet types ──────────────────────────────────────────────────────────────
T_HELLO    = 0x0  # session init:   payload = client X25519 pubkey (32 B), unencrypted
T_HELLOR   = 0x1  # server hello:   payload = server X25519 pubkey (32 B), unencrypted
T_DATA     = 0x2  # data chunk,     encrypted
T_ACK      = 0x3  # cumulative ack: payload = 2-byte up_ack (what server received)
T_FIN      = 0x4  # close session,  no payload
T_OPEN     = 0x5  # open channel:   encrypted ATYP(1)+addr+port(2); bidirectional
T_CLOSE    = 0x6  # close channel:  encrypted reason byte (0=normal 1=error)
T_OPEN_ACK = 0x7  # open ack:       encrypted status byte (0=ok 1=refused 2=unreachable); bidirectional

# ── Sizes ─────────────────────────────────────────────────────────────────────
WINDOW_SIZE        = 128
CONCURRENT         = 64
MAX_LABEL          = 63
LABELS_UP          = 4
B32_PER_LABEL      = 48                             # chars per label (multiple of 8)
_BYTES_PER_LABEL   = B32_PER_LABEL * 5 // 8        # 30 raw bytes per label
MAX_UP_CIPHERTEXT  = LABELS_UP * _BYTES_PER_LABEL   # 4 × 30 = 120
MAX_UP_PAYLOAD     = MAX_UP_CIPHERTEXT - 16         # 104  ← plaintext budget

EDNS0_UDP          = 4096
MAX_DOWN_TXT       = 3800                           # usable TXT bytes with EDNS0
MAX_DOWN_TXT_SMALL = 980                            # fallback without EDNS0
DN_HDR_SIZE        = 9                              # ptype(1)+session(4)+dn_seq(2)+channel(2)
MAX_DOWN_PAYLOAD       = MAX_DOWN_TXT       - DN_HDR_SIZE - 16  # 3775
MAX_DOWN_PAYLOAD_SMALL = MAX_DOWN_TXT_SMALL - DN_HDR_SIZE - 16  # ~955

HDR_HEX_LEN = 17   # chars in upstream header label: TSSSSSSSSQQQQCCCC
TTL          = 1    # DNS TTL — prevents caching

# SOCKS5 address types
ATYP_IPV4   = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6   = 0x04


# ── Encoding helpers ──────────────────────────────────────────────────────────

def b32enc(data: bytes) -> str:
    if not data:
        return ''
    return base64.b32encode(data).decode().lower().rstrip('=')


def b32dec(s: str) -> bytes:
    if not s:
        return b''
    s = s.upper()
    pad = (-len(s)) % 8
    return base64.b32decode(s + '=' * pad)


def validate_domain(domain: str):
    """Raise ValueError if domain exceeds MAX_DOMAIN_LEN characters."""
    d = domain.rstrip('.')
    if len(d) > MAX_DOMAIN_LEN:
        raise ValueError(
            f"domain '{d}' is {len(d)} chars — DNScat3 requires ≤ {MAX_DOMAIN_LEN} chars "
            f"(e.g. 1337.codes, t.nl).  Longer domains cause FQDN > 253 chars."
        )


# ── Upstream encode/decode ────────────────────────────────────────────────────

def encode_upstream(ptype: int, session: bytes, seq: int, channel: int,
                    payload: bytes) -> list[str]:
    """
    Encode one upstream packet into DNS label strings.
    Caller builds the FQDN:  '.'.join(labels) + '.' + domain
    payload is ciphertext (for DATA/OPEN), pubkey (for HELLO), or 2-byte ACK.
    Domain must be ≤ 10 chars (enforced by validate_domain at startup).
    """
    hdr = f"{ptype:01x}{session.hex()}{seq:04x}{channel:04x}"  # 17 chars
    labels = [hdr]
    for i in range(LABELS_UP):
        chunk = payload[i * _BYTES_PER_LABEL : (i + 1) * _BYTES_PER_LABEL]
        if not chunk:
            break
        labels.append(b32enc(chunk)[:B32_PER_LABEL])
    return labels


def decode_upstream(labels: list[str]) -> tuple[int, bytes, int, int, bytes]:
    """
    Parse upstream labels (domain suffix already stripped by caller).
    Returns (ptype, session, seq, channel, payload).
    """
    if not labels or len(labels[0]) < HDR_HEX_LEN:
        raise ValueError(f"header label too short: {labels[0]!r}")
    hdr     = labels[0]
    ptype   = int(hdr[0],    16)
    session = bytes.fromhex(hdr[1:9])
    seq     = int(hdr[9:13],  16)
    channel = int(hdr[13:17], 16)
    payload = b''.join(b32dec(lbl) for lbl in labels[1:] if lbl)
    return ptype, session, seq, channel, payload


# ── Downstream encode/decode ──────────────────────────────────────────────────

def encode_downstream(ptype: int, session: bytes, dn_seq: int, channel: int,
                      payload: bytes) -> bytes:
    hdr = bytes([ptype]) + session + struct.pack('>HH', dn_seq, channel)
    return hdr + payload


def decode_downstream(raw: bytes) -> tuple[int, bytes, int, int, bytes]:
    if len(raw) < DN_HDR_SIZE:
        raise ValueError(f"downstream packet too short: {len(raw)} bytes")
    ptype   = raw[0]
    session = raw[1:5]
    dn_seq, channel = struct.unpack('>HH', raw[5:9])
    payload = raw[9:]
    return ptype, session, dn_seq, channel, payload


def split_txt(data: bytes, chunk: int = 255) -> list[bytes]:
    return [data[i:i + chunk] for i in range(0, len(data), chunk)]


def join_txt(parts) -> bytes:
    return b''.join(p if isinstance(p, bytes) else p.encode() for p in parts)


# ── Compression ───────────────────────────────────────────────────────────────

def compress(data: bytes) -> bytes:
    """
    Compress data for upstream (client → server).
    Uses zstd when available (faster), falls back to zlib.
    Returns original if compressed form is larger.
    """
    if _USE_ZSTD:
        c = _ZSTD_CCTX.compress(data)
    else:
        c = zlib.compress(data, level=1)
    return c if len(c) < len(data) else data


def compress_zlib(data: bytes) -> bytes:
    """
    zlib-only compress — used for downstream (server → client) so that
    the Go client (which has no zstd) can always decompress.
    Returns original if compressed form is larger.
    """
    c = zlib.compress(data, level=1)
    return c if len(c) < len(data) else data


def maybe_decompress(data: bytes) -> bytes:
    """
    Decompress data; returns original bytes if not compressed.
    Detects zstd (magic \x28\xb5\x2f\xfd) and zlib (header 0x78xx) automatically.
    """
    if not data:
        return data
    # zstd magic: 0xFD2FB528 stored as LE → bytes \x28\xb5\x2f\xfd
    if _USE_ZSTD and len(data) >= 4 and data[:4] == b'\x28\xb5\x2f\xfd':
        try:
            return _ZSTD_DCTX.decompress(data)
        except Exception:
            return data
    try:
        return zlib.decompress(data)
    except zlib.error:
        return data
