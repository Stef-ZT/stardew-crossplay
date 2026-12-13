"""Stardew (Switch) Pia LDN packet crypto. Verified 2026-12-12 against a live capture.
See STARDEW_PIA_CRYPTO_SOLVED.txt for the full spec."""
import struct, zlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidTag

GAME_KEY = bytes.fromhex("dfdee0866dcf56473d6937eb565af048")
PIA_MAGIC = bytes.fromhex("32ab9864")

def aes_ecb(key, block):
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor(); return e.update(block) + e.finalize()

def session_key(ssid):
    """ssid = 16-byte networkId.sessionId (NetworkInfo offset 0x10)."""
    return aes_ecb(GAME_KEY, ssid)

def nonce(ssid, src_ip, header_nonce):
    """src_ip = sender's LAN IPv4 string or 4 bytes; header_nonce = 8 bytes from pkt @0x0d."""
    if isinstance(src_ip, str): src_ip = bytes(int(x) for x in src_ip.split("."))
    netid = zlib.crc32(ssid[1:16]) & 0xFFFFFFFF
    ipv = struct.unpack(">I", src_ip)[0]
    return struct.pack(">I", (netid ^ ipv) & 0xFFFFFFFF) + header_nonce

def decrypt(pkt, ssid, src_ip):
    """Decrypt one Pia LDN packet (bytes). Returns plaintext or None if tag/structure invalid."""
    if len(pkt) < 0x1D or pkt[:4] != PIA_MAGIC: return None
    hnonce = pkt[0x0D:0x15]; tag8 = pkt[0x15:0x1D]; ct = pkt[0x1D:]
    if len(ct) % 16 != 0 or not ct: return None
    sk = session_key(ssid); n = nonce(ssid, src_ip, hnonce)
    try:
        d = Cipher(algorithms.AES(sk), modes.GCM(n, tag8, min_tag_length=8)).decryptor()
        return d.update(ct) + d.finalize()
    except InvalidTag:
        return None

def _zstd_decompress(data):
    """Decompress a zstd frame using whatever is available (py3.14 builtin, or zstandard).
    Pia frames carry no content size, so the zstandard path must stream."""
    try:
        from compression import zstd as Z  # Python 3.14+
        return Z.decompress(data)
    except Exception:
        pass
    import io, zstandard as zstd  # pip install zstandard
    dctx = zstd.ZstdDecompressor()
    try:
        return dctx.decompress(data)            # works if frame has content size
    except zstd.ZstdError:
        return dctx.stream_reader(io.BytesIO(data)).read()   # no content size -> stream

def unpad_and_decompress(pt):
    """Strip 0xFF padding, zstd-decompress if it's a zstd frame; else return raw."""
    stripped = pt.rstrip(b"\xff")
    if stripped[:4] == bytes.fromhex("28b52ffd"):
        try:
            return ("zstd", _zstd_decompress(stripped))
        except Exception as e:
            return ("zstd-frame(decompress failed: %s)" % e, stripped)
    return ("raw", pt)


# ---------------------------------------------------------------------------
# Full peer API (header pack/unpack, encrypt, console-identical zstd framing).
# Built on `cryptography` and our verified spec.
# ---------------------------------------------------------------------------
ZSTD_MAGIC = bytes.fromhex("28b52ffd")
NONCE_OFF, TAG_OFF, CT_OFF = 13, 21, 29
try:
    import zstandard as _zstd
except ImportError:
    _zstd = None
HAVE_ZSTD = True  # py3.14 builtin or zstandard; decompress() handles either


class PiaHeader:
    __slots__ = ("dst", "src", "pktid", "nonce8", "enc", "flags", "footer")

    def __init__(self, dst, src, pktid=0, nonce8=b"\x00" * 8, enc=0x90, flags=0x50, footer=2):
        self.dst, self.src, self.pktid = dst, src, pktid
        self.nonce8, self.enc, self.flags, self.footer = nonce8, enc, flags, footer

    def pack(self):
        return (PIA_MAGIC + bytes([self.enc, self.flags])
                + self.dst.to_bytes(2, "big") + self.src.to_bytes(2, "big")
                + self.pktid.to_bytes(2, "big") + bytes([self.footer]) + self.nonce8)

    @classmethod
    def unpack(cls, dg):
        return cls(enc=dg[4], flags=dg[5], dst=int.from_bytes(dg[6:8], "big"),
                   src=int.from_bytes(dg[8:10], "big"), pktid=int.from_bytes(dg[10:12], "big"),
                   footer=dg[12], nonce8=dg[NONCE_OFF:TAG_OFF])


def _ip_be(ip):
    if isinstance(ip, (bytes, bytearray)):
        return int.from_bytes(bytes(ip), "big")
    return struct.unpack(">I", bytes(int(x) for x in ip.split(".")))[0]


def decompress(plaintext):
    """-> (app_bytes, was_compressed); stops at the frame end, past the 0xFF padding."""
    if plaintext[:4] != ZSTD_MAGIC:
        return plaintext, False
    try:
        return _zstd_decompress(plaintext.rstrip(b"\xff")), True
    except Exception:
        return plaintext, False


def _to_window_frame(frame, wd=0x18):
    """Rewrite a zstd frame header to the Switch's window-descriptor form (28b52ffd 00 18)."""
    if frame[:4] != ZSTD_MAGIC:
        return frame
    fhd = frame[4]
    if (fhd & 0x03) or (fhd & 0x04):
        return frame
    fcs_flag = fhd >> 6
    if fhd & 0x20:
        blocks = frame[5 + ((1, 2, 4, 8)[fcs_flag]):]
    else:
        if frame[5] > wd:
            return frame
        blocks = frame[6 + ((0, 2, 4, 8)[fcs_flag]):]
    return ZSTD_MAGIC + bytes([0x00, wd]) + blocks


def compress(app_bytes):
    """A zstd frame matching the console byte-for-byte (level 4); caller 0xFF-pads it."""
    if _zstd is not None:  # zstandard package (the PC path)
        return _to_window_frame(
            _zstd.ZstdCompressor(level=4, write_content_size=False).compress(app_bytes))
    try:                   # Python 3.14+ builtin
        from compression import zstd as Z
        return _to_window_frame(Z.compress(app_bytes, level=4))
    except Exception as e:
        raise RuntimeError("no zstd available for compress: %s" % e)


class PiaCrypto:
    """game_key defaults to Stardew's extracted key; pass ssid = networkId.sessionId (16 B)."""
    def __init__(self, ssid, game_key=GAME_KEY):
        self.ssid = bytes(ssid)
        self.session_key = aes_ecb(game_key, self.ssid)
        self.net_id = zlib.crc32(self.ssid[1:16]) & 0xFFFFFFFF

    def _nonce(self, src_ip, header_nonce8):
        four = (self.net_id ^ _ip_be(src_ip)) & 0xFFFFFFFF
        return four.to_bytes(4, "big") + bytes(header_nonce8)

    def decrypt(self, dg, src_ip):
        """-> plaintext (still zstd-wrapped) or None on auth failure; src_ip = sender's."""
        if len(dg) < CT_OFF or dg[:4] != PIA_MAGIC:
            return None
        n = self._nonce(src_ip, dg[NONCE_OFF:TAG_OFF])
        tag8 = dg[TAG_OFF:CT_OFF]
        ct = dg[CT_OFF:]
        try:
            d = Cipher(algorithms.AES(self.session_key),
                       modes.GCM(n, tag8, min_tag_length=8)).decryptor()
            return d.update(ct) + d.finalize()
        except InvalidTag:
            return None

    def encrypt(self, plaintext, src_ip, header):
        """header.nonce8 must be fresh per live packet. src_ip = our own IP."""
        n = self._nonce(src_ip, header.nonce8)
        e = Cipher(algorithms.AES(self.session_key), modes.GCM(n)).encryptor()
        ct = e.update(plaintext) + e.finalize()
        return header.pack() + e.tag[:8] + ct
