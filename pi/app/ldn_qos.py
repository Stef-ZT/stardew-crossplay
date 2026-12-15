"""QoS data (802.11 subtype 8) for the radio host. With the real host association response (WMM) the
consoles send their unicast LDN traffic as QoS data; kinnay ldn only parses subtype 0 and drops it.
CCMP over QoS frames: the AAD carries the masked QoS control and the nonce the TID (802.11-2016 12.5.3.3)."""
from Crypto.Cipher import AES


def qos_decode(raw, key):
    """raw 802.11 QoS data frame (no FCS) -> (a1, a2, a3, protected, plaintext LLC body). Raises on MIC failure."""
    flags = raw[1]
    a4 = (flags & 3) == 3
    hdr = 24 + (6 if a4 else 0)
    qc = raw[hdr:hdr + 2]
    body = raw[hdr + 2 + (4 if flags & 0x80 else 0):]
    a1, a2, a3 = raw[4:10], raw[10:16], raw[16:22]
    if flags & 0x40:
        ccmp, ct, mic = body[:8], body[8:-8], body[-8:]
        pn = bytes([ccmp[7], ccmp[6], ccmp[5], ccmp[4], ccmp[1], ccmp[0]])
        nonce = bytes([qc[0] & 0x0F]) + a2 + pn
        aad = (bytes([raw[0] & 0x8F, (flags & 0x47) | 0x40]) + raw[4:22] + bytes([raw[22] & 0x0F, 0])
               + (raw[24:30] if a4 else b"") + bytes([qc[0] & 0x0F, 0]))
        c = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=8)
        c.update(aad)
        body = c.decrypt_and_verify(ct, mic)
    return a1, a2, a3, bool(flags & 0x40), body


def qos_encode(da, bssid, sa, llc, key, pn, seq, key_id=0, tid=0, duration=0, tods=False):
    """A QoS data frame like real Stardew consoles send: fromDS host -> station (a1=da a2=bssid a3=sa) or,
    with tods, station -> host (a1=bssid a2=sa a3=da). CCMP, QoS control TID."""
    fc0, flags = 0x88, (0x41 if tods else 0x42)   # QoS data; toDS/fromDS + protected
    a1, a2, a3 = (bssid, sa, da) if tods else (da, bssid, sa)
    hdr = bytes([fc0, flags]) + duration.to_bytes(2, "little") + a1 + a2 + a3 + ((seq & 0xFFF) << 4).to_bytes(2, "little")
    qc = bytes([tid & 0x0F, 0])
    p = pn.to_bytes(6, "big")                     # PN5..PN0
    ccmp = bytes([p[5], p[4], 0, 0x20 | (key_id << 6), p[3], p[2], p[1], p[0]])
    nonce = bytes([tid & 0x0F]) + a2 + p
    aad = bytes([fc0 & 0x8F, (flags & 0x47) | 0x40]) + a1 + a2 + a3 + b"\x00\x00" + qc
    c = AES.new(key, AES.MODE_CCM, nonce=nonce, mac_len=8)
    c.update(aad)
    ct, mic = c.encrypt_and_digest(llc)
    return hdr + qc + ccmp + ct + mic
