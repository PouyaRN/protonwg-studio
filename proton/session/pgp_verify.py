"""Pure-Python OpenPGP Ed25519 signature verification using ``cryptography``."""

from __future__ import annotations

import base64
import binascii
import bz2
import hashlib
import zlib
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ED25519_OID = bytes.fromhex("2b06010401da470f01")  # 1.3.6.1.4.1.11591.15.1
HASH_ALGOS: dict[int, Callable[[bytes], "hashlib._Hash"]] = {
    8: hashlib.sha256,
    9: hashlib.sha384,
    10: hashlib.sha512,
    11: hashlib.sha224,
}


def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _decode_armor_block(lines: list[str], begin_header: str, end_header: str) -> bytes:
    start_idx = None
    for idx, line in enumerate(lines):
        if line.strip() == begin_header:
            start_idx = idx
            break
    if start_idx is None:
        raise ValueError(f"Missing OpenPGP armor header: {begin_header}")

    i = start_idx + 1
    while i < len(lines) and lines[i].strip() != "":
        i += 1
    if i >= len(lines):
        raise ValueError(f"Malformed OpenPGP armor block (missing blank line after {begin_header})")
    i += 1  # skip blank line

    b64_parts: list[str] = []
    crc_line: str | None = None
    end_idx = None
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped == end_header:
            end_idx = i
            break
        if stripped.startswith("="):
            crc_line = stripped[1:]
        elif stripped:
            b64_parts.append(stripped)
        i += 1

    if end_idx is None:
        raise ValueError(f"Missing OpenPGP armor footer: {end_header}")

    try:
        raw = base64.b64decode("".join(b64_parts), validate=True)
    except binascii.Error as exc:
        raise ValueError("Invalid base64 in OpenPGP armor block") from exc

    if crc_line is not None:
        try:
            expected_crc = int.from_bytes(base64.b64decode(crc_line, validate=True), "big")
        except binascii.Error as exc:
            raise ValueError("Invalid CRC24 checksum encoding in OpenPGP armor") from exc
        if _crc24(raw) != expected_crc:
            raise ValueError("OpenPGP armor CRC24 checksum mismatch")

    return raw


def _parse_packets(data: bytes) -> list[tuple[int, bytes]]:
    packets: list[tuple[int, bytes]] = []
    i = 0
    total = len(data)
    while i < total:
        hdr = data[i]
        i += 1
        if not (hdr & 0x80):
            raise ValueError("Invalid OpenPGP packet header bit")

        if hdr & 0x40:
            tag = hdr & 0x3F
            chunks: list[bytes] = []
            while True:
                if i >= total:
                    raise ValueError("Truncated new-format OpenPGP packet length")
                first = data[i]
                i += 1
                if first < 192:
                    length = first
                    partial = False
                elif first <= 223:
                    if i >= total:
                        raise ValueError("Truncated 2-octet OpenPGP packet length")
                    length = ((first - 192) << 8) + data[i] + 192
                    i += 1
                    partial = False
                elif first == 255:
                    if i + 4 > total:
                        raise ValueError("Truncated 5-octet OpenPGP packet length")
                    length = int.from_bytes(data[i : i + 4], "big")
                    i += 4
                    partial = False
                else:
                    length = 1 << (first & 0x1F)
                    partial = True

                if i + length > total:
                    raise ValueError("Truncated OpenPGP packet body")
                chunks.append(data[i : i + length])
                i += length
                if not partial:
                    break
            body = b"".join(chunks)
        else:
            tag = (hdr >> 2) & 0x0F
            lt = hdr & 0x03
            if lt == 3:
                body = data[i:]
                i = total
            else:
                nbytes = 1 << lt
                if i + nbytes > total:
                    raise ValueError("Truncated old-format OpenPGP packet length")
                length = int.from_bytes(data[i : i + nbytes], "big")
                i += nbytes
                if i + length > total:
                    raise ValueError("Truncated old-format OpenPGP packet body")
                body = data[i : i + length]
                i += length

        if tag == 8:
            if not body:
                raise ValueError("Empty OpenPGP compressed data packet")
            algo = body[0]
            comp = body[1:]
            if algo == 0:
                decomp = comp
            elif algo == 1:
                decomp = zlib.decompress(comp, -15)
            elif algo == 2:
                decomp = zlib.decompress(comp)
            elif algo == 3:
                decomp = bz2.decompress(comp)
            else:
                raise ValueError(f"Unsupported OpenPGP compression algorithm: {algo}")
            packets.extend(_parse_packets(decomp))
        else:
            packets.append((tag, body))
    return packets


def _read_mpi(buf: bytes, pos: int) -> tuple[bytes, int]:
    if pos + 2 > len(buf):
        raise ValueError("Truncated MPI header")
    bits = int.from_bytes(buf[pos : pos + 2], "big")
    pos += 2
    nbytes = (bits + 7) // 8
    if pos + nbytes > len(buf):
        raise ValueError("Truncated MPI body")
    return buf[pos : pos + nbytes], pos + nbytes


def _parse_subpackets(buf: bytes) -> list[tuple[int, bytes]]:
    subpackets: list[tuple[int, bytes]] = []
    i = 0
    total = len(buf)
    while i < total:
        first = buf[i]
        i += 1
        if first < 192:
            length = first
        elif first < 255:
            if i >= total:
                raise ValueError("Truncated OpenPGP subpacket length")
            length = ((first - 192) << 8) + buf[i] + 192
            i += 1
        else:
            if i + 4 > total:
                raise ValueError("Truncated 5-octet OpenPGP subpacket length")
            length = int.from_bytes(buf[i : i + 4], "big")
            i += 4

        if length < 1 or i + length > total:
            raise ValueError("Invalid OpenPGP subpacket length")
        sub_type = buf[i] & 0x7F
        sub_data = buf[i + 1 : i + length]
        subpackets.append((sub_type, sub_data))
        i += length
    return subpackets


def extract_ed25519_public_key(armored_key: str, expected_fingerprint: str) -> tuple[Ed25519PublicKey, bytes]:
    """Parse an ASCII-armored Ed25519 OpenPGP public key and verify its V4 SHA-1 fingerprint."""
    lines = armored_key.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    raw = _decode_armor_block(lines, "-----BEGIN PGP PUBLIC KEY BLOCK-----", "-----END PGP PUBLIC KEY BLOCK-----")
    packets = _parse_packets(raw)

    pk_body = next((body for tag, body in packets if tag == 6), None)
    if pk_body is None or len(pk_body) < 10:
        raise ValueError("No valid primary public key packet found")

    fp_bytes = hashlib.sha1(b"\x99" + len(pk_body).to_bytes(2, "big") + pk_body).digest()
    if fp_bytes.hex() != expected_fingerprint.strip().lower():
        raise ValueError("Public key fingerprint mismatch")

    version = pk_body[0]
    pub_algo = pk_body[5]
    if version != 4 or pub_algo != 22:
        raise ValueError(f"Unsupported OpenPGP key version/algorithm: v{version}, algo={pub_algo}")

    oid_len = pk_body[6]
    if 7 + oid_len > len(pk_body):
        raise ValueError("Truncated Ed25519 curve OID")
    oid = pk_body[7 : 7 + oid_len]
    if oid != ED25519_OID:
        raise ValueError(f"Unexpected EdDSA curve OID: {oid.hex()}")

    q_bytes, _ = _read_mpi(pk_body, 7 + oid_len)
    if len(q_bytes) != 33 or q_bytes[0] != 0x40:
        raise ValueError("Invalid Ed25519 point encoding in OpenPGP public key")

    return Ed25519PublicKey.from_public_bytes(q_bytes[1:]), fp_bytes


def _verify_v4_ed25519_signature(
    sig_body: bytes,
    signed_data: bytes,
    pub_key: Ed25519PublicKey,
    expected_fp: bytes,
) -> None:
    if len(sig_body) < 8:
        raise ValueError("Truncated OpenPGP signature packet")

    version = sig_body[0]
    sig_type = sig_body[1]
    pub_algo = sig_body[2]
    hash_algo = sig_body[3]

    if version != 4 or sig_type not in (0x00, 0x01) or pub_algo != 22 or hash_algo not in HASH_ALGOS:
        raise ValueError(
            f"Unsupported OpenPGP signature parameters: v{version}, type={sig_type:#x}, algo={pub_algo}, hash={hash_algo}"
        )

    hashed_len = int.from_bytes(sig_body[4:6], "big")
    hashed_end = 6 + hashed_len
    if hashed_end + 2 > len(sig_body):
        raise ValueError("Truncated OpenPGP hashed subpackets")
    hashed_subs = _parse_subpackets(sig_body[6:hashed_end])

    unhashed_len = int.from_bytes(sig_body[hashed_end : hashed_end + 2], "big")
    unhashed_start = hashed_end + 2
    unhashed_end = unhashed_start + unhashed_len
    if unhashed_end + 2 > len(sig_body):
        raise ValueError("Truncated OpenPGP unhashed subpackets")
    unhashed_subs = _parse_subpackets(sig_body[unhashed_start:unhashed_end])

    for sub_type, sub_data in hashed_subs + unhashed_subs:
        if sub_type == 33:  # Issuer Fingerprint
            if len(sub_data) != 21 or sub_data[0] != 4 or sub_data[1:] != expected_fp:
                raise ValueError("Signature issuer fingerprint does not match trusted key")
        elif sub_type == 16:  # Issuer Key ID
            if sub_data != expected_fp[-8:]:
                raise ValueError("Signature issuer key ID does not match trusted key")

    left16 = sig_body[unhashed_end : unhashed_end + 2]
    pos = unhashed_end + 2
    r_bytes, pos = _read_mpi(sig_body, pos)
    s_bytes, pos = _read_mpi(sig_body, pos)
    if len(r_bytes) > 32 or len(s_bytes) > 32:
        raise ValueError("Invalid Ed25519 signature scalar length")

    sig_header = sig_body[:hashed_end]
    trailer = b"\x04\xff" + len(sig_header).to_bytes(4, "big")
    digest = HASH_ALGOS[hash_algo](signed_data + sig_header + trailer).digest()

    if digest[:2] != left16:
        raise ValueError("OpenPGP signature hash prefix mismatch")

    sig_64 = r_bytes.rjust(32, b"\x00") + s_bytes.rjust(32, b"\x00")
    try:
        pub_key.verify(sig_64, digest)
    except InvalidSignature as exc:
        raise ValueError("Ed25519 signature verification failed") from exc


def verify_armored_ed25519_message(armored_message: str, armored_key: str, expected_fingerprint: str) -> bytes:
    """Verify an ASCII-armored Ed25519 signed message (clearsigned or binary) and return its payload."""
    pub_key, fp_bytes = extract_ed25519_public_key(armored_key, expected_fingerprint)
    lines = armored_message.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    if any(line.strip() == "-----BEGIN PGP SIGNED MESSAGE-----" for line in lines):
        begin_idx = next(i for i, line in enumerate(lines) if line.strip() == "-----BEGIN PGP SIGNED MESSAGE-----")
        i = begin_idx + 1
        while i < len(lines) and lines[i].strip(" \t") != "":
            i += 1
        if i >= len(lines):
            raise ValueError("Malformed clearsigned PGP message (missing header separator)")
        i += 1

        sig_start = None
        for idx in range(i, len(lines)):
            if lines[idx].strip() == "-----BEGIN PGP SIGNATURE-----":
                sig_start = idx
                break
        if sig_start is None:
            raise ValueError("Missing -----BEGIN PGP SIGNATURE----- block")

        raw_body_lines = lines[i:sig_start]
        unescaped_lines = [line[2:] if line.startswith("- ") else line for line in raw_body_lines]
        signed_data = b"\r\n".join(line.rstrip(" \t").encode("utf-8") for line in unescaped_lines)

        sig_raw = _decode_armor_block(
            lines[sig_start:],
            "-----BEGIN PGP SIGNATURE-----",
            "-----END PGP SIGNATURE-----",
        )
        sig_packets = _parse_packets(sig_raw)
        sig_body = next((body for tag, body in sig_packets if tag == 2), None)
        if sig_body is None:
            raise ValueError("No OpenPGP signature packet found")
        if len(sig_body) < 2 or sig_body[1] != 0x01:
            raise ValueError("Clearsigned message requires canonical text signature (type 0x01)")

        _verify_v4_ed25519_signature(sig_body, signed_data, pub_key, fp_bytes)
        return "\n".join(unescaped_lines).encode("utf-8")

    raw_msg = _decode_armor_block(lines, "-----BEGIN PGP MESSAGE-----", "-----END PGP MESSAGE-----")
    packets = _parse_packets(raw_msg)
    lit_body = next((body for tag, body in packets if tag == 11), None)
    sig_body = next((body for tag, body in packets if tag == 2), None)
    if lit_body is None or sig_body is None or len(lit_body) < 6:
        raise ValueError("Signed PGP message missing literal data or signature packet")

    fn_len = lit_body[1]
    payload_offset = 2 + fn_len + 4
    if payload_offset > len(lit_body):
        raise ValueError("Malformed OpenPGP literal data packet")
    payload = lit_body[payload_offset:]

    sig_type = sig_body[1] if len(sig_body) > 1 else -1
    if sig_type == 0x01:
        signed_data = payload.replace(b"\r\n", b"\n").replace(b"\r", b"\n").replace(b"\n", b"\r\n")
    else:
        signed_data = payload

    _verify_v4_ed25519_signature(sig_body, signed_data, pub_key, fp_bytes)
    return payload
