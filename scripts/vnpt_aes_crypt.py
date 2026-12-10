import sys
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

KEY = b"LOpBGexFR1UeWmqos8C5Bw5lEJeA425k"
IV = b"vCslVk0Gv2GBb2O5"

ENCRYPT_SEGMENT_SIZE = 0x400
DECRYPT_SEGMENT_SIZE = 0x410


def decrypt_file(data: bytes) -> bytes:
    if len(KEY) != 32:
        raise ValueError("AES-256 key must be 32 bytes")

    if len(IV) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")

    if len(data) % AES.block_size:
        raise ValueError("Ciphertext size is not a multiple of 16")

    output = bytearray()

    total = (len(data) + DECRYPT_SEGMENT_SIZE - 1) // DECRYPT_SEGMENT_SIZE

    for index, offset in enumerate(range(0, len(data), DECRYPT_SEGMENT_SIZE), start=1):
        segment = data[offset : offset + DECRYPT_SEGMENT_SIZE]

        if len(segment) % AES.block_size:
            raise ValueError(f"Segment at {offset:#x} is not block-aligned")

        cipher = AES.new(KEY, AES.MODE_CBC, IV)
        decrypted = cipher.decrypt(segment)

        try:
            decrypted = unpad(decrypted, AES.block_size)
        except ValueError as exc:
            raise ValueError(f"Invalid PKCS#7 padding at segment {offset:#x}") from exc

        output.extend(decrypted)

        print(
            f"[+] Segment {index}/{total} " f"at {offset:#06x}: {len(decrypted)} bytes"
        )

    return bytes(output)


def encrypt_file(data: bytes) -> bytes:
    if len(KEY) != 32:
        raise ValueError("AES-256 key must be 32 bytes")

    if len(IV) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes")

    output = bytearray()

    total = (len(data) + ENCRYPT_SEGMENT_SIZE - 1) // ENCRYPT_SEGMENT_SIZE

    for index, offset in enumerate(range(0, len(data), ENCRYPT_SEGMENT_SIZE), start=1):
        segment = data[offset : offset + ENCRYPT_SEGMENT_SIZE]

        padded = pad(segment, AES.block_size)

        cipher = AES.new(KEY, AES.MODE_CBC, IV)
        encrypted = cipher.encrypt(padded)

        output.extend(encrypted)

        print(
            f"[+] Segment {index}/{total} "
            f"at {offset:#06x}: "
            f"{len(segment)} -> {len(encrypted)} bytes"
        )

    return bytes(output)


import argparse


def main():
    parser = argparse.ArgumentParser(
        prog="vnpt-aes-crypt",
        description="The script for encrypting/decrypting file from mesh AP or VNPT",
    )
    subparser = parser.add_subparsers(dest="command", required=True)
    enc_parser = subparser.add_parser("encrypt")
    enc_parser.add_argument("input")
    enc_parser.add_argument("output")
    dec_parser = subparser.add_parser("decrypt")
    dec_parser.add_argument("input")
    dec_parser.add_argument("output")
    args = parser.parse_args()
    if args.command == "encrypt":
        print(f"Encrypting {args.input} -> {args.output}")
        Path(args.output).write_bytes(encrypt_file(Path(args.input).read_bytes()))
    elif args.command == "decrypt":
        print(f"Decrypting {args.input} -> {args.output}")
        Path(args.output).write_bytes(decrypt_file(Path(args.input).read_bytes()))


if __name__ == "__main__":
    sys.exit(main())
