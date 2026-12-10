import argparse
import io
import sys
import tarfile
from pathlib import Path

import vnpt_aes_crypt


class BackupFile:
    def __init__(self, file: str) -> None:
        self.file = Path(file)
        self.fileobj = io.BytesIO(vnpt_aes_crypt.decrypt_file(self.file.read_bytes()))
        self.files: dict[str, bytes] = {}

    def read(self):
        self.files.clear()
        with tarfile.open(fileobj=self.fileobj, mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.isfile():
                    f = tar.extractfile(member)
                    if f:
                        self.files[member.name] = f.read()

    def write(self):
        with tarfile.open(fileobj=self.fileobj, mode="w:gz") as tar:
            for name, data in self.files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        self.fileobj = io.BytesIO(vnpt_aes_crypt.encrypt_file(self.fileobj.getvalue()))
        self.file.write_bytes(self.fileobj.getvalue())


def main():
    parser = argparse.ArgumentParser(
        prog="vnpt-backup-tool", description="VNPT Backup Tool"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Extract command
    extract_parser = subparsers.add_parser(
        "extract", help="Extract files from VNPT backup"
    )
    extract_parser.add_argument("input", type=Path)
    extract_parser.add_argument("-o", "--output", type=Path, default=Path("output"))

    # Pack command
    pack_parser = subparsers.add_parser("pack", help="Create VNPT backup")
    pack_parser.add_argument("input", type=Path)
    pack_parser.add_argument("output", type=Path)

    args = parser.parse_args()

    if args.command == "extract":
        backup = BackupFile(str(args.input))
        backup.read()

        args.output.mkdir(parents=True, exist_ok=True)

        for name, data in backup.files.items():
            target = args.output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    elif args.command == "pack":
        backup = BackupFile.__new__(BackupFile)
        backup.file = args.output
        backup.files = {}

        for path in args.input.rglob("*"):
            if path.is_file():
                backup.files[str(path.relative_to(args.input))] = path.read_bytes()

        backup.write()


if __name__ == "__main__":
    sys.exit(main())
