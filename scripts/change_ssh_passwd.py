import argparse
import sys
from datetime import date
from getpass import getpass

import vnpt_backup_tool
from passlib.handlers.md5_crypt import md5_crypt


def main():
    parser = argparse.ArgumentParser(
        prog="change-ssh-passwd", description="A SSH password changer for VNPT EW12ST"
    )
    parser.add_argument("file", help="Backup file of EW12ST")
    args = parser.parse_args()
    backup = vnpt_backup_tool.BackupFile(args.file)
    backup.read()
    passwd = getpass("Enter password: ")
    retype_passwd = getpass("Retype password: ")
    if passwd != retype_passwd:
        print("Password isn't match")
        return 1
    shadow: dict[str, list[str]] = {}
    for line in backup.files["etc/shadow"].decode().splitlines():
        field = line.split(":")
        shadow[field[0]] = field
    shadow["root"][1] = md5_crypt.hash(passwd)
    today = (date.today() - date(1970, 1, 1)).days
    shadow["root"][2] = str(today)
    shadow_file = "\n".join(":".join(value) for value in shadow.values()) + "\n"
    backup.files["etc/shadow"] = shadow_file.encode()
    backup.write()


if __name__ == "__main__":
    sys.exit(main())
