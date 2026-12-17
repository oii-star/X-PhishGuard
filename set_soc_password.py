# set_soc_password.py
# run this once on the gateway to choose the SOC dashboard password.
# we never save the password itself, only a salted hash of it
import getpass
import hashlib
import os

import database


def make_hash(password, salt):
    # pbkdf2 = run sha256 many times (200,000) so guessing passwords is slow
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200000).hex()


if __name__ == "__main__":
    database.init_db()
    # getpass hides what you type
    first = getpass.getpass("new SOC password: ")
    second = getpass.getpass("type it again: ")

    if first != second:
        print("the two passwords are different, nothing saved")
    elif len(first) < 8:
        print("too short, use 8 characters or more")
    else:
        salt = os.urandom(16)   # 16 random bytes, different every time
        database.set_setting("soc_password", salt.hex() + "$" + make_hash(first, salt))
        database.add_audit("admin", "SOC password set", "from the gateway terminal")
        print("password saved (only the hash is stored in xphishguard.db)")
