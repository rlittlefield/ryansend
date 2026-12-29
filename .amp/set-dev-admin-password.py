# /// script
# requires-python = ">=3.11"
# dependencies = ["argon2-cffi>=23", "pyyaml>=6"]
# ///
"""Set the admin password in a dev ryansend config to $RYANSEND_DEV_ADMIN_PASSWORD.

ryansend stores an Argon2 PHC hash, which argon2-cffi also produces. The
password comes from the environment so it never appears in argv or logs.
"""

import os
import sys

import yaml
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

config_path = sys.argv[1]
password = os.environ["RYANSEND_DEV_ADMIN_PASSWORD"]

with open(config_path) as f:
    config = yaml.safe_load(f)

admin = config.get("admin")
if not admin:
    sys.exit(f"{config_path} has no admin section; set RYANSEND_DEFAULT_ADMIN_PANEL=true")

hasher = PasswordHasher()
try:
    hasher.verify(admin.get("password", ""), password)
    print("Dev admin password already set")
    sys.exit(0)
except (VerificationError, InvalidHashError):
    pass

admin["password"] = hasher.hash(password)
tmp_path = f"{config_path}.tmp"
with open(tmp_path, "w") as f:
    yaml.safe_dump(config, f, sort_keys=False)
os.replace(tmp_path, config_path)
print("Set dev admin password from RYANSEND_DEV_ADMIN_PASSWORD")
