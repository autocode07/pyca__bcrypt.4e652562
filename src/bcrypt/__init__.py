# Author:: Donald Stufft (<donald@stufft.io>)
# Copyright:: Copyright (c) 2013 Donald Stufft
# License:: Apache License, Version 2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from __future__ import absolute_import
from __future__ import division

import os
import re

import six

from bcrypt import _bcrypt

from .__about__ import (
    __author__, __copyright__, __email__, __license__, __summary__, __title__,
    __uri__, __version__,
)


__all__ = [
    "__title__", "__summary__", "__uri__", "__version__", "__author__",
    "__email__", "__license__", "__copyright__",
    "gensalt", "hashpw", "kdf",
]


_normalize_re = re.compile(b"^\$2y\$")


def _normalize_prefix(salt):
    return _normalize_re.sub(b"$2b$", salt)


def gensalt(rounds=12, prefix=b'2b'):
    if not isinstance(rounds, int):
        raise TypeError("rounds must be an integer")
    
    if rounds < 4 or rounds > 31:
        raise ValueError("rounds must be between 4 and 31")
    
    if not isinstance(prefix, bytes):
        raise TypeError("prefix must be bytes")
    
    # Generate random salt bytes (16 bytes for bcrypt)
    salt_bytes = os.urandom(16)
    
    # Use bcrypt's gensalt function
    salt = _bcrypt.ffi.new("char[]", 64)  # Buffer for the salt string
    ret = _bcrypt.lib.bcrypt_gensalt(rounds, salt_bytes, len(salt_bytes), salt)
    
    if ret != 0:
        raise ValueError("Unable to generate salt")
    
    generated_salt = _bcrypt.ffi.string(salt)
    
    # Replace the prefix if different from default
    if prefix != b'2b':
        # Replace $2b$ with the requested prefix
        if generated_salt.startswith(b'$2b$'):
            generated_salt = b'$' + prefix + b'$' + generated_salt[4:]
    
    return generated_salt


def hashpw(password, salt):
    if isinstance(password, six.text_type) or isinstance(salt, six.text_type):
        raise TypeError("Unicode-objects must be encoded before hashing")

    if b"\x00" in password:
        raise ValueError("password may not contain NUL bytes")

    salt = _normalize_prefix(salt)

    hashed = _bcrypt.ffi.new("unsigned char[]", 128)
    retval = _bcrypt.lib.bcrypt_hashpass(password, salt, hashed, len(hashed))

    if retval != 0:
        raise ValueError("Invalid salt")

    return _bcrypt.ffi.string(hashed)


def checkpw(password, hashed_password):
    if (isinstance(password, six.text_type) or
            isinstance(hashed_password, six.text_type)):
        raise TypeError("Unicode-objects must be encoded before checking")

    if b"\x00" in password or b"\x00" in hashed_password:
        raise ValueError(
            "password and hashed_password may not contain NUL bytes"
        )

    # If the user supplies a $2y$ prefix we normalize to $2b$
    hashed_password = _normalize_prefix(hashed_password)

    ret = hashpw(password, hashed_password)

    return _bcrypt.lib.timingsafe_bcmp(ret, hashed_password, len(ret)) == 0


def kdf(password, salt, desired_key_bytes, rounds):
    if isinstance(password, six.text_type) or isinstance(salt, six.text_type):
        raise TypeError("Unicode-objects must be encoded before hashing")

    if len(password) == 0 or len(salt) == 0:
        raise ValueError("password and salt must not be empty")

    if desired_key_bytes <= 0 or desired_key_bytes > 512:
        raise ValueError("desired_key_bytes must be 1-512")

    if rounds < 1:
        raise ValueError("rounds must be 1 or more")

    key = _bcrypt.ffi.new("uint8_t[]", desired_key_bytes)
    res = _bcrypt.lib.bcrypt_pbkdf(
        password, len(password), salt, len(salt), key, len(key), rounds
    )
    _bcrypt_assert(res == 0)

    return _bcrypt.ffi.buffer(key, desired_key_bytes)[:]


def _bcrypt_assert(ok):
    if not ok:
        raise SystemError("bcrypt assertion failed")
