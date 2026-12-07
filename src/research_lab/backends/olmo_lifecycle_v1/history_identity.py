"""Pure historical native-state history identity, not a numerical model.

The function body is copied exactly from foundation-state-20260919/native_model.py.
Default ensure_ascii=True is intentional; input_adapter._digest is different.
Future numerical extraction must reuse this function for the same history IDs.
"""

import hashlib
import json


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'),
                                     allow_nan=False).encode()).hexdigest()
