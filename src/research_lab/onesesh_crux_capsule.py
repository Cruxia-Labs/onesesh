"""Portable `.crux` episode capsule exporter and zero-install offline verifier.

Implements `sagrada.crux.episode-capsule/v1` over `crux/v0` bundle layout so
that exported `<episode>.crux/` directories, `.crux.tar.gz` archives,
`.bundle.json` browser bundles, and signed `cruxia` CLI `.crux.json` receipts
verify completely offline via `1sesh verify` while remaining 100% compatible with:
  - `er1-spec` (`er1_verify.py`) Ed25519 receipt verification,
  - `sagrada_preflight.time_witness` (`cruxia:witness/v0` RFC-3161 + OTS),
  - `sagrada_revise.crux_family` (`CRUX_VERSION = "2"`, `CANON_VERSION = 2`),
  - `buto.research_native_roots` (`inspect_crux_bundle` over `crux/v0`).

Byte-stability & Cryptographic Trust Boundary:
  - `manifest.json["files"]` covers immutable evidence (`events/`, `packs/`,
    `mouths/`, `timelines.json`, `catches.json`, `receipts/`, `witnesses/`).
  - `mind/` (`sagrada.crux.belief-state/v2`) and `report/` are externalized
    outside `manifest.json["files"]`; injecting any `mind/` or `report/` path
    into `files` is rejected fail-closed by `verify_capsule`.
  - Default RFC-3161 TSA verification pins DigiCert's RSA-4096 Timestamp
    Responder (`2da09da7...`) and validates the X.509 certificate chain up to
    DigiCert Trusted Root G4 (`552f7bdc...`), refusing unpinned self-signed TSA
    certificates stuffed into `witnesses/PINS.json` unless explicitly overridden.
  - Default signer evaluation checks the embedded 69-key / 326-capsule Cruxia
    registry, reporting `PINNED_CRUXIA_REGISTRY`, `PINNED_EXTERNAL`, or
    `SELF_SIGNED_UNPINNED` and rejecting re-signed copies of known Cruxia
    `content_root` or `episode_id` capsules fail-closed.
"""
from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
import hashlib
import io
import json
import os
import posixpath
import re
import socket
import sqlite3
import tarfile
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

_REAL_SOCKET_CLS = socket.socket
_THREAD_NET_GUARD = threading.local()
_SOCKET_INSTALL_LOCK = threading.Lock()


class _ThreadGuardedSocket(_REAL_SOCKET_CLS):
    _is_collexiv_guarded = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        err = getattr(_THREAD_NET_GUARD, "error_msg", None)
        if err:
            raise RuntimeError(err)
        super().__init__(*args, **kwargs)


@contextmanager
def forbid_network_in_current_thread(
    error_msg: str = "Collexiv verification forbids network access!",
) -> Iterator[None]:
    """Block all `socket.socket` creation strictly on the calling thread without
    corrupting `socket.socket` across concurrent worker threads or asyncio loops."""
    with _SOCKET_INSTALL_LOCK:
        if not getattr(socket.socket, "_is_collexiv_guarded", False):
            socket.socket = _ThreadGuardedSocket  # type: ignore[misc]
    prev = getattr(_THREAD_NET_GUARD, "error_msg", None)
    _THREAD_NET_GUARD.error_msg = error_msg
    try:
        yield
    finally:
        _THREAD_NET_GUARD.error_msg = prev


BUNDLE_SCHEMA = "crux/v0"
CAPSULE_SCHEMA = "sagrada.crux.episode-capsule/v1"
CRUX_VERSION = "2"
CANON_VERSION = 2
RECEIPT_REL = "receipts/capsule.er1.json"
HEAD_TSA_WITNESS_REL = "witnesses/head.rfc3161.witness.json"
HEAD_OTS_WITNESS_REL = "witnesses/head.ots.witness.json"
PRED_TSA_WITNESS_REL = "witnesses/prediction.rfc3161.witness.json"
HEAD_REKOR_WITNESS_REL = "witnesses/rekor.inclusion.json"
PRED_REKOR_WITNESS_REL = "witnesses/prediction.rekor.inclusion.json"
PINS_REL = "witnesses/PINS.json"
WITNESS_CONTEXT = "cruxia:witness/v0"

SIGNER_TRUST_PINNED_CRUXIA = "PINNED_CRUXIA_REGISTRY"
SIGNER_TRUST_PINNED_EXTERNAL = "PINNED_EXTERNAL"
SIGNER_TRUST_UNPINNED = "SELF_SIGNED_UNPINNED"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_REL_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
MAX_SAFE_INT = 2**53 - 1
ID_CHARS = frozenset(chr(c) for c in range(0x20, 0x7F))
_B64URL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_SMALL_ORDER = {
    bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
    bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
    bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
    bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
}


class CapsuleVerificationError(ValueError):
    """Fail-closed verification failure on an `.crux` episode capsule or receipt."""

# ── Pinned DigiCert RFC-3161 TSA Trust Store & Cruxia Signer Registry ──

PINNED_TSA_RESPONDER_CERT_SHA256S: frozenset[str] = frozenset({
    "2da09da7f4131f9fe72db6c5e6e9c9656755af043f1ea742cc0d2120e141ebfc",
})

# Self-signed DigiCert Trusted Root G4 (RSA-4096, valid 2013-08-01..2038-01-15)
# DER SHA-256: 552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988
DIGICERT_TRUSTED_ROOT_G4_PEM: bytes = (
    b"-----BEGIN CERTIFICATE-----\n"
    b"MIIFkDCCA3igAwIBAgIQBZsbV56OITLiOQe9p3d1XDANBgkqhkiG9w0BAQwFADBi\n"
    b"MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3\n"
    b"d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3Qg\n"
    b"RzQwHhcNMTMwODAxMTIwMDAwWhcNMzgwMTE1MTIwMDAwWjBiMQswCQYDVQQGEwJV\n"
    b"UzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQu\n"
    b"Y29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwggIiMA0GCSqG\n"
    b"SIb3DQEBAQUAA4ICDwAwggIKAoICAQC/5pBzaN675F1KPDAiMGkz7MKnJS7JIT3y\n"
    b"ithZwuEppz1Yq3aaza57G4QNxDAf8xukOBbrVsaXbR2rsnnyyhHS5F/WBTxSD1If\n"
    b"xp4VpX6+n6lXFllVcq9ok3DCsrp1mWpzMpTREEQQLt+C8weE5nQ7bXHiLQwb7iDV\n"
    b"ySAdYyktzuxeTsiT+CFhmzTrBcZe7FsavOvJz82sNEBfsXpm7nfISKhmV1efVFiO\n"
    b"DCu3T6cw2Vbuyntd463JT17lNecxy9qTXtyOj4DatpGYQJB5w3jHtrHEtWoYOAMQ\n"
    b"jdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRzKm6RAXwhTNS8rhsDdV14Ztk6MUSaM0C/\n"
    b"CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRcRo9k98FpiHaYdj1ZXUJ2h4mXaXpI8OCi\n"
    b"EhtmmnTK3kse5w5jrubU75KSOp493ADkRSWJtppEGSt+wJS00mFt6zPZxd9LBADM\n"
    b"fRyVw4/3IbKyEbe7f/LVjHAsQWCqsWMYRJUadmJ+9oCw++hkpjPRiQfhvbfmQ6QY\n"
    b"uKZ3AeEPlAwhHbJUKSWJbOUOUlFHdL4mrLZBdd56rF+NP8m800ERElvlEFDrMcXK\n"
    b"chYiCd98THU/Y+whX8QgUWtvsauGi0/C1kVfnSD8oR7FwI+isX4KJpn15GkvmB0t\n"
    b"9dmpsh3lGwIDAQABo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB\n"
    b"hjAdBgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wDQYJKoZIhvcNAQEMBQAD\n"
    b"ggIBALth2X2pbL4XxJEbw6GiAI3jZGgPVs93rnD5/ZpKmbnJeFwMDF/k5hQpVgs2\n"
    b"SV1EY+CtnJYYZhsjDT156W1r1lT40jzBQ0CuHVD1UvyQO7uYmWlrx8GnqGikJ9yd\n"
    b"+SeuMIW59mdNOj6PWTkiU0TryF0Dyu1Qen1iIQqAyHNm0aAFYF/opbSnr6j3bTWc\n"
    b"fFqK1qI4mfN4i/RN0iAL3gTujJtHgXINwBQy7zBZLq7gcfJW5GqXb5JQbZaNaHqa\n"
    b"sjYUegbyJLkJEVDXCLG4iXqEI2FCKeWjzaIgQdfRnGTZ6iahixTXTBmyUEFxPT9N\n"
    b"cCOGDErcgdLMMpSEDQgJlxxPwO5rIHQw0uA5NBCFIRUBCOhVMt5xSdkoF1BN5r5N\n"
    b"0XWs0Mr7QbhDparTwwVETyw2m+L64kW4I1NsBm9nVX9GtUw/bihaeSbSpKhil9Ie\n"
    b"4u1Ki7wb/UdKDd9nZn6yW0HQO+T0O/QEY+nvwlQAUaCKKsnOeMzV6ocEGLPOr0mI\n"
    b"r/OSmbaz5mEP0oUA51Aa5BuVnRmhuZyxm7EAHu/QD09CbMkKvO5D+jpxpchNJqU1\n"
    b"/YldvIViHTLSoCtU7ZpXwdv6EM8Zt4tKG48BtieVU+i2iW1bvGjUI+iLUaJW+fCm\n"
    b"gKDWHrO8Dw9TdSmq6hN35N6MgSGtBxBHEa2HPQfRdbzP82Z+\n"
    b"-----END CERTIFICATE-----\n"
)
DIGICERT_TRUSTED_ROOT_G4_SHA256 = "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988"

PINNED_CRUXIA_ORG_PUBKEYS: frozenset[str] = frozenset({
    "qFfr7mvoHYBdezzygPk6YN39vCWUDD0rJvsFDXvb93Q",
})

PINNED_CRUXIA_SIGNER_PUBKEYS: frozenset[str] = frozenset({
    "-12qbvcuqCWoI3mETWfIsPEmhJgfU51Bdyq2Z-azZ4c",
    "1pr1iVMTFWAMtjoL7Iu7Mnho9cce89AWj5At_MSj6a0",
    "23Ovq4XTDTK-G8AnflNSB5b5f853rG0VDggMLYmqJFo",
    "2hVbSBK9JGBUTuP6rCMZXczKPG1AxHI5M1V_wAk1oI4",
    "3u5PnifdJTjppGbs_anV07m9awl5m_33_Fj8nG-oNEw",
    "4JytaV59dZvAT_TEsVfHg7WJK0inTje43LNJ284LNxs",
    "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10",
    "5aU9suAHJLpE5UMLaCoNy_u9cqsgCmtEvEzchCjSm08",
    "6PC6q95HAMUOIR17fYE94Lj35930FEWHd7-30_W--Oc",
    "71WLgaTEx16_REUfFuHDKWuPDPeMZ6rdMkkn8E-NO84",
    "8PwD-YyTF9X_hmUPCc2Q9tLxQtLea96Jed7gPFftyr0",
    "8Uf8ReDZ7zkztX2woUKEN9WG6Mu46judZjLe17LGWtc",
    "9jXYzFtj9YreD5o_lp6bq6hw6H-jNAfJARZBkqZKSUE",
    "BMNsLEBNRH1EAMACciEqvUMmb_Hiqp8WwcEXMyyhxjg",
    "BP9DakQjWSq_AXAyIrrfvjwfFhipEvTqSdP9wotvVOs",
    "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M",
    "Co1CDNEICQe6S6W_ZlX7RQeFSWDU18Vb5y6RVaoVnS8",
    "EZK-S5xNfyHhct_r2dYEGwe83O-FBSS7lQmi1nV8Q-Y",
    "Eu28Q6ifPYASdzfQ93pEywJHydHXrtAT1mT6EeM3XRw",
    "HigAELJQufcj88i_2m27JVY-9WnKXyxCcTrc7uqo_Gw",
    "Hmpm3tWgBO7FY5KYufbXPErHc-DZUxHX0y5Gi7kOtNA",
    "JAOB4TiW3XSEhoYekgJEd2aLm7g-b4ZBULiGvD_5rnU",
    "JmN7mx6E2brJEePTt8-qe090j27TgwmrGMjwwk3Gbmo",
    "JsXCfLFUekQugCZU-L6gv0GaUlM5UCRbaNdp3dqwDbM",
    "LFc9J-3iMfoCSjsmpJ-h_TBY5-TizwzOeprRe2IfzVo",
    "LqwWyJ255wVpdOL6kPyG6UkT2-32YBKKNOciIPzn308",
    "Lswx_Fsct3AX9EJn9xRQNEIl6Go59g51G2fY_grQAh0",
    "MSXrM5xXK_hyDxhygrEWZhvTkl41yHNHT1OMJsquoM4",
    "MtfubF-IBRCs304wOhgLWdBmvepnsKplrP4uoHToFsw",
    "NFjuYZ4GSv_XfF8qtQFuDPdB-oMkPz7Z09WQ97a9hnk",
    "QERmnlQZEVzG7qKoO_3ET8hne_XHZxyp88Kcg8tKves",
    "QlQ6CNnJYGtCOpipu83EymqGWaEa0wFgwXUSDUg_KiI",
    "SaGSnioBoYZuoDMuCSPTNLdypWpyG4mycE9GLmbeTig",
    "TpggUkUheGHZEgSXYtXNAyf5cIdEM3SXnzFPqvJSxTk",
    "V8vvfj-BShcR3hE3jibnduRX7jSI2lgi1JZuZ_7F0UI",
    "VEYKH_sXLwYbQLkTRFFFShzOQoYNO8mjXHrN_uj79VM",
    "VNiqVnNuBvMQvPPzz49hpaI8YZE8EgZnB14XD1P0kU4",
    "WrYOFVPJGm1dmU4axDGj30VPorxy96zTGdDd6sTabW0",
    "XoGLG-Hq1f7GB6VSzmQIuJy0faIkiavIeR47gzYe5eY",
    "XwPn51o-vjAWzR-AAo5qYtxR6HO5yLvpRNV76pfzlhk",
    "Z1xLevb9IlQe3drvAh6e5ypjlNjC1zvXJKyiE7UWtO8",
    "Zzo8MorS399hzXfwLhwrh11O96uaHQfXP4h0s7jsxuE",
    "_FKjiaYzsnaPGjI9zAByp66FghFED5S1-IcYiLDuG4s",
    "_Pe_23fyumjTO5ptzOcDFxxltEzwGKxyVAJBTm0jiLc",
    "_jGUMrEJ3aq2OPY4Nkxcs_-WyqwTf1_6m94rcfgCpR0",
    "_q20lxIFGUYtEeTHythTqEeo9xCsgv1Z05jtjQwPtaM",
    "_wkexYslH80U-YsPNaOX-lB0CmTYD0hAY85M5UKyeOw",
    "bgIivHmkH59ULMEfLysnhLarkbzdzx3KMd3xg2rk-mI",
    "cCp0TkjHleJGUvyJqi1c0a-B20Xc5wmvXzj1h56rYHg",
    "cFjT1xNWfX7gC7Zrw8bQuSUzvQF-HH9-lO-pPP298Fk",
    "cQTX54y_sMjAyHwc2pvpjqCdv3l_Rez1tKflkWVpBIk",
    "cTshU4CFCy7wvn1rLn0brizGu4Z9T7jm6v8YEGeNFE0",
    "cznhy13nJI3punmLJUG2pKnEzdhZYXh8CUOOD7dMzbQ",
    "eDQa_-0ERjokUWX_0tOcd9y8JbolbZJRWigIM4XKqfw",
    "ez0XcT-DEiNzRzVFCxbEIr1eZhvHqG7skWDP4a4Ffl4",
    "hJARFvvah4Jm4c8RyNEQU3b0-PmcVC5VMaK9kX0bbeI",
    "hXcuxqVjGE3gBqo0hGBe_gJypPpsAxHSEjCNAo0j3eU",
    "i5i0RQ-AGdKe2sIarHDW5jUkGpUGAakwxLYmP_sOLvs",
    "khpmFsYsjLJiYzR6qunqyq4kY3I4NROslqVrjnmHq9k",
    "lRgRLQ1lsPjTWqylxQZrEb6GyuM0vDm0Ar0iJsQBI2I",
    "lp-WxWo1hbIlquAvE432MWp0ZRfm5dFQsnAGXdULC5A",
    "nCbVVUtOn0m7gFFlrJGKJKP7mDzXzyNu9-uyKhRGynU",
    "o4mwDEqrwq3HdhxIJANRqm6CzRu9Tqe_JEuf3TC9Cl8",
    "oamp3QDmwdyhqNAPUtij7SsAgZo1UHB5mdZJzbjyQvo",
    "qFfr7mvoHYBdezzygPk6YN39vCWUDD0rJvsFDXvb93Q",
    "qOBrk0Jp6ijbqVNBsmcYbWEpQjHurar3nXw9hy_x5hQ",
    "sWh4beGL9OEBW3NKr2x50wFuAJSRWj6RuHnE1Wan158",
    "v3s_OSbglOJZCX10H-yK4ygXt3i00M9ik6aIUgKO1JU",
    "vw7QQWNjb0tMiGZwPD0VYtjAl-nWtShT3iH98GwStPs",
})

# (episode_id, capsule_content_root, signer_public_key) across all 326 published Cruxia capsules
_PINNED_CRUXIA_CAPSULES: tuple[tuple[str, str, str], ...] = (
    ("567-labs--instructor", "be9109e410ae0e957b6309e8dcedd2f1b19eeec03d38a0da82831408892272d1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Aider-AI--aider", "1d5792cb79dad5859dc979d3df88256c9a31d59efca3a38cb3a406a53fa6afca", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("All-Hands-AI--OpenHands", "7be6ab5e460bee6d864f98aa061f483575002517a2b1e78e30b02ba44c167ce1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("AntonOsika--gpt-engineer", "31b44fd6ea6a70f64eb1b2d36de3226761e869780bbc7d3aa87c87e265bab48e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("BerriAI--litellm", "8022761e5e9d901d6d51ff37e37bda5c107c3cb176c98ca882e501b8086b05d1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("BurntSushi--ripgrep", "7e7ba4e565d7eb3e821857e002bf9a410e26ea36f3250b588a9b5fc7948dd2cd", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("CherryHQ--cherry-studio", "bfb330b1f81c8756eb8e08b20310a83983dd15469d42f2a6553096fc95079410", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ChromeDevTools--chrome-devtools-mcp", "933f7ed8be1ea6d623f05ee33caa6481826e52c906e9a783cf6b65bca6100605", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Comfy-Org--ComfyUI", "e778103bd00eee9ba20f2c6337a113f56dd4b2456423ff9f3dcd8e40cd2b3f79", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ComposioHQ--composio", "a7b180dfb5f6d895dc98dfc0d47f3c3b5aaecaee7810f7557167e4a5504113a5", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("DIYgod--RSSHub", "9d0d0de70290130fe4ed94b40eabbc7bd7d1a8564f695058c5d455268b4b0208", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("DefinitelyTyped--DefinitelyTyped", "194c44e3784bea3fafbfaf71d94fba8893ac0ac3171cb2f73959f66ceffd1226", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("DietrichGebert--ponytail", "b2cd5c6e774b707593c636f175520fccb313473eb72f2084c12fe572f73435b0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Egonex-AI--Understand-Anything", "ac7293ebca83cbd894bf3ec2003ac3638478f46dd8656286231067b1bffa96e0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Fission-AI--OpenSpec", "a00711b62e96653c9b538182981566651aca5af13d335eb831b6db597b94384d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("FlowiseAI--Flowise", "8f19ff2612ba24bfb33c0442a5069339d00b34b53b4df2607d808c4994c57c05", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Graphify-Labs--graphify", "ecafd40dca58f97aa89c222d797c32348543c71f83167d5929ca3408cfe620fc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("HKUDS--nanobot", "1de910ff9867d0487c71363df2f26a64ee0247c3b3a48a55d898522cf0bab25f", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("JuliusBrussee--caveman", "ce17177329cd6ac9cba66a8b73ddc6d60056ff522d7373c7e40868331b0422ae", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("KeygraphHQ--shannon", "a5e45016f2a75aba16260043aaa1a3bd8ddd3ea1f51d354ee0caf73a85d60d8d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Kilo-Org--kilocode", "2274be0c95b72cf1ec7500dcb23df92be7b5902b3bc7ad52626bb1679725d663", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Leonxlnx--taste-skill", "a25848c7f6a4f0d72cd610e0011973fbb8f65de408a828fe9e4b6971ffb16006", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("MHSanaei--3x-ui", "6a4d1c66e30c6bd37c0247e64817622c1ff04d0eb8e838d0a87849cf2b011b5c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("MemPalace--mempalace", "c64457a32e04db3f8cc38e9b7f168d50bb6892e2fd128b9db3572298f50df324", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("OpenCut-app--OpenCut", "131afa983219e2f808ae10a8c4359b3d4b26457126937b576131f48dc5d1e5eb", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("OpenHands--OpenHands", "1cd19406defe03b19268917135e29ac35de2e9fba35cd23da4a2b12b7f00f42e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("OpenInterpreter--open-interpreter", "e0c98b2e548ee92e29a4f381fded82974f9d759588e237e62a33875ddc6ad0c1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Panniantong--Agent-Reach", "889a2868425e372cf0dc261a4aea16b852655f637d51aa1269ee414c6c0714b9", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("QuantumNous--new-api", "aec255d50c406762fc4aaea30d6834848c194e40a6d2c54f07e2f04ef732f265", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("QwenLM--Qwen-Agent", "02b5afb69417ab13bd133eb5998095104e9f0956406ba7f8cab52c568d09a4a0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Robitx--gp.nvim", "75c7bd49be440edebe12be614057d07b160eae96562203e1f6b148ce81e5a08d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("RocketChat--Rocket.Chat", "290df5b1d4e36bf89460b2abb2f6fc86d27abd8d87c82de96d65c08f76531ae0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Significant-Gravitas--AutoGPT", "d603f77e5d70e54898179624a8cffbfead494c6cea1df4cce404de8432c1af53", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("TabbyML--tabby", "28e93a5336370a8e9800cc1ff62018bd85b35a62d1688c7004e637443acadc02", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Textualize--rich", "9b1c0f1f9f736be8f837860863a6bf6648b34fadfc12b64cf86b9038a7ae1ac1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Textualize--textual", "be7529e50d4c8596194450b5c958173eae6e337faba7426b2cc12a2144671072", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("TryGhost--Ghost", "0f4f6ace07accc8e10ddb52a082b162b3fe9ef97f88d35ac291563521a81868f", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ZhuLinsen--daily_stock_analysis", "dbccb4467f7a544b3d791f49a6e602194877ff316841fc3a8835ade3de3d5989", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Zie619--n8n-workflows", "5e3b6e618c57cbad079e594b8a35c3cb2e016855242c4bdd7cbfd099b5822c7b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("aaif-goose--goose", "ad7bcb5a822ddb66bd2694bc46a31bb197d5a4466d73928a1c2e4133662b4be6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("abhigyanpatwari--GitNexus", "3a54e267f7edcb650ceb84933d032fb23059c210a99e21335fada278565799cd", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("abi--screenshot-to-code", "58cd4ebcbe2d0a61c68b916654723631aa0d02646fd81977fb10e17366e6b479", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("addyosmani--agent-skills", "ad894de0d83e6092f881114521d60faf25a53411ce6e6c315ed9199513c59c86", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("agno-agi--agno", "f5d483eabb6e6a9d27e1704c8d23508ca1d8eeabeba86f211f0df77e376e91dc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("angular--angular", "0266242a1ee5f0891ef02c68e807a2e1da4e98665ded6d8508aeeda090d28165", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ansible--ansible", "a821e03bb9799d33fb5ae22116eebc11d056b8795bd8ba3bdcbf200400a6f74e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ant-design--ant-design", "a39fe83fb88cbe4c79bee624f47b7c9a98a2ef82dfc05d4cb77b0b96d1b1d138", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("anthropics--anthropic-sdk-python", "ca3051f1503e2c99d4ff0b8200151883be018e16d7a51c175bf45231312797fc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("apache--airflow", "51dc1d822629f5ab5cbd367c314ebdcc3e3eed4be080261b37a0b082906cb961", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("apache--echarts", "51cd5759c4ae4f6c5607d389295c08dc16338e3ed76bcacacf13c8fdd0bfff06", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("apache--superset", "6884490be27309c5df5f35d66c0e59dd74b5d79e345e80589a56df93954d8ccb", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("appwrite--appwrite", "d6431e33b0cda80a20895a3c213ac8bc21fb047cdbb01930975acaf4d8939afc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("arena1-living-memory-20261207", "046ca7b62a823ef7aab36d1597ddcd7ccadd3562decb4d198492f6dadbb51a25", "o4mwDEqrwq3HdhxIJANRqm6CzRu9Tqe_JEuf3TC9Cl8"),
    ("arena2-wild-forensics-20261207", "1f1addb03f658fa424f17ac6c5cf49acb3fbf1c795c8ac8918f1ac7a836189cb", "nCbVVUtOn0m7gFFlrJGKJKP7mDzXzyNu9-uyKhRGynU"),
    ("astral-sh--ruff", "d426fb5e012027fa2b79da02bf8056c050760cdf3f11f22b0848eb383cd17416", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("astral-sh--uv", "7357476f1bb4c23f6c98f10ffd0ccfc22621fcf1beb5b272a9a76ba3fc74962c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("axios--axios", "68078d8bacd276f233c44b4bd2eda80d46842690688ba09a5316fe084a900f34", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("biomejs--biome", "1ac773afd5e86ca59f4d5b8fe16a3aa18407c3bdd13ca0386f91f147438b5ba9", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("block--goose", "6be572f4d95e164a1cfda4b2836adbd3dd171ec8ad01df0b7f3d914bf5b2bdce", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("bmad-code-org--BMAD-METHOD", "7714bd962a993a46c21def6fed418dc42fcd34f9a20c619312795613794a46bb", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("browser-use--browser-use", "8ba842eda2f2b5d4df0d9f3de68c9ba0166f44af3d208a9bd691b532a832506f", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("browserbase--stagehand", "d6b159766c086794330b41bd649f257df765c2e2c0e71c4b528b16eb47fe8202", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("bytedance--deer-flow", "2121783f9e552ed22cfe495b65af85e88553202a4bc3a8e7ec4d0f8a26a819e4", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("caddyserver--caddy", "13d0521c458585804d8f15520c9d80f3ec3278f4b265dc069508e6bfe55a11b6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("calcom--cal.diy", "6a28db132d942ee1fffb00031a37d2fdc5d2dedb53ec3f7b7635775d99a7bb36", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("camel-ai--camel", "84a14719aa7fbaf5d7094f527c977b54d466858bbc4c50a6178a8ef023746beb", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("catechism-step6-holdout-20261207", "d3a20d356c36023f99e2396cb04f78b2a6b45ef76f62be0e166b89fd3a17a1c0", "BMNsLEBNRH1EAMACciEqvUMmb_Hiqp8WwcEXMyyhxjg"),
    ("catechism-steps-3-5", "eff7903047cf7d62662cbd7932820d7ea722d8b63aedee52a0c8b9bdc2563ea7", "Lswx_Fsct3AX9EJn9xRQNEIl6Go59g51G2fY_grQAh0"),
    ("charmbracelet--bubbletea", "2e61ad920a3f32977b4a3fcf1fd919e252ab0cf35e0165dfde8a07e54681f6db", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("charmbracelet--lipgloss", "89e2630ab25f4976462b08bdeb48b4e96254db413dffe3ad00d5f17459b198d6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("chenglou--pretext", "9aac50071ce30711b3b244afdbfd80a1d464d1d5e88ad6d4c7cd023e99f2f095", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("clap-rs--clap", "9919f9fa28c1c255317779ff07c089b63b063537ac0010edfbec99bcac4f0805", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("cli--cli", "9f021776cdabefbbabb619cef53e88c97cfd13762932c0117e284ffaf587bf31", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("code-yeongyu--oh-my-openagent", "20a6b6f9a7097ec3ef5ec7e38875ae1084c2ea4cbacac8cb0c4355319dcfd6d6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("col-01-sft-vs-rl-generalization", "32c402aa57387dbfbca18354702157bab08b88be352b2a93cc2a98fce34c30e2", "cCp0TkjHleJGUvyJqi1c0a-B20Xc5wmvXzj1h56rYHg"),
    ("col-02-rl-capacity-pass8-headroom", "e875e0d937642505a6b83cba19ccd6ec24a70e99828e32bdcd50708beb72003f", "lp-WxWo1hbIlquAvE432MWp0ZRfm5dFQsnAGXdULC5A"),
    ("col-03-drgrpo-verbosity-truncation-bias", "fe8539b115ed2f82750775a39a539a807b83a3968f0a6577fba4e8ac2df29b9a", "6PC6q95HAMUOIR17fYE94Lj35930FEWHd7-30_W--Oc"),
    ("col-04-format-restriction-vs-grammar-ast", "448d64b86edd7e921a82532871a056386c05e0bb380a8b968c8c4fb72b9571d7", "cznhy13nJI3punmLJUG2pKnEzdhZYXh8CUOOD7dMzbQ"),
    ("col-05-vector-rag-vs-temporal-intervals-longmemeval", "81e74b3f3cb67f04e09217d7326d95d0baad9d96e434e112424b463ae48fa538", "LqwWyJ255wVpdOL6kPyG6UkT2-32YBKKNOciIPzn308"),
    ("col-06-continual-lora-vs-external-ledger", "3a0fa93ea71bea41138032305c36719684fd62fda28fe5eaae81ecff266cde74", "cFjT1xNWfX7gC7Zrw8bQuSUzvQF-HH9-lO-pPP298Fk"),
    ("col-07-ruler-literal-vs-nolima-paraphrase", "611b67de775b8e9379f26627aa51fe04ac09804663b9d1869204ee865f212533", "_FKjiaYzsnaPGjI9zAByp66FghFED5S1-IcYiLDuG4s"),
    ("col-08-intrinsic-vs-executed-self-correction", "0fa7ee2f4cff75f7402a31849feb779c1ae902e0859309bd4ec616333bab1d66", "eDQa_-0ERjokUWX_0tOcd9y8JbolbZJRWigIM4XKqfw"),
    ("col-09-majority-vote-vs-execution-verifier", "66e2b41a8231355cd87a77d4310988d9771678bf02cc1bae54731aa30a272352", "JsXCfLFUekQugCZU-L6gv0GaUlM5UCRbaNdp3dqwDbM"),
    ("col-10-many-shot-icl-vs-context-rot", "a2b5d78b3ce9603d330be1c618bf4fcf40c2b003260f5b051391f24c29866e9c", "2hVbSBK9JGBUTuP6rCMZXczKPG1AxHI5M1V_wAk1oI4"),
    ("col-11-associative-ppr-vs-prov-invalidation", "268a9ae6efa827cf7f17b6d3cae76ea6863fa211992cc70da82e67956703da98", "oamp3QDmwdyhqNAPUtij7SsAgZo1UHB5mdZJzbjyQvo"),
    ("col-12-gsm-symbolic-isomorphic-rename-fragility", "2526e666273ca5adc1da4f7a966a6a52c60e9c323999492f5b2270fb1e8b78a5", "WrYOFVPJGm1dmU4axDGj30VPorxy96zTGdDd6sTabW0"),
    ("colinhacks--zod", "d0c9a1632ae53eae9b1dfe953c9827ff48be9e1ef5daa0de38a2d377b378ee23", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("collexiv-muse-30b-self-improving-grpo-20261208", "e777e7ac9e4d4b5ecb9d3b12abaea5ca0b1d66609f8042c86056580031978e8b", "v3s_OSbglOJZCX10H-yK4ygXt3i00M9ik6aIUgKO1JU"),
    ("collexiv-muse-goldmine-v3-20261209", "e761fb1eb7454b22941c7d03963a3d81c08e80862e13b02d5f55edcc556c3af8", "VNiqVnNuBvMQvPPzz49hpaI8YZE8EgZnB14XD1P0kU4"),
    ("continuedev--continue", "4b26ed315a81dfe57287d18e09bdb9996bb643b9601223f4dbfb3db157809abc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("cruxia-visual-p1-cycles-sampler-20261210", "ec300447415d662877407ce562f278a4f842e53557a106e55eea9d525f42430d", "9jXYzFtj9YreD5o_lp6bq6hw6H-jNAfJARZBkqZKSUE"),
    ("cruxia-visual-p2-merl100-brdf-20261210", "cc33cb447afa7ef2961cf158187f02882a6715c661bb6abff8bdcbe6daa5f8d3", "hXcuxqVjGE3gBqo0hGBe_gJypPpsAxHSEjCNAo0j3eU"),
    ("cruxia-visual-p3-bezier-gpu-curves-20261210", "e3a63d06cc080a52d9efe376a77d9cf01f955f7d44efe94978fd033f2fb3e3b7", "lRgRLQ1lsPjTWqylxQZrEb6GyuM0vDm0Ar0iJsQBI2I"),
    ("cruxia-visual-p4-16kb-spectral-202612", "8c70429f8b7ccfb8c87ee220e919910f93fb23c0814335fdd8978aab90733d1b", "1pr1iVMTFWAMtjoL7Iu7Mnho9cce89AWj5At_MSj6a0"),
    ("cruxia-visual-p5-3d-rendering-silicon-202612", "7aa0dbdebbeafcb1fafaeb67a3e92b3d137019d35b85f9f03cc87ffd87e4ece9", "BP9DakQjWSq_AXAyIrrfvjwfFhipEvTqSdP9wotvVOs"),
    ("cypress-io--cypress", "14e3b93e31241043cf160fd68424a3f74e1d1dfc2956a778c5c7d3985c691a2f", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("danny-avila--LibreChat", "dd045ac59d3b4fdd4ded2fd37498d1248f32ae90c3e454cf93a53896d1bf0116", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("denoland--deno", "0b07697e0505d83085072f731100bc065cdf52b47009cf06b304d3543a2ff4e5", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("django--django", "811736e6c5ea9d75f1f9bba816bbd35536629fb145692358e1424ee1653446d8", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("docling-project--docling", "60be025edd4a0082532fa258dc275b1f0e20566cc0a4b67923d8bc1d4ea7525c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("dottxt-ai--outlines", "f6bb2df1642b317d212784a8cc5dacf2d7e850f91653a3c364a44cb12f641744", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("drizzle-team--drizzle-orm", "73cc0feef2826be0d2c89f283bc5b3a111fb876afb70d8c2138fde21c9a5d9f0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("dtolnay--anyhow", "4ee9277d6c68e06cc52632767695c8c1cdcad2c030cfe3338f94b13941f683fe", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("dtolnay--thiserror", "8d75fb5c9565b95c7fcf0ee35d731fc289a88672143e25433f24e69c33ae55a8", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("duckdb--duckdb-node", "40f09f1ced1ba581b050fe418b61eb6da651fd9d16e999806ea31efc8d91b969", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("e2b-dev--E2B", "ae033676e141d6be80107a7102b6e99958e2653ade20e61b68b57acb56cbc29c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("earendil-works--pi", "04a7fbfce7894b52d0bb536aa4c154b6e7e1276a692a7a47cb1d3df8df5b63ba", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("encode--httpx", "4b64061e7476b37eead4476eeb2309ac34e7253bbdae8c5a93f21faef1d92506", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("encode--starlette", "ea0e372b7bdc873bd0688fb6522671da4c72db831a320a21936268568f6bffdc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("encode--uvicorn", "29f5c95666a5571df350570e34980cb1058ff558fe44608ad4037e7c932a6786", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("enricoros--big-AGI", "d198d4fde1361912935e52d3a13eede2544b6c9325a3c17ff829ac4c258cacc2", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ethereum--go-ethereum", "74562ccb84ebd6db0608059ad3407207a040fa02163e3cca0a18055430fcd154", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("excalidraw--excalidraw", "01a716cc1edec23154091247d64467b82ee452307c6efdc305dca7dbba15846c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("exo-explore--exo", "0a3e83b390e9f99d0c0503e8b1454601cf60f6077749f983bc4b07cdfc6642f1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("exp-p1-20261207", "8799cb95c8e92c20d1f903a1b35c2393127b59cd5518a18306e7e73033c48c40", "ez0XcT-DEiNzRzVFCxbEIr1eZhvHqG7skWDP4a4Ffl4"),
    ("exp-p2-20261207", "83148083d54c79fabd51c5b384b01afc7f7fdacb024a038f8905fb700a92f361", "SaGSnioBoYZuoDMuCSPTNLdypWpyG4mycE9GLmbeTig"),
    ("exp-p2b-router-20261207", "6f68f8dc4f0bc75818ff13e6d9268b278eef76669f0db37f44eb311416807411", "_jGUMrEJ3aq2OPY4Nkxcs_-WyqwTf1_6m94rcfgCpR0"),
    ("exp-p2c-router-v2-20261207", "05c12f34e847b17b6a84753aba7ecb6acd3449a67bb14fa8d543a5f2726d255b", "EZK-S5xNfyHhct_r2dYEGwe83O-FBSS7lQmi1nV8Q-Y"),
    ("exp-p3-20261207", "3923188c9bb6e8d3f8dfb2951d72738c43fec97d8054fd08a3bce1b89431e0b4", "MtfubF-IBRCs304wOhgLWdBmvepnsKplrP4uoHToFsw"),
    ("exp-p4-grpo-scaling-20261207", "428ce4bbc541bcc3bb36a9210f0fbfdece2597d43713db5200d5d1539ffc8070", "NFjuYZ4GSv_XfF8qtQFuDPdB-oMkPz7Z09WQ97a9hnk"),
    ("exp-p5-discovery-grpo-20261208", "ff8aa3d785db861ca1768d0258bfb7f72b12fd367d20b494b0ca7c2fd2b6e6f9", "8PwD-YyTF9X_hmUPCc2Q9tLxQtLea96Jed7gPFftyr0"),
    ("fa_01_ae_b1_first_autocorr", "8a6181d11e1b750e15b901583e063eae9eb6cd6a1eaf95cb746401b8a2e1239e", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("fa_03_ae_b6_sums_differences_c6", "759f08905f344e10d3388d476a2f9eb743939fb75e5eab650ee1050144bf7532", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("fa_15_tao_nikodym_f7_3", "bad30651102f7a169bf5cfc788566f0d0bda4e49ac3920969977aad02e1de708", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("facebook--docusaurus", "f2b4149bfe613fa87565f272f4d3679b0ba476df855521df0b89c2a605c6d77a", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("fastapi--fastapi", "b8d7868182a0fc62c32ad20f5629b52bf9a1e7e8714c83728369cf1fb2a8cdea", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("fatedier--frp", "1cdc4dea18b13f9685274a760272013806efeecd2142df54a5e4d5cb95478037", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("fb_01_h100_fp8_mla_splitkv_flashinfer", "61534a2abf2f791b7638ff154f3e591f01bafbaab26a2d015307c56d9527ee91", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("firecrawl--firecrawl", "079c428419e7f96b95d7b6396e69176ad045ebcf77564d0f1d720d8989dbd3d9", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("forensic-oss-gpu-kernels-20261209", "d479ed3ef3be31c98bb8d89fea1f2fab5f4f4a7cc4d16877ed8097d87195f7b0", "3u5PnifdJTjppGbs_anV07m9awl5m_33_Fj8nG-oNEw"),
    ("forensic-oss-gpu-kernels-wave2-20261209", "4d1445149b3939d8437f7ccd908913ffb6bd2171ac53d6f0be8ff7cf00d32117", "vw7QQWNjb0tMiGZwPD0VYtjAl-nWtShT3iH98GwStPs"),
    ("forensic-production-kernels-20261208", "b808aa4ae4f90c3aab41c7416a87e123ea1577633ba7aef4bfa45620215bf151", "JmN7mx6E2brJEePTt8-qe090j27TgwmrGMjwwk3Gbmo"),
    ("frdel--agent-zero", "f2cd3c98294558e6f61b398e64a5df076cf3b1746d81f2eff4f02468f9ac28f4", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ft1-episode", "dc1e4926e0cd6e97ed4b29e21fc013d0671f479ae6b5ffcc775d34473eab6540", "bgIivHmkH59ULMEfLysnhLarkbzdzx3KMd3xg2rk-mI"),
    ("ft2-three-cycles", "a4d57826bfac4efe2ec118c06d426238f9bb4b27a7b5dec4df79ea485835d299", "XwPn51o-vjAWzR-AAo5qYtxR6HO5yLvpRNV76pfzlhk"),
    ("ft3-second-operator-continued", "f0480ee4bcb22cc570e3f71ac8d9ddfeac563253a6f97470f3d095a93de4d69f", "5aU9suAHJLpE5UMLaCoNy_u9cqsgCmtEvEzchCjSm08"),
    ("garrytan--gstack", "fd160d916dc7c64b98e6554dd9658432fdc2f100a2f43be390993879144c43cb", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("geekan--MetaGPT", "0c8a5edcebe0243261116aabd2bcbf741ac4de4bff7a66f0fd21ff5dab924235", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ggml-org--llama.cpp", "3d3a1025cc6f9b99885556aeebe2987288e84161be4968e72a75074aed363f77", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ghostty-org--ghostty", "396e8b8b220b630d9ed7e7b4c6054934884052e1a8c02849564423c58f0c718a", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("gin-gonic--gin", "5ad9e6f445c07b74dbfb7273083a875e77dccdd5acc6fc9df0880f3726e4ad1d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("github--spec-kit", "9b4cfe3d2d3e977598203e79cadff774aed41fb7d21e0df21cadbe7807bd7a32", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("go-gitea--gitea", "03fdab03a1f22ba83eac3db3e89a56153197e8074ec14fed5bb143494853955f", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("gofiber--fiber", "65d84c2d766363e90d7f011628b55c64338a8eb935c8a9cefbfd7a6b269fbbb3", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("gogs--gogs", "aac5c6043c2aca0b382ada1750c5bb580ee4eeb646936a61bdbbd4988e0533bf", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("gohugoio--hugo", "4f1e98b0e42e1442682e0fae91ee0cb9b92d934162548b75fea9ff22abb9d80b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("gptme--gptme", "6d70d3608ad0b11c5ddceccf4d0a9e7acb53040f4d321aede9f18d884cdd56d2", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("grafana--grafana", "b5884e494e1a1d59eb8e5f4058b1e62c92ba7f2d04cfe22cdbc86f53f37c7520", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("guidance-ai--guidance", "9003bf443c0c50b30170afe099e71e62a4e3557593ef73a9a7fe6023bcd1db62", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("headroomlabs-ai--headroom", "16e9205c53a9d37504859750c35799ddd916ab1364e3cb1952e686272f14fc6f", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("hiyouga--LlamaFactory", "5a7a1ead58cdc5631b2b85cd42dfc50f988f5b949e51e9a5e4ee74d6dea85ee3", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("home-assistant--core", "28f0e3d779d0c09088970dd86ea8a3996c8eb92be21b4f4228272418888aff63", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("honojs--hono", "b48f96c63a2164028b285938ab63b4432625d5f8e64bf0f0c27a1f8c003c6990", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("huggingface--accelerate", "77b3a11a136be8734f27f9d1dba91b01a540e146b120d327e90b2b800a02adaa", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("huggingface--peft", "99e85980f0e46713502d579fbd0754fa1ba26856e8a8bba604c40968e1fdea22", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("huggingface--smolagents", "59f8e40131c8619fdc9ff14ff53712daea3b20d6e5d0f423879ecccab9141f9c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("huggingface--transformers", "322179886dde30f255bc8a10227065093767188ce094c93e4d821afc832b065a", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("huggingface--trl", "3e0d1a05a825c5b774c5eae92537d5d475c7856b34b6509c5783ff1f3ef084ab", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("hyperium--hyper", "5e0e61ab7930bfc5fe17f037eb159c052571e16941bb8dddae603a089e9f31a5", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("infiniflow--ragflow", "d721331dc0ddefadcd9723eed4cc53ce3eb6cc0ff80c2f0f65631a5bd23c956d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("jesseduffield--lazydocker", "ba91704dfca5c42cac9970bc5dd07a136966f19d2fe39d70bafb8dd155ab7ad9", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("jesseduffield--lazygit", "0f31d2ed13c6554a4c9af6a9e01be18521ee84c4eb4797d0ba4e049d20414d65", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("jestjs--jest", "ecfb04d71bb887c2a2d40c5b15018692df82ffa2f51907aebfa5054fba058f20", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("jgraph--drawio-desktop", "9c0206f10ddf6f5d3db638a3615cd4f429ec2d6fb8df31ab9651c89514a644bd", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("justjavac--wechat-miniapp-radar", "c539dd54d4e548a8cf2d71aa1736c49c603a4695eebbbb0fea4b819da17b25e2", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("koala73--worldmonitor", "81ce2d0fbff5fd133a607e5cee1d945670bf1807461a93136ed847f28c6c3b12", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("kubernetes--kubernetes", "2e22dfe8b250977c095366479594f8452c64ed28478284c1fa8e1beec779eab2", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("lab-self-potentiator-20261209", "065f9b0cf71d3e35a83dcba6f558620f24dcd6b24c33aa9ea6732ba2b51e63ad", "8Uf8ReDZ7zkztX2woUKEN9WG6Mu46judZjLe17LGWtc"),
    ("langchain-ai--langchain", "5746037043ca6dcdd3fa414f2b882e3293a5471f2515a58dce013220c5909fde", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("langchain-ai--langgraph", "c82cf11384dfc2184d445a220089f5abb55df5747d534dd4abcd24479f70d728", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("langflow-ai--langflow", "4c6714013b42fe9f186da4db9aaae424f401bcf7a0ef15196bf6bfdcf6172314", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("langgenius--dify", "4916b8d1c7ad6cbc1cf969950919dd4a52f56a2889433af775685e57d3d5d5d7", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("launch-x-steelman-reactor-20261209", "0566c1e0aedf3c10825c71ebb303117555fe586c218384acc3c53da619282c8d", "TpggUkUheGHZEgSXYtXNAyf5cIdEM3SXnzFPqvJSxTk"),
    ("launch-x-t1-nvidia-202612", "834f548a101bb69d7c068b1041e5064db101b4030cd21b3358f112a01e9646e8", "JAOB4TiW3XSEhoYekgJEd2aLm7g-b4ZBULiGvD_5rnU"),
    ("launch-x-t1-nvidia-ceiling-202612", "5b782402a1befdaba59a490f1c409be95b701dc53acf68fb98abd971d16bfbf3", "QlQ6CNnJYGtCOpipu83EymqGWaEa0wFgwXUSDUg_KiI"),
    ("launch-x-t2-mi300x-ceiling-202612", "1c0409b1927507a0c7503dd90c6d05540b1984c270ce3aaf6f3ef9641cffc224", "Z1xLevb9IlQe3drvAh6e5ypjlNjC1zvXJKyiE7UWtO8"),
    ("launch-x-t2-r2-multisilicon-202612", "1e367723b024663269b283bcc92e171af202816a481397d3fc203925379fa9bf", "-12qbvcuqCWoI3mETWfIsPEmhJgfU51Bdyq2Z-azZ4c"),
    ("laurent22--joplin", "5a45ec72a1710f1ff279b0a820ce71b05e8c7a1fecf6de22d43cfcfd711144e2", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("letta-ai--letta", "0be7d5c94cef9905b57eb846b736c2e4d8c6573026c0fe2e0358cb460bdfbb31", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("lobehub--lobe-chat", "a96170c65c44805f61e7dc3f1b53eb536bd338e27581d134c03a329bb2b57d34", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("lobehub--lobehub", "7d760abcb727508e3a78179a07524296c7697ad33c09b90b5095fe4d921c471c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("louislam--uptime-kuma", "ed1675de029ed9d9be242140984fe010c8f0fd33c336b54cc58277bc6945c328", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("luccahuguet--yazelix", "1de252255513b969f2ffb002fb6b0d16a37edb33a43140695650ddb76852f879", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("makeplane--plane", "3c24a610caf0649f0931f416d2273250aaf9b2c417d1f9bd7d6e23f005657f80", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("marktext--marktext", "4db628c8fb702b93acfd0389128898a001399d1ad5bf38532ccd5d9f51c72b1e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("meilisearch--meilisearch", "494c86a57d9434a5ed7bba49519c7c0f7dc7d94c9a9d3b86284266da518b6332", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mem0ai--mem0", "55f511003cd8643aae65707f087be3e719e33e755afa6872018753cc481c438c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mendableai--firecrawl", "4436e6934af0fc78b681e5d929f5a670dff2313ccd3da704dd37b0bb14ef1bba", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("meteor--meteor", "e859951022c203124a12ef496ff82ccb03d81bd5604bf982c766332cb7a25007", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mf_01_ramsey_r55_n42_zero_and_n43_frontier", "29f0d25941dd944ba2110f88cb5c16d5ab64e69b3cba356c8a9a6ce3b90191ff", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("mf_02_kissing_5d_and_11d_warmstart", "e95ac8e4684b05cca66e3661374effb4df58c43f6c1179b28c311d959bf98457", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("mf_03_ibm_gross_144_12_12_paired_bposd", "be092c57fe70dbe4c0f33c6d0b4480d4d462c7dcd776e9d1b12bcb52c23d8317", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("mf_04_zeta_pair_corr_clarabel_sdp", "76cda7bf0ba7bdf5a10ce70f9d90430b949b8b9a042e3a0b25fa0bb437ccd1cc", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("mf_05_unconditional_fluid_blowup_highprec", "bd51064736e3b1fb4b3d722ed5e809c8dea2ec7071606558d4fc748ce8f4dee1", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("microsoft--TypeScript", "5a526a99ad31bb372dbcd6b274e162b63c3517404468f62c27e47deb0dd418e6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("microsoft--Web-Dev-For-Beginners", "f2d0e667416f6b789175a0bc61677c4944f12fd6babecc027270e762314936ff", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("microsoft--autogen", "ed439056ffc249b07187199b3b179a4169de495de3519c28cc8b9fe841e01d38", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("microsoft--playwright", "bde6dbd2a9e9d1df755a49785106b84fe7f9c9dd91032637a96f0c0a490872a7", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("milvus-io--milvus", "ceffdea71ab2da3ec3a8d18206b598b4999fffae9ba1291481e01f8b890f59ce", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mitmproxy--mitmproxy", "fbd2d0827cbeec9d710390c170757a6e4f7155d1783ef3a2571d9724d48882ab", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mm3_alphaevolve_integer_tensors", "c94f28572006f3347a322c5019146d94aa73ef28d6902d8da7ef8505a573bebe", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("moby--moby", "f3283cbc3035d9a7d9f94a047f028a0c172db127d21a52740af06eaa14057ef4", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("modal-labs--modal-client", "8058d9f6cbeb89c186157620df99baaf510390404b25861004a51d9bc4ba9661", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("modelcontextprotocol--python-sdk", "c573d5e9f2f7b5625efc39fa6b471fad258d9a530ace92ca8093e8921f7d6b35", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("modelcontextprotocol--servers", "78f940929b1faa114bfae0e3922bb1c03e6be1ba3d6bfa0420f6c9f526ac1843", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("modelcontextprotocol--typescript-sdk", "355787ef8eb3a6d0041912da912de6e2b9e1a33333f0dec20a31820117df9a29", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mozilla--pdf.js", "753b719881903d26870fd14df4a10522fab6c4fc0696d0c72bff96ddab411810", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mudler--LocalAI", "634fec7351db281a433cbf465ea24c34c99ff6686e50a9fb6a15cb8ef8ccf3c4", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mui--material-ui", "de1fb7ae08d36a9880c7865454398cceb6a2ec60c15eeb072c601c8454c7796e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("mvanhorn--last30days-skill", "9f8e3cfe77643982d1f3676e2d03703b3ead6541abd959e1355526a399ae8f2a", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("nektos--act", "7f12a11dccc6ba87ffdd2ded48bd8beab3a1898aba287212098b052dd7e4abb0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("netdata--netdata", "afa8ea433e09550adb89361cdd55b777272f019f69aa7fe1bc3e9553f261a68f", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("nextlevelbuilder--ui-ux-pro-max-skill", "23e38deef4af8a906778f00aa92067fafbc51b46c39134ee67e8b36ba2f4cc21", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("nexu-io--open-design", "528dc8026510da08acf2503c1dff9d5e65113618a535c34dc18d9137a0a015e2", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("olimorris--codecompanion.nvim", "a5e745813169258619df2699b13a22795839b7f850890ae42a8ab1af86d30af4", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ollama--ollama", "a6d01754235c935a46385ab95ca511c6b93ebf0ff4b78d3d4cb95e397817cb8a", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("open-webui--open-webui", "5b3841b7a634245218ee5efe52d989d25782114df1e69d223f8d83730cfe2fd1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("openai--codex", "77ba9977a5420f29bbafea9b75796271ee20057ee1adc9fbb68fa96094b29da8", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("openai--openai-python", "b821d85ac45f2f7887856d6f1e5b836cc36106e188b6c3a199a859190cc5e1b6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("openai--swarm", "40e8753e06be8ac22b92df890274999079ee5fb4aeedcfd412d1622bd5f3cdb7", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("openinterpreter--openinterpreter", "df9768b80ddf13046e33aa9b33c08eeb378b1b59de439cccff55732b5673846e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ortho-o1-quantum-ldpc-codes-20261208", "f52df8d39682aed8fcd2450e4514a37e85b5dbe9bdbbe6a61bf8818be18f10f9", "4JytaV59dZvAT_TEsVfHg7WJK0inTje43LNJ284LNxs"),
    ("ortho-o2-cegis-superopt-zk-20261208", "97015542c86a26fe9fbfc49ef1b6bfe4e856815b06a2b0b3b5c9d003007ba04b", "_q20lxIFGUYtEeTHythTqEeo9xCsgv1Z05jtjQwPtaM"),
    ("ortho-o3-blind-physics-deconfounding-20261208", "48f867b8a8899167cd80f35a4676ee63abc61db8ff4988513100f379e2f47726", "hJARFvvah4Jm4c8RyNEQU3b0-PmcVC5VMaK9kX0bbeI"),
    ("ortho-o4-distributed-chaos-consensus-20261208", "92d8856630d33579c8f0fa3a3bf3d2137c485ac33d4c71c7f65423c6d078d8c9", "Eu28Q6ifPYASdzfQ93pEywJHydHXrtAT1mT6EeM3XRw"),
    ("ortho-o4b-consensus-lease-20261208", "3fff7e0a2c051974ed83c326497a704c5a94931dd1798f01608d60624d7ca188", "QERmnlQZEVzG7qKoO_3ET8hne_XHZxyp88Kcg8tKves"),
    ("ortho-o5-bilinear-tensor-rank-20261208", "84ee28aa1abb60d89b91ef0e1490a74f38098669bbe5b5e2a0753646108250ee", "qOBrk0Jp6ijbqVNBsmcYbWEpQjHurar3nXw9hy_x5hQ"),
    ("ortho-o6-crypto-bitsliced-sbox-20261208", "0c6f96b29492ccba111b2b11a1e096565549f166578cb5656508568d93b047e5", "V8vvfj-BShcR3hE3jibnduRX7jSI2lgi1JZuZ_7F0UI"),
    ("oven-sh--bun", "7f155b30771e60fbde457221abcaedb9123f15e6afad1d22ebc21d5a0994e984", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pallets--click", "9048ceb54a81953222e9b7fe2a0cbd1cbc8c9e89b32120a855910b57b81bf797", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pallets--flask", "cb296808f4df49167fb84b08ebaa0e84a0a6bfa8575f688c78a6c2004d02e964", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pandas-dev--pandas", "c43a5c2513bec1c2c4060ba307143e4d046d557b2c061f592ea8a4b073575ebf", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("paper-a-corpus-audit-20261207", "6d852e515f5e545740e6e4d1d2e6812295135273551f91bcddb1fcd74c3ec3a0", "_wkexYslH80U-YsPNaOX-lB0CmTYD0hAY85M5UKyeOw"),
    ("paperclipai--paperclip", "ce97acc89c556cf3715db0ead59a360a0c10bb8614d9249b5f5d0681d18aa777", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pbakaus--impeccable", "602afa73cb0c08ac938e45a5212f82c6d5c49759fbc2971c586055b28465eafc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("plandex-ai--plandex", "a16f33534b81f86be252674f692d422d5ea6090dad0725a6f5ec2f05fcc92880", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pmndrs--zustand", "b973f756cf959dcd0e2780e23e10c77244da84956799d5ecee729e88379c2fa0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pola-rs--polars", "8985c4b18976fa661e0449598f9f6e67dcbc907c63f8ab4eb6a4fdce5ad22a32", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("prisma--prisma", "9b8f8c18d20448a15415c4c8eb7203273f9b34e1893d733604a766f8081c6ab8", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("prometheus--prometheus", "9a42ce489db1b3964cce60e889555d472a941183a503f887d8b5526bdf6fcf9b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("psf--requests", "e7168fa2f391e9b560402599ca7df080bec7b9938399477703f3c2f7ee41199e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pydantic--pydantic", "fa06b8b4d86d44430d0e80092510fd56b166af08fc38efc0444c589258f072b6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pydantic--pydantic-ai", "965b34ef47825b9781efd85e97f1da188efb9076fd7773008239d962b3f8589d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pypa--hatch", "b741d562534a8d279402aef6c5c68c0633372138a3f6fbde0522b1c9e3b0ec75", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pypa--pip", "cae34f8816ba1310054a775bae04845e9547450a5074290c2bffc3bf91b2ad00", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pytest-dev--pytest", "c46338338901b926e69f57dc8422a6821140f338aa0041e563d33e3742219596", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("python-poetry--poetry", "a4a05080a9b871b7cac2453c7573d5e11442c7bd171006cdd0f90a57db0b09e0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pytorch--pytorch", "f431bf7cec4086141c0bf98eaad135474125b5a58847727c3b8a443bcfde0ef3", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("pytorch--torchtune", "e89284647d1bd7c5b83f26764e68af8fb2112bca26b9aee8e6776193baaaee87", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ray-project--ray", "d5a4c7c3f64543e4d7127c4e68a603df2572ac9934ba5801e2bed2cbb7821c98", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("rclone--rclone", "54360ef556774c5045fb8d0a9ef7e940c1ee331576307d5bf1fb3a3fc728aa56", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("reactor-12model-pantheon-20261208", "5048048e5fca74e8530b084c7c4feca15dd3530a2ed2e53056b0f10bfd89954e", "_Pe_23fyumjTO5ptzOcDFxxltEzwGKxyVAJBTm0jiLc"),
    ("reactor-discrete-combinatorics-deep-20261208", "a6dc787b9bb437811d4bc86f2990c8408ae46896617ec3d20fd645f4c48c2dc7", "cQTX54y_sMjAyHwc2pvpjqCdv3l_Rez1tKflkWVpBIk"),
    ("reactor-erdos-alltime-20261208", "f9350ac19869ec16cc99b3a7124344c0ac77dd09989a33cda17494001d4b67c2", "XoGLG-Hq1f7GB6VSzmQIuJy0faIkiavIeR47gzYe5eY"),
    ("reactor-erdos-asymmetric-20261208", "f45544d00994eb85bea47b86d8ac37640dd2fae167469f2b3acad6d109505261", "Zzo8MorS399hzXfwLhwrh11O96uaHQfXP4h0s7jsxuE"),
    ("reactor-erdos-sidon-records-20261208", "6e7563be68e3482875b6414eca111813375c960fc2304ef9f7943ad28d22fa6b", "VEYKH_sXLwYbQLkTRFFFShzOQoYNO8mjXHrN_uj79VM"),
    ("reactor-h100-gqa-decode-20261208", "59882272a6ab8e01b384e18da44cd1504ec377b047ddecd18bbf4485f65f4f4b", "cTshU4CFCy7wvn1rLn0brizGu4Z9T7jm6v8YEGeNFE0"),
    ("reactor-h100-kernel-20261208", "ec19d4787a623febc022e66b8736636233d09a0f1a6df02abb95ca00d94237a2", "HigAELJQufcj88i_2m27JVY-9WnKXyxCcTrc7uqo_Gw"),
    ("reactor-kakeya-ring-records-20261208", "05eaacb86f7e5a6ae81b1d9edefe1cc2c476cefe33a0fa83d69c27837d8a8e29", "23Ovq4XTDTK-G8AnflNSB5b5f853rG0VDggMLYmqJFo"),
    ("reactor-math-discovery-20261208", "c4f244745be0da08560426fc459bb65c916b193c80fa13530eda5cad9f10b154", "sWh4beGL9OEBW3NKr2x50wFuAJSRWj6RuHnE1Wan158"),
    ("reactor-overnight-math-records-20261208", "55c1a9dfa5d1c73e6c3160fda327cb200c3087dcb99c4ebfd13e332cc553f503", "khpmFsYsjLJiYzR6qunqyq4kY3I4NROslqVrjnmHq9k"),
    ("reactor-world-record-blitz-20261208", "959d4709b4b39c5a7adc5af95a8b427968f46ad3181631523185d23e4198f0f8", "Co1CDNEICQe6S6W_ZlX7RQeFSWDU18Vb5y6RVaoVnS8"),
    ("realworld-apps--realworld", "2bf83cbbfc8af2142fc8a10b6ccb71552ae2ce1f2bffdaab62e934a045ce93be", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("remix-run--react-router", "22444ac821808968c8f74c294b5ba6587335de81dc06ac4af3a183b759dbbd9b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("remotion-dev--remotion", "b75e51511a9d0ef4cc9663891aa5c6ccf72b4a52c18de8e9a7b768e24e0f1024", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("roboflow--supervision", "8e1a7c99201b89465cd84c3b998198eba437926eebdf2b25b6d16b4e40529f7e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("rohitg00--ai-engineering-from-scratch", "35d39c41bf7c5782d693708056c65d4da184f95b0ba5964fe23704fd9fa2eb85", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("router-for-me--CLIProxyAPI", "3f85d9be52f3dae2eb55f583a483458067591e2b7d35ee7bc4e807f53564b2d0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("rtk-ai--rtk", "335e8844287f6971cfd4e73f7937504e1b5ef05d0efa182cf7f7d51ae72a5f48", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("run-llama--llama_index", "3fc1070e2b19e190e2250a5a6a23dfc11fbda28f18d3cf7d208c40ca6d215d7b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("rustdesk--rustdesk", "84f1bc5e17cff3f7a937e5878cf0218999c86fab361a7d4234c54034fa13f2cf", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ruvnet--RuView", "9c5f6523b3afebecc37991006638f64f127df7424bba8e57d8d36f49f55b0680", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ruvnet--ruflo", "9609d8dc5cc1a731405944de06cd308632447aae091c39440446cfd6b116d82b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("santifer--career-ops", "2e1349bbd03ca3345e3d8a3bfabff5640b917e62efe64468b4b5b4ccdd6fedd3", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("scikit-learn--scikit-learn", "1cd5e8dd4cd95f3b7d15de8da99e7488ebd6147af2347d1244b000e2da361e9d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("serde-rs--json", "dccec02ebfc3a1f38b0736fabe0009ee4f791d167db7a71b128510b274ffef7d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("serde-rs--serde", "7a16f31594ebf0a364b969fef06bc192b31c2365e2e081564815127f7b24ea08", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("serverless--serverless", "6c0bcb96ab5c96c190526ff93e3c842a612661dc6b70b6a9b42d855fcd12637c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("sgl-project--sglang", "b6eb423085af76a18247132392ceac1f04d88cf777823d3ec9e9b6cca6491617", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("shadcn-ui--ui", "f4dad3a747169bb03a47f48419a70542e0dd86a8dbc4380197416bda6618cc44", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("sharkdp--bat", "1d2566be36f2d3ae4c145e75e1ed36e84d8f1e43a4e05a5570a4c9d6d2d12bb6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("sigstore--rekor", "358b475452ade7dff71653b4fa7e032ad5ecc33979a9222b9e80573deb2bdb21", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("sigstore--sigstore-python", "1b6271c82450a3d308409f69d3b10f3bbeaf865d8a8e9128ced08d40e4ed8844", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("siyuan-note--siyuan", "f667a940e5b940bb5184851afdee468a6a922eac5fe9cf5174e8a9e7737c0c98", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("smallcloudai--refact", "8b4d044b3f2a0673ed8b19b4d38bb4cd565c872bdb6c39c89cb8c867a8e8ad32", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("spf13--cobra", "ffb2aae72dcb7f67c9bd69c0d539665992efad7a6630dd89061af4c76878844c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("sst--opencode", "d10aa35eda59706e733e9ef907221e1f048bb91c5fbbff603c890cca7aa8c9e8", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("stanfordnlp--dspy", "da03818bfb435913b7bc093bc643092b6e8a872d6ec7fb523f2988ed3ead3c9c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("step3-qwen25-l4", "30032f2a662440e0ebf9ac6f8c53ea5d79f6ab80589b3090cca5fd73fbe2550d", "Hmpm3tWgBO7FY5KYufbXPErHc-DZUxHX0y5Gi7kOtNA"),
    ("stitionai--devika", "198b3ce510b972dde629419e744d97827429868d7d2174f8d1eccd2fc0035834", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("storybookjs--storybook", "69a41d6565db74b40879327b02701c79f2ad1af7cedc766bedbed7a40667126e", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("strapi--strapi", "de9a2b74f119d25cb028670bcbda7c1d4dece2e30af32540f6403971f4dd03d6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("streamlit--streamlit", "de2a2366f84c298cf5faadc87e61d366a3481c78b17943cb387df0c8f2b07d0c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("supabase--supabase", "3057154f88d979a4acf043310df274c30f07559f8623f19934375eea682abad6", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("sveltejs--svelte", "dfe3f8c6b8268c7e6cda366fda8f58c224837f050c887c73fea5f315d449957b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tailwindlabs--tailwindcss", "298480d9671134c65193f9351493228a3384a3a0c61b745b0490820ca18cc18b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tanstack--query", "aad74203d17ecd48e91b324ab1db6796397d58cade652247e271aa5d43e214a7", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("thedotmack--claude-mem", "e73e9c540aa6bf909bb4dd07af8182ba50fa3d4758a2d56466570bc043c46c3a", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tiangolo--sqlmodel", "4d5b3677c9456d2cd63b65335385c4cb75aed39362fd19fd30fff7d63003499d", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tldraw--tldraw", "c4c661c89ae5678720004b6f2f67e9affafc01490b1929b98d466a7bf86dce62", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tokio-rs--axum", "a206865a4241a1cee8b5f3d76c736b665577fa56e467cccc7fef3f22eff706e8", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tokio-rs--tokio", "d6c9a70e043bdb9297fc61677d635898d54454fcc076903bacae1d5fac88e18a", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tokio-rs--tracing", "c2f5a3d5022d73ca476f69539fe27011b8822bbaf793895a3d5da8e55506c821", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("traefik--traefik", "93213a5a0ec6d7bc3adf06d27cb63a2c87bcb6eaf0df7458b073ce5cb365165c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("trpc--trpc", "978bb719b60879d6dd4357ed040992e487a0ab9e6982e5ce5f97957e7829a568", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("tw93--Pake", "d80327b4226f73565f3cef02f03717c2a5596223bcb70495e4616404b66eed86", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("twentyhq--twenty", "b90505a0700671eee55ca1e043921fd1b12bc2d2e16cb74990a5577824f54eba", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ultralytics--ultralytics", "a5c8b9808be625abc478dfc58cac893075a7298d5a291fa61e7346bea0bc3ec0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("ultralytics--yolov5", "cbc7d11967b6bfa851bcc5173088c0e6f2c20554208e83466af6c652f6f14a65", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("unclecode--crawl4ai", "aa91e4f3101f15fd451f3d236f98952b28b9dc0415e7abacdba87a2203a9bcc4", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("usememos--memos", "22d230250f6a2dbf56777dc0b5e449e0a25c9ec0bd3c53b399a2c20252cf0ea0", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("vercel--ai", "13cd56456e974ecabc3f0ff6493b9cabbce64d59a22ab2b5e8e30b6e0fd67fdc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("vercel--next.js", "2913b1d7531912c5d7cb551da48ecf55de655601e8bcc07edf9e7e401babc677", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("vitejs--vite", "f74db724fe7151fa4907767f05c5d3739f45fa65e598c5c20d70de3973cacc97", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("vllm-project--vllm", "342e78ced19bfd30d3d01d617f3b4e28e04619aa1bc2f269124142a6fe402495", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("voideditor--void", "c05bea4e58944b16b6f1444247ef7c93e0ef7504c4aa4db8302922977dc7ca8b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("warpdotdev--warp", "879ee0cf82a8703524ec09b04607e19b7433f96d95e8ddf2c0213f583f4404d1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("webpack--webpack", "1bd5d5e8bbba52b81f569708778bda44b7b99670696253647f833f600bcc1c9b", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("wild-bug-01-camel-ragbench-label-leak", "c5908587b617affa1dbc861237ab59c6810f28b5bdc25943a3ccbeac74bafb33", "LFc9J-3iMfoCSjsmpJ-h_TBY5-TizwzOeprRe2IfzVo"),
    ("wild-bug-02-camel-gaia-modality-survivorship", "e0cf03b6b8810860e79bfbe61fec88a57fbe918100c0325220983670da95d15e", "71WLgaTEx16_REUfFuHDKWuPDPeMZ6rdMkkn8E-NO84"),
    ("wild-bug-03-qwen-agent-gsm8k-decimal-truncation", "43b6621b7d3732f68db26842340847afe484dfc33077f61907e35c72de202478", "i5i0RQ-AGdKe2sIarHDW5jUkGpUGAakwxLYmP_sOLvs"),
    ("wild-bug-04-smolagents-partial-denominator-survivorship", "c45a94f999cd22722dc8f35528917a5aa7afb188792e89cb76e335b37b2e4ea8", "MSXrM5xXK_hyDxhygrEWZhvTkl41yHNHT1OMJsquoM4"),
    ("withastro--astro", "39c22161bc48387e3f2d2e81cf7349cbc05949acaee22dcd88fec7c0f080a531", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("xtekky--gpt4free", "f44e5ca7f3dc8d69734ef11429bdfb22a70d8c51a94f2a10f51305132aa5828c", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("yetone--avante.nvim", "3e801f4fb41a874a7ea451b22ee777e262411469caf984272b8dc45a548869f1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("zed-industries--zed", "3e9f8c3614ccf6f30ce7c13e6f19b7e08b040dd857679b5135c54b48b7fbd173", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
)

PINNED_CRUXIA_CAPSULE_BY_CONTENT_ROOT: dict[str, tuple[str, str]] = {
    root: (ep, pub) for ep, root, pub in _PINNED_CRUXIA_CAPSULES
}
PINNED_CRUXIA_CAPSULE_BY_EPISODE_ID: dict[str, tuple[str, str]] = {
    ep: (root, pub) for ep, root, pub in _PINNED_CRUXIA_CAPSULES
}
_PINNED_CRUXIA_SLUG_ALIASES: tuple[tuple[str, str, str], ...] = (
    ("567-org--instructor", "be9109e410ae0e957b6309e8dcedd2f1b19eeec03d38a0da82831408892272d1", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("Graphify-org--graphify", "ecafd40dca58f97aa89c222d797c32348543c71f83167d5929ca3408cfe620fc", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("arena1-living-memory", "046ca7b62a823ef7aab36d1597ddcd7ccadd3562decb4d198492f6dadbb51a25", "o4mwDEqrwq3HdhxIJANRqm6CzRu9Tqe_JEuf3TC9Cl8"),
    ("arena2-wild-forensics", "1f1addb03f658fa424f17ac6c5cf49acb3fbf1c795c8ac8918f1ac7a836189cb", "nCbVVUtOn0m7gFFlrJGKJKP7mDzXzyNu9-uyKhRGynU"),
    ("catechism-step6-holdout", "d3a20d356c36023f99e2396cb04f78b2a6b45ef76f62be0e166b89fd3a17a1c0", "BMNsLEBNRH1EAMACciEqvUMmb_Hiqp8WwcEXMyyhxjg"),
    ("col-01-sft-vs-rl-generalization.collision", "32c402aa57387dbfbca18354702157bab08b88be352b2a93cc2a98fce34c30e2", "cCp0TkjHleJGUvyJqi1c0a-B20Xc5wmvXzj1h56rYHg"),
    ("col-02-rl-capacity-pass8-headroom.collision", "e875e0d937642505a6b83cba19ccd6ec24a70e99828e32bdcd50708beb72003f", "lp-WxWo1hbIlquAvE432MWp0ZRfm5dFQsnAGXdULC5A"),
    ("col-03-drgrpo-verbosity-truncation-bias.collision", "fe8539b115ed2f82750775a39a539a807b83a3968f0a6577fba4e8ac2df29b9a", "6PC6q95HAMUOIR17fYE94Lj35930FEWHd7-30_W--Oc"),
    ("col-04-format-restriction-vs-grammar-ast.collision", "448d64b86edd7e921a82532871a056386c05e0bb380a8b968c8c4fb72b9571d7", "cznhy13nJI3punmLJUG2pKnEzdhZYXh8CUOOD7dMzbQ"),
    ("col-05-vector-rag-vs-temporal-intervals-longmemeval.collision", "81e74b3f3cb67f04e09217d7326d95d0baad9d96e434e112424b463ae48fa538", "LqwWyJ255wVpdOL6kPyG6UkT2-32YBKKNOciIPzn308"),
    ("col-06-continual-lora-vs-external-ledger.collision", "3a0fa93ea71bea41138032305c36719684fd62fda28fe5eaae81ecff266cde74", "cFjT1xNWfX7gC7Zrw8bQuSUzvQF-HH9-lO-pPP298Fk"),
    ("col-07-ruler-literal-vs-nolima-paraphrase.collision", "611b67de775b8e9379f26627aa51fe04ac09804663b9d1869204ee865f212533", "_FKjiaYzsnaPGjI9zAByp66FghFED5S1-IcYiLDuG4s"),
    ("col-08-intrinsic-vs-executed-self-correction.collision", "0fa7ee2f4cff75f7402a31849feb779c1ae902e0859309bd4ec616333bab1d66", "eDQa_-0ERjokUWX_0tOcd9y8JbolbZJRWigIM4XKqfw"),
    ("col-09-majority-vote-vs-execution-verifier.collision", "66e2b41a8231355cd87a77d4310988d9771678bf02cc1bae54731aa30a272352", "JsXCfLFUekQugCZU-L6gv0GaUlM5UCRbaNdp3dqwDbM"),
    ("col-10-many-shot-icl-vs-context-rot.collision", "a2b5d78b3ce9603d330be1c618bf4fcf40c2b003260f5b051391f24c29866e9c", "2hVbSBK9JGBUTuP6rCMZXczKPG1AxHI5M1V_wAk1oI4"),
    ("col-11-associative-ppr-vs-prov-invalidation.collision", "268a9ae6efa827cf7f17b6d3cae76ea6863fa211992cc70da82e67956703da98", "oamp3QDmwdyhqNAPUtij7SsAgZo1UHB5mdZJzbjyQvo"),
    ("col-12-gsm-symbolic-isomorphic-rename-fragility.collision", "2526e666273ca5adc1da4f7a966a6a52c60e9c323999492f5b2270fb1e8b78a5", "WrYOFVPJGm1dmU4axDGj30VPorxy96zTGdDd6sTabW0"),
    ("collexiv-muse-30b", "e777e7ac9e4d4b5ecb9d3b12abaea5ca0b1d66609f8042c86056580031978e8b", "v3s_OSbglOJZCX10H-yK4ygXt3i00M9ik6aIUgKO1JU"),
    ("exp-p1", "8799cb95c8e92c20d1f903a1b35c2393127b59cd5518a18306e7e73033c48c40", "ez0XcT-DEiNzRzVFCxbEIr1eZhvHqG7skWDP4a4Ffl4"),
    ("exp-p2", "83148083d54c79fabd51c5b384b01afc7f7fdacb024a038f8905fb700a92f361", "SaGSnioBoYZuoDMuCSPTNLdypWpyG4mycE9GLmbeTig"),
    ("exp-p2b-router", "6f68f8dc4f0bc75818ff13e6d9268b278eef76669f0db37f44eb311416807411", "_jGUMrEJ3aq2OPY4Nkxcs_-WyqwTf1_6m94rcfgCpR0"),
    ("exp-p2c-router-v2", "05c12f34e847b17b6a84753aba7ecb6acd3449a67bb14fa8d543a5f2726d255b", "EZK-S5xNfyHhct_r2dYEGwe83O-FBSS7lQmi1nV8Q-Y"),
    ("exp-p3", "3923188c9bb6e8d3f8dfb2951d72738c43fec97d8054fd08a3bce1b89431e0b4", "MtfubF-IBRCs304wOhgLWdBmvepnsKplrP4uoHToFsw"),
    ("exp-p4-grpo-scaling", "428ce4bbc541bcc3bb36a9210f0fbfdece2597d43713db5200d5d1539ffc8070", "NFjuYZ4GSv_XfF8qtQFuDPdB-oMkPz7Z09WQ97a9hnk"),
    ("exp-p5-discovery-grpo", "ff8aa3d785db861ca1768d0258bfb7f72b12fd367d20b494b0ca7c2fd2b6e6f9", "8PwD-YyTF9X_hmUPCc2Q9tLxQtLea96Jed7gPFftyr0"),
    ("forensic-production-kernels", "b808aa4ae4f90c3aab41c7416a87e123ea1577633ba7aef4bfa45620215bf151", "JmN7mx6E2brJEePTt8-qe090j27TgwmrGMjwwk3Gbmo"),
    ("marsshot-alphaevolve-333-matmul", "c94f28572006f3347a322c5019146d94aa73ef28d6902d8da7ef8505a573bebe", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-alphaevolve-b1-autocorr", "8a6181d11e1b750e15b901583e063eae9eb6cd6a1eaf95cb746401b8a2e1239e", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-alphaevolve-b6-sumdiff", "759f08905f344e10d3388d476a2f9eb743939fb75e5eab650ee1050144bf7532", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-fluid-blowup-r7", "bd51064736e3b1fb4b3d722ed5e809c8dea2ec7071606558d4fc748ce8f4dee1", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-h100-fp8-mla-splitkv", "61534a2abf2f791b7638ff154f3e591f01bafbaab26a2d015307c56d9527ee91", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-ibm-gross-144-bposd", "be092c57fe70dbe4c0f33c6d0b4480d4d462c7dcd776e9d1b12bcb52c23d8317", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-kissing-5d-11d-r7", "e95ac8e4684b05cca66e3661374effb4df58c43f6c1179b28c311d959bf98457", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-ramsey-r55-lean4", "29f0d25941dd944ba2110f88cb5c16d5ab64e69b3cba356c8a9a6ce3b90191ff", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-tao-nikodym-f7-3", "bad30651102f7a169bf5cfc788566f0d0bda4e49ac3920969977aad02e1de708", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("marsshot-zeta-pair-corr-r7", "76cda7bf0ba7bdf5a10ce70f9d90430b949b8b9a042e3a0b25fa0bb437ccd1cc", "5TVWIemRAk7907Q1hlrv7AMrOadNaF2F0ht7Rujug10"),
    ("modal-org--modal-client", "8058d9f6cbeb89c186157620df99baaf510390404b25861004a51d9bc4ba9661", "ClwZVTumjBYS6WzKogt1HzCsAObPIaMTtaewDTVIy_M"),
    ("oss-gpu-forensics-20261209", "d479ed3ef3be31c98bb8d89fea1f2fab5f4f4a7cc4d16877ed8097d87195f7b0", "3u5PnifdJTjppGbs_anV07m9awl5m_33_Fj8nG-oNEw"),
    ("oss-gpu-forensics-wave2-20261209", "4d1445149b3939d8437f7ccd908913ffb6bd2171ac53d6f0be8ff7cf00d32117", "vw7QQWNjb0tMiGZwPD0VYtjAl-nWtShT3iH98GwStPs"),
    ("p3-bezier-gpu-curves-20261210", "e3a63d06cc080a52d9efe376a77d9cf01f955f7d44efe94978fd033f2fb3e3b7", "lRgRLQ1lsPjTWqylxQZrEb6GyuM0vDm0Ar0iJsQBI2I"),
    ("paper-a-corpus-audit", "6d852e515f5e545740e6e4d1d2e6812295135273551f91bcddb1fcd74c3ec3a0", "_wkexYslH80U-YsPNaOX-lB0CmTYD0hAY85M5UKyeOw"),
    ("reactor-12model-pantheon", "5048048e5fca74e8530b084c7c4feca15dd3530a2ed2e53056b0f10bfd89954e", "_Pe_23fyumjTO5ptzOcDFxxltEzwGKxyVAJBTm0jiLc"),
    ("reactor-bilinear-tensor-rank", "84ee28aa1abb60d89b91ef0e1490a74f38098669bbe5b5e2a0753646108250ee", "qOBrk0Jp6ijbqVNBsmcYbWEpQjHurar3nXw9hy_x5hQ"),
    ("reactor-blind-physics-discovery", "48f867b8a8899167cd80f35a4676ee63abc61db8ff4988513100f379e2f47726", "hJARFvvah4Jm4c8RyNEQU3b0-PmcVC5VMaK9kX0bbeI"),
    ("reactor-cegis-superoptimizer", "97015542c86a26fe9fbfc49ef1b6bfe4e856815b06a2b0b3b5c9d003007ba04b", "_q20lxIFGUYtEeTHythTqEeo9xCsgv1Z05jtjQwPtaM"),
    ("reactor-consensus-lease", "3fff7e0a2c051974ed83c326497a704c5a94931dd1798f01608d60624d7ca188", "QERmnlQZEVzG7qKoO_3ET8hne_XHZxyp88Kcg8tKves"),
    ("reactor-crypto-bitsliced-sbox", "0c6f96b29492ccba111b2b11a1e096565549f166578cb5656508568d93b047e5", "V8vvfj-BShcR3hE3jibnduRX7jSI2lgi1JZuZ_7F0UI"),
    ("reactor-discrete-combinatorics-deep", "a6dc787b9bb437811d4bc86f2990c8408ae46896617ec3d20fd645f4c48c2dc7", "cQTX54y_sMjAyHwc2pvpjqCdv3l_Rez1tKflkWVpBIk"),
    ("reactor-distributed-consensus", "92d8856630d33579c8f0fa3a3bf3d2137c485ac33d4c71c7f65423c6d078d8c9", "Eu28Q6ifPYASdzfQ93pEywJHydHXrtAT1mT6EeM3XRw"),
    ("reactor-erdos-alltime", "f9350ac19869ec16cc99b3a7124344c0ac77dd09989a33cda17494001d4b67c2", "XoGLG-Hq1f7GB6VSzmQIuJy0faIkiavIeR47gzYe5eY"),
    ("reactor-erdos-asymmetric", "f45544d00994eb85bea47b86d8ac37640dd2fae167469f2b3acad6d109505261", "Zzo8MorS399hzXfwLhwrh11O96uaHQfXP4h0s7jsxuE"),
    ("reactor-erdos-sidon-records", "6e7563be68e3482875b6414eca111813375c960fc2304ef9f7943ad28d22fa6b", "VEYKH_sXLwYbQLkTRFFFShzOQoYNO8mjXHrN_uj79VM"),
    ("reactor-h100-gqa-decode", "59882272a6ab8e01b384e18da44cd1504ec377b047ddecd18bbf4485f65f4f4b", "cTshU4CFCy7wvn1rLn0brizGu4Z9T7jm6v8YEGeNFE0"),
    ("reactor-h100-kernel", "ec19d4787a623febc022e66b8736636233d09a0f1a6df02abb95ca00d94237a2", "HigAELJQufcj88i_2m27JVY-9WnKXyxCcTrc7uqo_Gw"),
    ("reactor-kakeya-ring-records", "05eaacb86f7e5a6ae81b1d9edefe1cc2c476cefe33a0fa83d69c27837d8a8e29", "23Ovq4XTDTK-G8AnflNSB5b5f853rG0VDggMLYmqJFo"),
    ("reactor-math-discovery", "c4f244745be0da08560426fc459bb65c916b193c80fa13530eda5cad9f10b154", "sWh4beGL9OEBW3NKr2x50wFuAJSRWj6RuHnE1Wan158"),
    ("reactor-overnight-math-records", "55c1a9dfa5d1c73e6c3160fda327cb200c3087dcb99c4ebfd13e332cc553f503", "khpmFsYsjLJiYzR6qunqyq4kY3I4NROslqVrjnmHq9k"),
    ("reactor-quantum-ldpc-codes", "f52df8d39682aed8fcd2450e4514a37e85b5dbe9bdbbe6a61bf8818be18f10f9", "4JytaV59dZvAT_TEsVfHg7WJK0inTje43LNJ284LNxs"),
    ("reactor-world-record-blitz", "959d4709b4b39c5a7adc5af95a8b427968f46ad3181631523185d23e4198f0f8", "Co1CDNEICQe6S6W_ZlX7RQeFSWDU18Vb5y6RVaoVnS8"),
)
PINNED_CRUXIA_CAPSULE_BY_SLUG: dict[str, tuple[str, str]] = {
    **PINNED_CRUXIA_CAPSULE_BY_EPISODE_ID,
    **{slug: (root, pub) for slug, root, pub in _PINNED_CRUXIA_SLUG_ALIASES},
}

# ── Canonical serializers (`CANON_VERSION = 2` UTF-8 & `er1-spec` ASCII-\uXXXX) ──

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def er1_sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def canonical_v2_bytes(value: Any) -> bytes:
    """`CANON_VERSION = 2` (`lab-core` / `crux_family.py` v2): compact UTF-8 JSON,
    recursively sorted keys, signed 64-bit integers only, no floats, no NFC."""
    def _check(v: Any, depth: int = 0) -> None:
        if depth > 132:
            raise CapsuleVerificationError("JSON nesting exceeds codec limit")
        if v is None or isinstance(v, bool) or isinstance(v, str):
            return
        if isinstance(v, int):
            if v < -(2**63) or v > 2**63 - 1:
                raise CapsuleVerificationError("integer exceeds signed 64-bit range")
            return
        if isinstance(v, float):
            raise CapsuleVerificationError("floating point JSON is not supported in canon v2")
        if isinstance(v, list):
            for item in v:
                _check(item, depth + 1)
            return
        if isinstance(v, dict):
            for k, val in v.items():
                if not isinstance(k, str):
                    raise CapsuleVerificationError("JSON object keys must be strings")
                _check(val, depth + 1)
            return
        raise CapsuleVerificationError(f"unsupported JSON value type: {type(v).__name__}")

    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


_CRUXIA_RECEIPT_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-or-v1-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bak-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bas-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-]{16,}", re.IGNORECASE),
)


def canonical_cruxia_receipt_v2_bytes(obj: Any) -> bytes:
    """Exact `cruxia.receipts.canonical_crux_v2_bytes` serializer: sorted keys,
    compact `(",", ":")`, `ensure_ascii=True`, floats formatted `f"{val:.8f}"`."""

    def _sanitize_for_v2(val: Any) -> Any:
        if val is None or isinstance(val, (bool, int, str)):
            return val
        if isinstance(val, float):
            return f"{val:.8f}"
        if isinstance(val, (list, tuple)):
            return [_sanitize_for_v2(x) for x in val]
        if isinstance(val, dict):
            return {str(k): _sanitize_for_v2(val[k]) for k in sorted(val.keys(), key=lambda x: str(x))}
        return str(val)

    clean = _sanitize_for_v2(obj)
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    raw = re.sub(r"/(?:Users|home|Volumes)/[A-Za-z0-9_.-]+/", "workspace://", raw)
    for pat in _CRUXIA_RECEIPT_SECRET_PATTERNS:
        raw = pat.sub("[REDACTED_SECRET]", raw)
    return raw.encode("utf-8")


def _assert_no_lone_surrogates(v: Any, depth: int = 0) -> None:
    if depth > 132:
        raise CapsuleVerificationError("JSON nesting exceeds codec limit")
    if isinstance(v, str):
        for ch in v:
            if 0xD800 <= ord(ch) <= 0xDFFF:
                raise CapsuleVerificationError("unpaired UTF-16 surrogate in JSON string")
    elif isinstance(v, list):
        for item in v:
            _assert_no_lone_surrogates(item, depth + 1)
    elif isinstance(v, dict):
        for k, val in v.items():
            for ch in k:
                if 0xD800 <= ord(ch) <= 0xDFFF:
                    raise CapsuleVerificationError("unpaired UTF-16 surrogate in JSON key")
            _assert_no_lone_surrogates(val, depth + 1)


def parse_strict_json(raw: bytes) -> Any:
    """Parse UTF-8 JSON rejecting duplicate keys, NaN/Infinity, -0, and unpaired surrogates."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CapsuleVerificationError(f"invalid UTF-8 JSON: {exc}") from exc

    def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise CapsuleVerificationError(f"duplicate JSON object key: {k!r}")
            out[k] = v
        return out

    def _reject_constant(c: str) -> Any:
        raise CapsuleVerificationError(f"non-RFC-8259 JSON constant forbidden: {c}")

    def _parse_int_strict(token: str) -> int:
        if token == "-0":
            raise CapsuleVerificationError("negative zero integer token is not canonical")
        return int(token)

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_pairs,
            parse_constant=_reject_constant,
            parse_int=_parse_int_strict,
        )
    except CapsuleVerificationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CapsuleVerificationError(f"malformed JSON: {exc}") from exc

    _assert_no_lone_surrogates(parsed, 0)
    return parsed


def decode_canon_v2_json(raw: bytes) -> Any:
    """Decode UTF-8 JSON under full `lab-core` `CANON_VERSION = 2` rules:
    unique keys, no floats, no `-0`, no NaN/Infinity, no lone surrogates,
    depth <= 132, and signed 64-bit integers `[-2^63, 2^63 - 1]`."""
    val = parse_strict_json(raw)
    canonical_v2_bytes(val)
    return val


def _utf16_key(s: str) -> tuple[int, ...]:
    out: list[int] = []
    for ch in s:
        cp = ord(ch)
        if cp <= 0xFFFF:
            out.append(cp)
        else:
            cp -= 0x10000
            out.append(0xD800 + (cp >> 10))
            out.append(0xDC00 + (cp & 0x3FF))
    return tuple(out)


def _er1_escape(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        elif cp < 0x7F:
            out.append(ch)
        elif cp <= 0xFFFF:
            out.append(f"\\u{cp:04x}")
        else:
            v = cp - 0x10000
            out.append(f"\\u{0xD800 + (v >> 10):04x}\\u{0xDC00 + (v & 0x3FF):04x}")
    out.append('"')
    return "".join(out)


def er1_canonical_json(value: Any, depth: int = 0) -> bytes:
    """Exact `er1-spec` canonical JSON serializer (UTF-16 key order, `\\uXXXX` non-ASCII,
    `|n| <= 2**53 - 1` integers only, no floats, no NFC)."""
    if depth > 100:
        raise CapsuleVerificationError("ER1 canonical JSON max depth exceeded")
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise CapsuleVerificationError("ER1 integer exceeds IEEE-754 exact safe range")
        return str(value).encode("ascii")
    if isinstance(value, str):
        return _er1_escape(value).encode("ascii")
    if isinstance(value, list):
        return b"[" + b",".join(er1_canonical_json(v, depth + 1) for v in value) + b"]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _utf16_key(kv[0]))
        parts = [
            _er1_escape(k).encode("ascii") + b":" + er1_canonical_json(v, depth + 1)
            for k, v in items
        ]
        return b"{" + b",".join(parts) + b"}"
    raise CapsuleVerificationError(f"unsupported ER1 JSON value: {type(value).__name__}")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode_strict(s: Any, expect_len: int) -> bytes:
    if not isinstance(s, str) or any(ch not in _B64URL_CHARS for ch in s):
        raise CapsuleVerificationError("invalid base64url field")
    expect_chars = (expect_len * 8 + 5) // 6
    if len(s) != expect_chars:
        raise CapsuleVerificationError("unexpected base64url length")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if len(raw) != expect_len or _b64url_encode(raw) != s:
        raise CapsuleVerificationError("non-canonical base64url encoding")
    return raw


def _decode_ed25519_flexible(s: Any, expect_len: int, field_name: str = "ed25519") -> bytes:
    """Decode an Ed25519 public key (32 bytes) or signature (64 bytes) from canonical
    base64url, padded base64url/base64, or lowercase/uppercase hex."""
    if not isinstance(s, str) or not s.strip():
        raise CapsuleVerificationError(f"missing or empty {field_name} field")
    txt = s.strip()
    if len(txt) == expect_len * 2 and all(c in "0123456789abcdefABCDEF" for c in txt):
        return bytes.fromhex(txt)
    if all(ch in _B64URL_CHARS for ch in txt):
        return _b64url_decode_strict(txt, expect_len)
    try:
        padded = txt + "=" * (-len(txt) % 4)
        if "-" in txt or "_" in txt:
            raw = base64.urlsafe_b64decode(padded)
        else:
            raw = base64.b64decode(padded, validate=True)
    except Exception as exc:
        raise CapsuleVerificationError(f"invalid {field_name} encoding") from exc
    if len(raw) != expect_len:
        raise CapsuleVerificationError(f"unexpected {field_name} byte length ({len(raw)} != {expect_len})")
    return raw


def _is_small_order(raw: bytes) -> bool:
    return len(raw) == 32 and (raw[:31] + bytes([raw[31] & 0x7F])) in _SMALL_ORDER


def evaluate_cruxia_signer_trust(
    pub_b64: str,
    *,
    content_root: Optional[str] = None,
    episode_id: Optional[str] = None,
    trusted_pubkeys: Optional[Iterable[str]] = None,
    require_cruxia_pin: bool = False,
) -> str:
    """Evaluate signer authenticity against caller `--pubkey` overrides and the
    embedded 69-key / 326-capsule Cruxia registry."""
    if trusted_pubkeys is not None:
        pinned_b64 = {_b64url_encode(_decode_ed25519_flexible(k, 32, "pubkey")) for k in trusted_pubkeys}
        if pub_b64 not in pinned_b64:
            raise CapsuleVerificationError("ER1 signer public_key not in pinned trusted keys")
        in_registry = pub_b64 in PINNED_CRUXIA_SIGNER_PUBKEYS
        root_ok = (
            content_root is None
            or content_root not in PINNED_CRUXIA_CAPSULE_BY_CONTENT_ROOT
            or PINNED_CRUXIA_CAPSULE_BY_CONTENT_ROOT[content_root][1] == pub_b64
        )
        ep_ok = (
            not episode_id
            or episode_id not in PINNED_CRUXIA_CAPSULE_BY_SLUG
            or PINNED_CRUXIA_CAPSULE_BY_SLUG[episode_id][1] == pub_b64
        )
        if require_cruxia_pin:
            if not in_registry:
                raise CapsuleVerificationError(
                    f"Signer public key {pub_b64!r} is not in pinned Cruxia signer registry"
                )
            if not root_ok:
                exp_ep, exp_pub = PINNED_CRUXIA_CAPSULE_BY_CONTENT_ROOT[content_root]  # type: ignore[index]
                raise CapsuleVerificationError(
                    f"Capsule content_root {content_root[:16]}... ({exp_ep}) is pinned in Cruxia registry to {exp_pub!r}, got {pub_b64!r}"
                )
            if not ep_ok:
                _, exp_pub = PINNED_CRUXIA_CAPSULE_BY_SLUG[episode_id]  # type: ignore[index]
                raise CapsuleVerificationError(
                    f"Capsule episode_id {episode_id!r} is pinned in Cruxia registry to {exp_pub!r}, got {pub_b64!r}"
                )
            return SIGNER_TRUST_PINNED_CRUXIA
        if in_registry and root_ok and ep_ok:
            return SIGNER_TRUST_PINNED_CRUXIA
        return SIGNER_TRUST_PINNED_EXTERNAL

    # Default mode (no caller `--pubkey` override): reject any re-signed copy of a
    # known Cruxia `content_root` or `episode_id`/slug whose key disagrees with the registry!
    if content_root and content_root in PINNED_CRUXIA_CAPSULE_BY_CONTENT_ROOT:
        exp_ep, exp_pub = PINNED_CRUXIA_CAPSULE_BY_CONTENT_ROOT[content_root]
        if pub_b64 != exp_pub:
            raise CapsuleVerificationError(
                f"Re-signed known Cruxia capsule rejected: content_root {content_root[:16]}... ({exp_ep}) "
                f"is pinned in Cruxia registry to signer {exp_pub!r}, got {pub_b64!r}"
            )
    if episode_id and episode_id in PINNED_CRUXIA_CAPSULE_BY_SLUG:
        _, exp_pub = PINNED_CRUXIA_CAPSULE_BY_SLUG[episode_id]
        if pub_b64 != exp_pub:
            raise CapsuleVerificationError(
                f"Forged or re-signed known Cruxia episode_id {episode_id!r} rejected: "
                f"pinned in Cruxia registry to signer {exp_pub!r}, got {pub_b64!r}"
            )

    if pub_b64 in PINNED_CRUXIA_SIGNER_PUBKEYS:
        return SIGNER_TRUST_PINNED_CRUXIA

    if require_cruxia_pin:
        raise CapsuleVerificationError(
            f"Signer public key {pub_b64!r} is {SIGNER_TRUST_UNPINNED} "
            "(not in pinned Cruxia signer registry; pass --pubkey to pin a custom signer)"
        )
    return SIGNER_TRUST_UNPINNED


# ── `lab-store` cryptographic ledger math (`onesesh.rust.event.v1\0`) ──

def rust_genesis_head(generation: str) -> str:
    return sha256_hex(
        canonical_v2_bytes({"generation": generation, "schema": "onesesh.rust.genesis.v1"})
    )


def rust_event_head(event_bytes: bytes) -> str:
    return hashlib.sha256(b"onesesh.rust.event.v1\0" + event_bytes).hexdigest()


def rust_request_hash(command: dict[str, Any]) -> str:
    return sha256_hex(canonical_v2_bytes(command))


# ── Ed25519 ER1 Receipt Minting & Standalone Verification ──

def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_raw, pub_raw


def load_or_create_signing_key(key_path: Optional[Path] = None) -> tuple[bytes, bytes]:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
        load_pem_private_key,
    )

    if key_path is not None and key_path.is_file():
        raw = key_path.read_bytes().strip()
        if raw.startswith(b"-----BEGIN"):
            priv = load_pem_private_key(raw, password=None)
        elif len(raw) == 64 and all(c in b"0123456789abcdefABCDEF" for c in raw):
            priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
        else:
            priv = Ed25519PrivateKey.from_private_bytes(_b64url_decode_strict(raw.decode("ascii"), 32))
        priv_raw = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return priv_raw, pub_raw
    return generate_ed25519_keypair()


def mint_capsule_er1_receipt(
    *,
    episode_id: str,
    generation: str,
    sequence: int,
    head: str,
    content_root: str,
    causal_digest: str,
    redacted_digest: str,
    private_key_raw: bytes,
    created_at_utc: Optional[str] = None,
) -> dict[str, Any]:
    """Mint a spec-conformant `er1` receipt (`er1_verify.py` VERIFIED) binding the
    capsule content root, ledger head, causal pre-registration digest, and redacted
    possession-gated commitment root."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    priv = Ed25519PrivateKey.from_private_bytes(private_key_raw)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if _is_small_order(pub_raw):
        raise CapsuleVerificationError("refusing degenerate Ed25519 signing key")

    asserts = {
        "capsule_content_root": content_root,
        "capsule_schema": CAPSULE_SCHEMA,
        "causal_chain_sha256": causal_digest,
        "crux_version": CRUX_VERSION,
        "generation": generation,
        "ledger_head": head,
        "ledger_sequence": str(sequence),
        "redacted_commitments_sha256": redacted_digest,
    }
    beliefs = [
        {
            "belief_id": "pin-capsule-schema",
            "entity": "capsule_schema",
            "rule": "equals",
            "value": CAPSULE_SCHEMA,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-crux-version",
            "entity": "crux_version",
            "rule": "equals",
            "value": CRUX_VERSION,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-ledger-head",
            "entity": "ledger_head",
            "rule": "equals",
            "value": head,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
        {
            "belief_id": "pin-content-root",
            "entity": "capsule_content_root",
            "rule": "equals",
            "value": content_root,
            "status": "active",
            "source_kind": "deterministic",
            "belief_class": "CERTIFIED",
        },
    ]
    tool = "onesesh.capsule.export"
    resource = f"crux://{generation}/{episode_id}"
    args_hash = er1_sha256(
        er1_canonical_json({"tool": tool, "asserts": asserts, "resource": resource})
    )
    pre_state_root = er1_sha256(er1_canonical_json(beliefs))
    ts = created_at_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {
        "er1_version": "1.0",
        "receipt_id": f"er1-crux-{episode_id}-{head[:16]}",
        "created_at": ts,
        "action": {
            "tool": tool,
            "resource": resource,
            "asserts": asserts,
        },
        "action_binding": {
            "tool": tool,
            "resource": resource,
            "args_hash": args_hash,
        },
        "beliefs": beliefs,
        "pre_state_root": pre_state_root,
        "post_state_root": pre_state_root,
        "decision": {
            "verdict": "ALLOW",
        },
        "signature": None,
    }
    body_digest = hashlib.sha256(er1_canonical_json(body)).digest()
    sig_raw = priv.sign(body_digest)
    receipt = dict(body)
    receipt["signature"] = {
        "algorithm": "ed25519",
        "public_key": _b64url_encode(pub_raw),
        "signature": _b64url_encode(sig_raw),
    }
    return receipt


def er1_receipt_hash(receipt: dict[str, Any]) -> str:
    body = dict(receipt)
    body["signature"] = None
    return er1_sha256(er1_canonical_json(body))


def verify_er1_receipt_standalone(
    receipt: Any,
    *,
    trusted_pubkeys: Optional[Iterable[str]] = None,
) -> dict[str, Any]:
    """Self-contained `er1-spec` verifier matching `er1_verify.py` fail-closed rules."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not isinstance(receipt, dict) or "receipts" in receipt:
        raise CapsuleVerificationError("receipt must be a single ER1 JSON object")
    sb = receipt.get("signature")
    if not isinstance(sb, dict) or sb.get("algorithm") != "ed25519":
        raise CapsuleVerificationError("missing or unsupported ER1 Ed25519 signature block")
    pub_raw = _b64url_decode_strict(sb.get("public_key"), 32)
    sig_raw = _b64url_decode_strict(sb.get("signature"), 64)
    if _is_small_order(pub_raw) or _is_small_order(sig_raw[:32]):
        raise CapsuleVerificationError("degenerate small-order Ed25519 key or R point")

    body = dict(receipt)
    body["signature"] = None
    body_digest = hashlib.sha256(er1_canonical_json(body)).digest()
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, body_digest)
    except (InvalidSignature, ValueError, TypeError, binascii.Error) as exc:
        raise CapsuleVerificationError("ER1 Ed25519 signature verification failed") from exc

    if trusted_pubkeys is not None:
        pinned = {_decode_ed25519_flexible(k, 32, "pubkey") for k in trusted_pubkeys}
        if pub_raw not in pinned:
            raise CapsuleVerificationError("ER1 signer public_key not in pinned trusted keys")

    action = receipt.get("action")
    binding = receipt.get("action_binding")
    beliefs = receipt.get("beliefs")
    decision = receipt.get("decision")
    if (
        not isinstance(action, dict)
        or not isinstance(binding, dict)
        or not isinstance(beliefs, list)
        or not isinstance(decision, dict)
    ):
        raise CapsuleVerificationError("ER1 receipt missing required structural sections")
    asserts = action.get("asserts")
    if not isinstance(asserts, dict) or not all(
        isinstance(k, str) and all(ch in ID_CHARS for ch in k) and isinstance(v, str)
        for k, v in asserts.items()
    ):
        raise CapsuleVerificationError("ER1 action.asserts must map printable ASCII keys to strings")
    expect_args = er1_sha256(
        er1_canonical_json(
            {"tool": action.get("tool"), "asserts": asserts, "resource": action.get("resource")}
        )
    )
    if (
        binding.get("args_hash") != expect_args
        or binding.get("tool") != action.get("tool")
        or binding.get("resource") != action.get("resource")
    ):
        raise CapsuleVerificationError("ER1 action_binding mismatch")

    expect_state = er1_sha256(er1_canonical_json(beliefs))
    if receipt.get("pre_state_root") != expect_state:
        raise CapsuleVerificationError("ER1 pre_state_root mismatch")

    for b in beliefs:
        if not isinstance(b, dict):
            raise CapsuleVerificationError("ER1 belief entry is not an object")
        if b.get("status") == "active" and b.get("source_kind") == "deterministic":
            if b.get("belief_class") != "CERTIFIED":
                raise CapsuleVerificationError("ER1 deterministic belief must be CERTIFIED")
            ent = b.get("entity")
            rule = b.get("rule")
            if rule == "excludes" and ent in asserts:
                raise CapsuleVerificationError(f"ER1 constraint conflict on {ent}")
            if rule == "equals" and ent in asserts and asserts[ent] != b.get("value"):
                raise CapsuleVerificationError(f"ER1 constraint mismatch on {ent}")

    if decision.get("verdict") != "ALLOW" or receipt.get("post_state_root") != expect_state:
        raise CapsuleVerificationError("ER1 capsule receipt verdict is not ALLOW")

    return {"signer": sb["public_key"], "receipt_hash": er1_sha256(er1_canonical_json(body))}


# ── Hardened Offline RFC-3161 TSA Witness Verification (Pinned DigiCert + Root G4 Chain) ──

DEFAULT_TSA_URLS = (
    "http://timestamp.digicert.com",
    "http://timestamp.apple.com/ts01",
    "https://freetsa.org/tsr",
)


def stamp_rfc3161_standalone(
    subject_kind: str,
    subject_value: str,
    capsule_dir: Path,
    tsa_urls: tuple[str, ...] = DEFAULT_TSA_URLS,
) -> dict[str, Any]:
    """Acquire an RFC-3161 timestamp token over a SHA-256 digest and cache+pin
    its signer certificate DER in `witnesses/tsa_roots/` + `witnesses/PINS.json`."""
    import urllib.request
    from asn1crypto import cms, tsp

    digest_hex = subject_value.split(":", 1)[-1]
    if not HEX64_RE.match(digest_hex):
        raise ValueError("RFC-3161 subject_value must be a 64-hex SHA-256 digest")
    req = tsp.TimeStampReq(
        {
            "version": "v1",
            "message_imprint": {
                "hash_algorithm": {"algorithm": "sha256"},
                "hashed_message": bytes.fromhex(digest_hex),
            },
            "cert_req": True,
        }
    )
    req_bytes = req.dump()
    last_err: Optional[Exception] = None
    for url in tsa_urls:
        try:
            http_req = urllib.request.Request(
                url,
                data=req_bytes,
                headers={"Content-Type": "application/timestamp-query"},
            )
            with urllib.request.urlopen(http_req, timeout=20) as resp:
                body = resp.read()
            tsr = tsp.TimeStampResp.load(body)
            token = tsr["time_stamp_token"]
            token_der = token.dump()
            ci = cms.ContentInfo.load(token_der)
            sd = ci["content"]
            tst = tsp.TSTInfo.load(bytes(sd["encap_content_info"]["content"]))
            si = sd["signer_infos"][0]
            sid = si["sid"]
            signer_cert = None
            for c in sd["certificates"]:
                cert = c.chosen
                try:
                    if (
                        sid.name == "issuer_and_serial_number"
                        and cert["tbs_certificate"]["serial_number"].native
                        == sid.chosen["serial_number"].native
                    ):
                        signer_cert = cert
                        break
                except Exception:
                    continue
            if signer_cert is None:
                signer_cert = sd["certificates"][0].chosen
            cert_der = signer_cert.dump()
            cert_sha = sha256_hex(cert_der)

            roots_dir = capsule_dir / "witnesses" / "tsa_roots"
            roots_dir.mkdir(parents=True, exist_ok=True)
            (roots_dir / f"{cert_sha}.der").write_bytes(cert_der)
            pins_path = capsule_dir / PINS_REL
            pins = (
                parse_strict_json(pins_path.read_bytes())
                if pins_path.is_file()
                else {"schema": "cruxia:witness-pins/v0", "tsa_cert_sha256": []}
            )
            if cert_sha not in pins["tsa_cert_sha256"]:
                pins["tsa_cert_sha256"].append(cert_sha)
                pins_path.write_bytes(canonical_v2_bytes(pins))

            gt = tst["gen_time"].native
            gen_utc = (
                gt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if hasattr(gt, "strftime")
                else str(gt)
            )
            return {
                "context": WITNESS_CONTEXT,
                "witness_kind": "rfc3161",
                "role": "upper_bound",
                "subject": {"kind": subject_kind, "value": subject_value},
                "token_b64": base64.b64encode(token_der).decode("ascii"),
                "asserted_time_utc": gen_utc,
                "anchor": {
                    "rfc3161": {
                        "tsa_cert_sha256": cert_sha,
                        "hash_alg": "sha256",
                        "tsa_url": url,
                    }
                },
            }
        except Exception as exc:
            last_err = exc
            continue
    raise RuntimeError(f"all RFC-3161 TSAs failed ({last_err})")


def _load_x509_certs_from_input(item: str | Path | bytes) -> list[Any]:
    from cryptography import x509

    if isinstance(item, (str, Path)):
        p = Path(item)
        if not p.is_file():
            raise CapsuleVerificationError(f"trusted TSA certificate file not found: {p}")
        raw = p.read_bytes()
    elif isinstance(item, bytes):
        raw = item
    else:
        raise CapsuleVerificationError(f"invalid trusted TSA certificate input: {type(item).__name__}")

    if b"-----BEGIN CERTIFICATE-----" in raw:
        certs: list[Any] = []
        for chunk in raw.split(b"-----END CERTIFICATE-----"):
            if b"-----BEGIN CERTIFICATE-----" in chunk:
                pem_block = chunk[chunk.index(b"-----BEGIN CERTIFICATE-----") :] + b"-----END CERTIFICATE-----\n"
                certs.append(x509.load_pem_x509_certificate(pem_block))
        if not certs:
            raise CapsuleVerificationError("no PEM certificates found in trusted TSA certificate file")
        return certs
    return [x509.load_der_x509_certificate(raw)]


def _is_ca_certificate(cert: Any) -> bool:
    from cryptography import x509

    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        return bool(bc.ca)
    except x509.ExtensionNotFound:
        return False


def _verify_x509_chain_to_roots(
    leaf_cert: Any,
    embedded_certs: list[Any],
    trusted_roots: list[Any],
    at_time_utc: datetime,
    *,
    max_depth: int = 5,
) -> bool:
    """Cryptographically verify X.509 issuer chain (`verify_directly_issued_by`),
    `BasicConstraints(ca=True)` on all CA issuers, and certificate validity windows
    at `at_time_utc` from `leaf_cert` up to any certificate in `trusted_roots`."""
    if not (leaf_cert.not_valid_before_utc <= at_time_utc <= leaf_cert.not_valid_after_utc):
        return False

    cur = leaf_cert
    visited_subjects: set[bytes] = set()
    for _ in range(max_depth):
        # Direct match or direct issuance by a trusted root anchor
        for root in trusted_roots:
            if not (root.not_valid_before_utc <= at_time_utc <= root.not_valid_after_utc):
                continue
            if cur == root:
                return True
            if _is_ca_certificate(root) and cur.issuer == root.subject:
                try:
                    cur.verify_directly_issued_by(root)
                    return True
                except Exception:
                    continue

        subj_der = cur.subject.public_bytes()
        if subj_der in visited_subjects:
            return False
        visited_subjects.add(subj_der)

        next_ca = None
        for cand in embedded_certs:
            if cand == cur or cand.subject != cur.issuer:
                continue
            if not _is_ca_certificate(cand):
                continue
            if not (cand.not_valid_before_utc <= at_time_utc <= cand.not_valid_after_utc):
                continue
            try:
                cur.verify_directly_issued_by(cand)
                next_ca = cand
                break
            except Exception:
                continue
        if next_ca is None:
            return False
        cur = next_ca
    return False


def verify_rfc3161_witness_offline(
    witness_obj: dict[str, Any],
    capsule_dir: Optional[Path] = None,
    *,
    trusted_tsa_certs: Optional[Iterable[str | Path | bytes]] = None,
    allow_unpinned_tsa: bool = False,
) -> dict[str, Any]:
    """Hardened offline RFC-3161 CMS verification:
      - Enforces pinned DigiCert RSA-4096 Timestamp Responder SHA-256 (`2da09da7...`)
        AND cryptographic X.509 chain validation up to compiled-in DigiCert Trusted Root G4.
      - NEVER trusts self-signed TSA certificates stuffed into unsigned `witnesses/PINS.json`
        or `witnesses/tsa_roots/` unless `trusted_tsa_certs` or `allow_unpinned_tsa=True`
        is explicitly supplied by the caller.
    """
    from asn1crypto import cms, tsp
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.x509 import load_der_x509_certificate, load_pem_x509_certificate
    from cryptography.x509.oid import ExtendedKeyUsageOID

    if not isinstance(witness_obj, dict):
        raise CapsuleVerificationError("RFC-3161 witness must be a JSON object")
    if witness_obj.get("context") != WITNESS_CONTEXT or witness_obj.get("witness_kind") != "rfc3161":
        raise CapsuleVerificationError("invalid RFC-3161 witness object header")
    subject = witness_obj.get("subject") or {}
    subj_val = str(subject.get("value", "")).split(":", 1)[-1].lower()
    if not HEX64_RE.match(subj_val):
        raise CapsuleVerificationError("RFC-3161 witness subject value is not a SHA-256 hex digest")
    token_b64 = witness_obj.get("token_b64")
    if not isinstance(token_b64, str) or len(token_b64.strip()) < 64:
        raise CapsuleVerificationError("RFC-3161 witness missing DER token_b64")
    try:
        token_der = base64.b64decode(token_b64)
        ci = cms.ContentInfo.load(token_der)
    except Exception as exc:
        raise CapsuleVerificationError(f"RFC-3161 malformed DER ContentInfo: {exc}") from exc
    if ci["content_type"].native != "signed_data":
        raise CapsuleVerificationError("RFC-3161 token is not CMS SignedData")
    sd = ci["content"]
    eci = sd["encap_content_info"]
    if eci["content_type"].native != "tst_info":
        raise CapsuleVerificationError("RFC-3161 encapsulated content is not TSTInfo")
    tst_bytes = bytes(eci["content"])
    tst = tsp.TSTInfo.load(tst_bytes)
    imprint = tst["message_imprint"]
    if imprint["hash_algorithm"]["algorithm"].native != "sha256":
        raise CapsuleVerificationError("RFC-3161 imprint algorithm must be sha256")
    if imprint["hashed_message"].native != bytes.fromhex(subj_val):
        raise CapsuleVerificationError("RFC-3161 message imprint mismatch")

    signer_infos = sd["signer_infos"]
    if len(signer_infos) != 1:
        raise CapsuleVerificationError("RFC-3161 expected exactly one SignerInfo")
    si = signer_infos[0]
    certs = sd["certificates"]
    if not certs or len(certs) < 1:
        raise CapsuleVerificationError("RFC-3161 token carries no certificate")
    sid = si["sid"]
    signer_cert_asn1 = None
    embedded_x509: list[Any] = []
    for c in certs:
        cert = c.chosen
        c_der = cert.dump()
        embedded_x509.append(load_der_x509_certificate(c_der))
        try:
            if (
                signer_cert_asn1 is None
                and sid.name == "issuer_and_serial_number"
                and cert["tbs_certificate"]["serial_number"].native
                == sid.chosen["serial_number"].native
                and cert["tbs_certificate"]["issuer"] == sid.chosen["issuer"]
            ):
                signer_cert_asn1 = cert
        except Exception:
            continue
    if signer_cert_asn1 is None:
        for c in certs:
            cert = c.chosen
            try:
                if (
                    sid.name == "issuer_and_serial_number"
                    and cert["tbs_certificate"]["serial_number"].native
                    == sid.chosen["serial_number"].native
                ):
                    signer_cert_asn1 = cert
                    break
            except Exception:
                continue
    if signer_cert_asn1 is None:
        signer_cert_asn1 = certs[0].chosen
    cert_der = signer_cert_asn1.dump()
    signer_sha = sha256_hex(cert_der)
    leaf_x509 = load_der_x509_certificate(cert_der)

    anchor_sha = str(
        ((witness_obj.get("anchor") or {}).get("rfc3161") or {}).get("tsa_cert_sha256") or ""
    ).lower()
    if anchor_sha and anchor_sha != signer_sha:
        raise CapsuleVerificationError("RFC-3161 embedded TSA responder SHA-256 does not match witness anchor pin")

    if capsule_dir is not None:
        pins_file = capsule_dir / PINS_REL
        cached_der = capsule_dir / "witnesses" / "tsa_roots" / f"{signer_sha}.der"
        if pins_file.is_file():
            pins = parse_strict_json(pins_file.read_bytes())
            if signer_sha not in (pins.get("tsa_cert_sha256") or []):
                raise CapsuleVerificationError("RFC-3161 signer certificate disagrees with witnesses/PINS.json")
        elif allow_unpinned_tsa:
            raise CapsuleVerificationError("missing witnesses/PINS.json for unpinned RFC-3161 override")
        if cached_der.is_file():
            if sha256_hex(cached_der.read_bytes()) != signer_sha:
                raise CapsuleVerificationError("bundled witnesses/tsa_roots DER altered")
        elif allow_unpinned_tsa:
            raise CapsuleVerificationError("bundled TSA certificate DER missing for unpinned RFC-3161 override")

    gen_time = tst["gen_time"].native
    if not hasattr(gen_time, "astimezone"):
        raise CapsuleVerificationError("RFC-3161 TSTInfo gen_time is not a valid timestamp")
    gen_time_dt = gen_time.astimezone(timezone.utc)
    gen_utc = gen_time_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    if not (leaf_x509.not_valid_before_utc <= gen_time_dt <= leaf_x509.not_valid_after_utc):
        raise CapsuleVerificationError(
            f"RFC-3161 gen_time {gen_utc} outside TSA responder certificate validity window"
        )

    # Enforce TSA trust store policy BEFORE accepting CMS signature!
    if trusted_tsa_certs is not None:
        caller_certs: list[Any] = []
        for item in trusted_tsa_certs:
            caller_certs.extend(_load_x509_certs_from_input(item))
        if not caller_certs:
            raise CapsuleVerificationError("empty --trusted-tsa-cert trust store")
        caller_shas = {
            sha256_hex(c.public_bytes(serialization.Encoding.DER)) for c in caller_certs
        }
        try:
            eku = leaf_x509.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            has_ts_eku = ExtendedKeyUsageOID.TIME_STAMPING in eku
        except x509.ExtensionNotFound:
            has_ts_eku = False
        if signer_sha not in caller_shas:
            if not has_ts_eku or not _verify_x509_chain_to_roots(
                leaf_x509, embedded_x509, caller_certs, gen_time_dt
            ):
                raise CapsuleVerificationError(
                    "RFC-3161 TSA responder certificate does not match or chain to --trusted-tsa-cert"
                )
        tsa_trust = "PINNED_CALLER_CERT"
    elif allow_unpinned_tsa:
        tsa_trust = "UNPINNED_BUNDLE_OVERRIDE"
    else:
        # Strict Default: require EKU=timeStamping, non-self-signed CA chain to DigiCert Trusted Root G4,
        # and pinned DigiCert RSA-4096 Timestamp Responder fingerprint (or valid Root G4 chain).
        try:
            eku = leaf_x509.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.TIME_STAMPING not in eku:
                raise CapsuleVerificationError("RFC-3161 TSA responder certificate missing timeStamping EKU")
        except x509.ExtensionNotFound as exc:
            raise CapsuleVerificationError(
                "RFC-3161 TSA responder certificate missing ExtendedKeyUsage timeStamping"
            ) from exc
        if _is_ca_certificate(leaf_x509) or leaf_x509.issuer == leaf_x509.subject:
            raise CapsuleVerificationError(
                "RFC-3161 self-signed or CA responder certificate rejected (not in pinned DigiCert TSA trust store)"
            )
        root_g4 = load_pem_x509_certificate(DIGICERT_TRUSTED_ROOT_G4_PEM)
        chains_to_digicert_g4 = _verify_x509_chain_to_roots(
            leaf_x509, embedded_x509, [root_g4], gen_time_dt
        )
        if signer_sha in PINNED_TSA_RESPONDER_CERT_SHA256S:
            if len(embedded_x509) > 1 and not chains_to_digicert_g4:
                raise CapsuleVerificationError(
                    "RFC-3161 TSA certificate chain failed DigiCert Trusted Root G4 verification"
                )
            tsa_trust = (
                "PINNED_DIGICERT_ROOT_G4_CHAIN"
                if chains_to_digicert_g4
                else "PINNED_DIGICERT_RESPONDER"
            )
        elif chains_to_digicert_g4:
            tsa_trust = "PINNED_DIGICERT_ROOT_G4_CHAIN"
        else:
            raise CapsuleVerificationError(
                f"RFC-3161 TSA responder certificate {signer_sha[:16]}... is not in pinned DigiCert TSA trust store "
                "and does not chain to DigiCert Trusted Root G4 (pass --trusted-tsa-cert or --allow-unpinned-tsa to override)"
            )

    attrs = si["signed_attrs"]
    if attrs is None:
        raise CapsuleVerificationError("RFC-3161 SignerInfo missing signed_attrs")
    digest_alg = si["digest_algorithm"]["algorithm"].native
    if digest_alg not in ("sha256", "sha384", "sha512"):
        raise CapsuleVerificationError(f"unsupported RFC-3161 SignerInfo digest {digest_alg}")
    md_attr = None
    ct_attr = None
    for a in attrs:
        a_type = a["type"].native
        if a_type == "message_digest":
            md_attr = a["values"][0].native
        elif a_type == "content_type":
            ct_attr = a["values"][0].native
    if ct_attr != "tst_info":
        raise CapsuleVerificationError("RFC-3161 signed_attrs content_type mismatch")
    if md_attr != hashlib.new(digest_alg, tst_bytes).digest():
        raise CapsuleVerificationError("RFC-3161 message_digest attribute mismatch")

    signed_bytes = attrs.untag().dump()
    hash_cls = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[digest_alg]
    pub = leaf_x509.public_key()
    sig = si["signature"].native
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, signed_bytes, padding.PKCS1v15(), hash_cls())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, signed_bytes, ec.ECDSA(hash_cls()))
        else:
            raise CapsuleVerificationError("unsupported TSA public key algorithm")
    except Exception as exc:
        raise CapsuleVerificationError("RFC-3161 CMS cryptographic signature invalid") from exc

    return {
        "status": "VERIFIED_TSA",
        "tsa_cert_sha256": signer_sha,
        "tsa_trust": tsa_trust,
        "gen_time_utc": gen_utc,
    }


# ── Causal Timeline Extraction from Ledger Events ──

_PREDICTION_KINDS = {
    "investigation_prediction",
    "round_prediction",
    "study_forecast_commitment",
}
_PREDICTION_COMMANDS = {
    "plan.accept",
    "investigator.record_prediction",
    "study.commit_forecast",
}
_START_COMMANDS = {
    "attempt.consume_start",
    "qwen_mounted_cpu.consume",
    "remote_sandbox.bootstrap_consume",
    "queue.consume",
}
_RESULT_COMMANDS = {
    "attempt.collect_local",
    "provider.collect",
    "catechism_calibration.collect",
    "qwen_mounted_cpu.observe",
    "catechism.observe_calibration_worker",
    "olmo_gpu.readback",
    "queue.return",
}


def _extract_causal_turns(
    events: list[dict[str, Any]],
    explicit_turns: Optional[list[dict[str, Any]]] = None,
) -> list[dict[str, Any]]:
    if explicit_turns is not None:
        return explicit_turns

    pred_seqs: list[tuple[int, str]] = []
    starts_by_exec: dict[str, tuple[int, str]] = {}
    results_list: list[tuple[int, str, Optional[str]]] = []

    for ev in events:
        seq = int(ev["sequence"])
        cmd = ev["command"]
        ctype = cmd["type"]
        cid = cmd["command_id"]
        writes = ev.get("writes") or []

        if ctype in _PREDICTION_COMMANDS or any(w.get("kind") in _PREDICTION_KINDS for w in writes):
            pred_seqs.append((seq, cid))

        if ctype in _START_COMMANDS:
            exec_id = None
            for w in writes:
                if w.get("kind") in ("attempt", "execution"):
                    exec_id = w.get("data", {}).get("execution_id") or exec_id
            payload_obj = cmd.get("payload") or {}
            key = exec_id or payload_obj.get("attempt_id") or payload_obj.get("item_id") or cid
            starts_by_exec.setdefault(key, (seq, cid))

        if ctype in _RESULT_COMMANDS:
            exec_id = None
            for w in writes:
                if w.get("kind") in ("attempt", "execution", "local_collection", "provider_collection"):
                    d = w.get("data") or {}
                    exec_id = d.get("execution_id") or (d.get("binding") or {}).get("execution_id") or exec_id
            payload_obj = cmd.get("payload") or {}
            key = exec_id or payload_obj.get("attempt_id") or payload_obj.get("item_id")
            results_list.append((seq, cid, key))

    turns: list[dict[str, Any]] = []
    for r_seq, r_cid, r_key in results_list:
        start_match = None
        if r_key and r_key in starts_by_exec and starts_by_exec[r_key][0] < r_seq:
            start_match = starts_by_exec[r_key]
        else:
            earlier_starts = [v for v in starts_by_exec.values() if v[0] < r_seq]
            if earlier_starts:
                start_match = earlier_starts[-1]
        if start_match is None:
            continue
        s_seq, s_cid = start_match
        earlier_preds = [p for p in pred_seqs if p[0] < s_seq]
        if not earlier_preds:
            continue
        p_seq, p_cid = earlier_preds[-1]
        turns.append(
            {
                "turn_id": f"turn-{len(turns) + 1:03d}-{r_seq}",
                "prediction_sequence": p_seq,
                "prediction_command_id": p_cid,
                "consume_start_sequence": s_seq,
                "consume_start_command_id": s_cid,
                "result_sequence": r_seq,
                "result_command_id": r_cid,
            }
        )
    return turns


# ── Capsule Export (`1sesh export`) ──

def export_capsule(
    *,
    db_path: Path,
    output_dir: Path,
    episode_id: Optional[str] = None,
    signing_key_path: Optional[Path] = None,
    metrics: Optional[dict[str, Any]] = None,
    causal_turns: Optional[list[dict[str, Any]]] = None,
    mind_beliefs: Optional[list[dict[str, Any]]] = None,
    stamp_tsa: bool = False,
    stamp_opentimestamps: bool = False,
    tsa_url: str = "http://timestamp.digicert.com",
    pre_rekor_witness_path: Optional[Path] = None,
    stamp_rekor: bool = False,
    rekor_attempt_index: int = 1,
    rekor_key_dir: Optional[Path] = None,
    max_inline_public_blob_bytes: int = 2 * 1024 * 1024,
) -> dict[str, Any]:
    """Export a read-only SQLite `lab.sqlite3` state directory into a portable,
    self-verifying `<episode>.crux/` directory."""
    db_path = Path(db_path).resolve()
    output_dir = Path(output_dir).resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError(f"refusing to overwrite non-empty capsule directory: {output_dir}")

    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        meta = con.execute(
            "SELECT schema_version, generation, sequence, head FROM store_meta WHERE singleton=1"
        ).fetchone()
        if meta is None:
            raise ValueError("store_meta missing singleton row")
        schema_version, generation, sequence, head = (
            int(meta[0]),
            str(meta[1]),
            int(meta[2]),
            str(meta[3]),
        )
        rows = con.execute(
            "SELECT sequence, command_id, request_hash, previous_head, event_json, head "
            "FROM events ORDER BY sequence ASC"
        ).fetchall()
        entities = con.execute(
            "SELECT key, kind, version, data_json, updated_sequence FROM entities ORDER BY key ASC"
        ).fetchall()
    finally:
        con.close()

    if len(rows) != sequence:
        raise ValueError(f"event count {len(rows)} != store_meta.sequence {sequence}")

    ep_id = episode_id or output_dir.name.removesuffix(".crux")
    for sub in ("events", "packs/blobs", "mouths", "mind", "receipts", "witnesses/tsa_roots"):
        (output_dir / sub).mkdir(parents=True, exist_ok=True)

    expected_prev = rust_genesis_head(generation)
    parsed_events: list[dict[str, Any]] = []
    event_lines: list[bytes] = []
    for idx, (r_seq, r_cid, r_req_hash, r_prev, r_json, r_head) in enumerate(rows, start=1):
        ev_bytes = r_json.encode("utf-8")
        if (
            int(r_seq) != idx
            or r_prev != expected_prev
            or rust_event_head(ev_bytes) != r_head
        ):
            raise ValueError(f"source database failed hash-chain check at event {idx}")
        ev_obj = parse_strict_json(ev_bytes)
        if rust_request_hash(ev_obj["command"]) != r_req_hash:
            raise ValueError(f"source database failed request_hash check at event {idx}")
        parsed_events.append(ev_obj)
        event_lines.append(ev_bytes)
        expected_prev = r_head
    if expected_prev != head:
        raise ValueError("source database final event head != store_meta.head")

    events_raw = b"\n".join(event_lines) + (b"\n" if event_lines else b"")
    (output_dir / "events" / "events.jsonl").write_bytes(events_raw)

    corpus_manifest = {
        "schema": "onesesh.events.corpus-manifest/v1",
        "store_schema_version": schema_version,
        "generation": generation,
        "genesis_head": rust_genesis_head(generation),
        "event_count": sequence,
        "final_head": head,
        "events_jsonl_sha256": sha256_hex(events_raw),
    }
    (output_dir / "events" / "CORPUS_MANIFEST.json").write_bytes(
        canonical_v2_bytes(corpus_manifest)
    )

    instrument_profiles: list[dict[str, Any]] = []
    model_manifests: list[dict[str, Any]] = []
    private_commitments: list[dict[str, Any]] = []
    referenced_public_digests: set[str] = set()

    for e_key, e_kind, e_ver, e_data_json, e_upd_seq in entities:
        e_data = parse_strict_json(e_data_json.encode("utf-8"))
        if e_kind == "instrument_profile":
            instrument_profiles.append(
                {"key": e_key, "version": int(e_ver), "updated_sequence": int(e_upd_seq), "data": e_data}
            )
        elif e_kind in ("accepted_model", "qwen_asset_volume"):
            model_manifests.append(
                {"key": e_key, "kind": e_kind, "version": int(e_ver), "data": e_data}
            )
        elif e_kind in ("private_artifact", "private_archive", "provider_restricted_artifact"):
            digest_val = e_key.split(":", 1)[1] if ":" in e_key else e_data.get("sha256", "")
            if HEX64_RE.match(str(digest_val)):
                private_commitments.append(
                    {
                        "commitment_kind": e_kind,
                        "sha256": str(digest_val),
                        "bytes": int(e_data.get("bytes") or e_data.get("size_bytes") or 0),
                        "redaction_policy": "possession_gated_sha256_only",
                    }
                )
        elif e_kind in ("scientific_grant", "local_collection", "accepted_evaluation"):
            _collect_hex64_digests(e_data, referenced_public_digests)

    private_sha_set = {c["sha256"] for c in private_commitments}
    art_root = Path(f"{db_path}.artifacts")
    bundled_blobs: list[dict[str, Any]] = []
    if art_root.is_dir():
        for sha in sorted(referenced_public_digests - private_sha_set):
            candidate = art_root / sha[:2] / sha
            if not candidate.is_file():
                candidate = art_root / sha
            if candidate.is_file():
                sz = candidate.stat().st_size
                if sz <= max_inline_public_blob_bytes:
                    raw = candidate.read_bytes()
                    if sha256_hex(raw) == sha:
                        (output_dir / "packs" / "blobs" / sha).write_bytes(raw)
                        bundled_blobs.append({"sha256": sha, "size_bytes": sz})
                else:
                    private_commitments.append(
                        {
                            "commitment_kind": "oversized_public_artifact_commitment",
                            "sha256": sha,
                            "bytes": sz,
                            "redaction_policy": "external_cas_sha256_commitment",
                        }
                    )

    (output_dir / "mouths" / "instrument_profiles.json").write_bytes(
        canonical_v2_bytes({"schema": "onesesh.mouths.profiles/v1", "profiles": instrument_profiles})
    )
    (output_dir / "mouths" / "model_manifests.json").write_bytes(
        canonical_v2_bytes({"schema": "onesesh.mouths.models/v1", "models": model_manifests})
    )

    metrics_doc = {
        "schema": "onesesh.packs.metrics/v1",
        "episode_id": ep_id,
        "generation": generation,
        "head": head,
        "sequence": sequence,
        "metrics": metrics or {},
        "bundled_public_blobs": bundled_blobs,
    }
    (output_dir / "packs" / "metrics_manifest.json").write_bytes(canonical_v2_bytes(metrics_doc))

    turns = _extract_causal_turns(parsed_events, causal_turns)
    timelines_doc = {
        "schema": "onesesh.timelines/v1",
        "episode_id": ep_id,
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "causal_turns": turns,
    }
    timelines_bytes = canonical_v2_bytes(timelines_doc)
    (output_dir / "timelines.json").write_bytes(timelines_bytes)

    catches_doc = {
        "schema": "onesesh.catches/v1",
        "episode_id": ep_id,
        "redacted_private_commitments": sorted(
            private_commitments, key=lambda c: (c["sha256"], c["commitment_kind"])
        ),
    }
    catches_bytes = canonical_v2_bytes(catches_doc)
    (output_dir / "catches.json").write_bytes(catches_bytes)

    beliefs_list = mind_beliefs or []
    mind_body = {
        "crux": CRUX_VERSION,
        "kind": "belief-state",
        "schema": "sagrada.crux.belief-state/v2",
        "canon_version": CANON_VERSION,
        "episode_id": ep_id,
        "ledger_head": head,
        "beliefs": beliefs_list,
    }
    mind_hash = sha256_hex(canonical_v2_bytes(mind_body))
    mind_manifest = dict(mind_body, state_hash=f"sha256:{mind_hash}")
    (output_dir / "mind" / "manifest.json").write_bytes(canonical_v2_bytes(mind_manifest))

    priv_raw, pub_raw = load_or_create_signing_key(signing_key_path)
    pub_b64 = _b64url_encode(pub_raw)

    tsa_candidates = (tsa_url,) + tuple(u for u in DEFAULT_TSA_URLS if u != tsa_url)
    if stamp_tsa and turns:
        pred_subject = sha256_hex(
            canonical_v2_bytes(
                {
                    "generation": generation,
                    "turns": [
                        {
                            "turn_id": t["turn_id"],
                            "prediction_sequence": t["prediction_sequence"],
                            "prediction_command_id": t["prediction_command_id"],
                        }
                        for t in turns
                    ],
                }
            )
        )
        w_pred = stamp_rfc3161_standalone(
            "commitment_hash", f"sha256:{pred_subject}", output_dir, tsa_urls=tsa_candidates
        )
        (output_dir / PRED_TSA_WITNESS_REL).write_bytes(canonical_v2_bytes(w_pred))

    if pre_rekor_witness_path is not None:
        from .onesesh_rekor_witness import verify_rekor_witness_offline

        w_pre_rekor = parse_strict_json(Path(pre_rekor_witness_path).read_bytes())
        verify_rekor_witness_offline(w_pre_rekor, expected_ed25519_pubkey=pub_b64)
        (output_dir / PRED_REKOR_WITNESS_REL).write_bytes(canonical_v2_bytes(w_pre_rekor))

    content_files = _scan_content_files(output_dir)
    content_root = sha256_hex(canonical_v2_bytes(content_files))
    causal_digest = sha256_hex(timelines_bytes)
    redacted_digest = sha256_hex(catches_bytes)

    receipt = mint_capsule_er1_receipt(
        episode_id=ep_id,
        generation=generation,
        sequence=sequence,
        head=head,
        content_root=content_root,
        causal_digest=causal_digest,
        redacted_digest=redacted_digest,
        private_key_raw=priv_raw,
    )
    (output_dir / RECEIPT_REL).write_bytes(canonical_v2_bytes(receipt))
    r_hash = er1_receipt_hash(receipt)

    if stamp_tsa:
        w_head = stamp_rfc3161_standalone(
            "receipt_hash", r_hash, output_dir, tsa_urls=tsa_candidates
        )
        (output_dir / HEAD_TSA_WITNESS_REL).write_bytes(canonical_v2_bytes(w_head))
    if stamp_opentimestamps:
        from sagrada_preflight.time_witness import stamp_ots

        w_ots = stamp_ots("receipt_hash", r_hash, output_dir)
        (output_dir / HEAD_OTS_WITNESS_REL).write_bytes(canonical_v2_bytes(w_ots.to_json()))
    if stamp_rekor:
        from .onesesh_rekor_witness import stamp_rekor_precommitment

        rk_dir = (
            Path(rekor_key_dir)
            if rekor_key_dir is not None
            else (
                Path(signing_key_path).resolve().parent / "rekor_keys"
                if signing_key_path is not None
                else output_dir.parent / ".rekor_keys"
            )
        )
        w_head_rekor = stamp_rekor_precommitment(
            study_id=ep_id,
            attempt_index=int(rekor_attempt_index),
            prediction_sha256=r_hash.split(":", 1)[-1],
            dataset_sha256=content_root,
            ed25519_priv_raw_or_b64=priv_raw,
            key_dir=rk_dir,
        )
        (output_dir / HEAD_REKOR_WITNESS_REL).write_bytes(canonical_v2_bytes(w_head_rekor))

    all_declared_files = _scan_declared_bundle_files(output_dir)
    manifest = {
        "schema": BUNDLE_SCHEMA,
        "capsule_schema": CAPSULE_SCHEMA,
        "crux": CRUX_VERSION,
        "canon_version": CANON_VERSION,
        "episode_id": ep_id,
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "receipt": RECEIPT_REL,
        "capsule_content_root": content_root,
        "receipt_hash": r_hash,
        "signer_public_key": _b64url_encode(pub_raw),
        "externalized_mind": {
            "path": "mind/manifest.json",
            "byte_stability_excluded": True,
            "state_hash": f"sha256:{mind_hash}",
        },
        "files": all_declared_files,
    }
    manifest_bytes = canonical_v2_bytes(manifest)
    (output_dir / "manifest.json").write_bytes(manifest_bytes)
    return {
        "capsule_dir": str(output_dir),
        "manifest_sha256": sha256_hex(manifest_bytes),
        "receipt_hash": r_hash,
        "signer_public_key": _b64url_encode(pub_raw),
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "declared_files": len(all_declared_files),
        "causal_turns": len(turns),
    }


def _collect_hex64_digests(obj: Any, out: set[str]) -> None:
    if isinstance(obj, str):
        if HEX64_RE.match(obj):
            out.add(obj)
    elif isinstance(obj, list):
        for item in obj:
            _collect_hex64_digests(item, out)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_hex64_digests(v, out)


def _validate_bundle_relpath(rel: str) -> None:
    if (
        not isinstance(rel, str)
        or not SAFE_REL_RE.match(rel)
        or rel == "manifest.json"
        or rel.startswith(("mind/", "report/", "/"))
        or ".." in rel.split("/")
    ):
        raise CapsuleVerificationError(
            f"illegal or externalized member path in manifest.files: {rel!r}"
        )


def _validate_container_relpath(rel: str) -> None:
    if (
        not isinstance(rel, str)
        or not SAFE_REL_RE.match(rel)
        or rel.startswith("/")
        or "\\" in rel
        or ".." in rel.split("/")
    ):
        raise CapsuleVerificationError(f"unsafe container member path rejected: {rel!r}")


def _iter_capsule_files(capsule_dir: Path) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for root, dirs, files in os.walk(capsule_dir, followlinks=False):
        dirs.sort()
        files.sort()
        root_p = Path(root)
        for d in dirs:
            if (root_p / d).is_symlink():
                raise CapsuleVerificationError(f"symlink directory forbidden in capsule: {d}")
        for f in files:
            p = root_p / f
            if p.is_symlink() or not p.is_file():
                raise CapsuleVerificationError(f"non-regular file forbidden in capsule: {f}")
            rel = p.relative_to(capsule_dir).as_posix()
            out.append((rel, p))
    out.sort(key=lambda item: item[0])
    return out


def _scan_content_files(capsule_dir: Path) -> dict[str, str]:
    """Files covered by `capsule_content_root` inside the signed ER1 receipt
    (excludes `manifest.json`, `mind/*`, `report/*`, `receipts/capsule.er1.json`,
    and post-receipt `witnesses/head.*` / `witnesses/PINS.json` / `witnesses/tsa_roots/*`)."""
    post_receipt_prefixes = ("mind/", "report/", "witnesses/tsa_roots/")
    post_receipt_exact = {
        "manifest.json",
        RECEIPT_REL,
        HEAD_TSA_WITNESS_REL,
        HEAD_OTS_WITNESS_REL,
        HEAD_REKOR_WITNESS_REL,
        PINS_REL,
    }
    files: dict[str, str] = {}
    for rel, path in _iter_capsule_files(capsule_dir):
        if rel in post_receipt_exact or rel.startswith(post_receipt_prefixes):
            continue
        _validate_bundle_relpath(rel)
        files[rel] = sha256_hex(path.read_bytes())
    return files


def _scan_declared_bundle_files(capsule_dir: Path) -> dict[str, str]:
    """All immutable bundle files declared in `manifest.json["files"]`
    (excludes `manifest.json`, `mind/*`, and `report/*`)."""
    files: dict[str, str] = {}
    for rel, path in _iter_capsule_files(capsule_dir):
        if rel == "manifest.json" or rel.startswith(("mind/", "report/")):
            continue
        _validate_bundle_relpath(rel)
        files[rel] = sha256_hex(path.read_bytes())
    return files


# ── Safe Multi-Format Container Unpacking (`.crux.tar.gz` & `.bundle.json`) ──

def extract_crux_tarball_safe(tar_bytes: bytes, dest_dir: Path) -> Path:
    """Safely extract a `.crux.tar.gz` / `.tar.gz` archive into `dest_dir`, refusing
    path traversal (`..`), absolute paths, symlinks, hardlinks, devices, FIFOs,
    truncated streams, stray root files, and duplicate tar archive members."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    try:
        tf_ctx = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz")
    except Exception as exc:
        raise CapsuleVerificationError(f"Malformed gzip/tar archive: {exc}") from exc

    with tf_ctx as tf:
        members = tf.getmembers()
        if not members:
            raise CapsuleVerificationError("Empty .crux archive")
        if len(members) > 4096:
            raise CapsuleVerificationError("Archive exceeds maximum member count (4096)")
        total_bytes = 0
        seen_regular_paths: set[str] = set()
        regular_norm_paths: list[tuple[tarfile.TarInfo, str]] = []

        for m in members:
            raw_name = m.name
            if not raw_name or raw_name.startswith("/") or "\\" in raw_name:
                raise CapsuleVerificationError(f"Unsafe archive path rejected: {raw_name!r}")
            raw_parts = [pt for pt in raw_name.split("/") if pt not in ("", ".")]
            if any(pt == ".." for pt in raw_name.split("/")):
                raise CapsuleVerificationError(f"Path traversal in archive rejected: {raw_name!r}")
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
                raise CapsuleVerificationError(f"Non-regular tar entry rejected: {raw_name!r}")
            if not (m.isdir() or m.isreg()):
                raise CapsuleVerificationError(f"Unsupported tar entry type rejected: {raw_name!r}")
            if not raw_parts:
                continue
            norm_rel = "/".join(raw_parts)
            if m.size < 0:
                raise CapsuleVerificationError(f"Negative tar entry size rejected: {raw_name!r}")
            total_bytes += int(m.size)
            if total_bytes > 250 * 1024 * 1024:
                raise CapsuleVerificationError("Archive exceeds 250 MiB uncompressed safety ceiling")
            target = (dest_resolved / norm_rel).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise CapsuleVerificationError(f"Archive path escapes staging root: {raw_name!r}")
            if m.isreg():
                if norm_rel in seen_regular_paths:
                    raise CapsuleVerificationError(
                        f"Duplicate tar archive member {norm_rel!r} rejected (fail-closed container canonicality)"
                    )
                seen_regular_paths.add(norm_rel)
                regular_norm_paths.append((m, norm_rel))

        if not regular_norm_paths:
            raise CapsuleVerificationError("No regular files found in .crux archive")

        for m, norm_rel in regular_norm_paths:
            target = (dest_resolved / norm_rel).resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            extracted = tf.extractfile(m)
            if extracted is None:
                raise CapsuleVerificationError(f"Failed reading archive member: {m.name!r}")
            data = extracted.read()
            if len(data) != m.size:
                raise CapsuleVerificationError(f"Truncated archive member stream: {m.name!r}")
            target.write_bytes(data)

    if (dest_resolved / "manifest.json").is_file():
        return dest_resolved

    first_segments = {rel.split("/", 1)[0] for _, rel in regular_norm_paths}
    if len(first_segments) == 1 and all("/" in rel for _, rel in regular_norm_paths):
        cand_root = dest_resolved / next(iter(first_segments))
        if (cand_root / "manifest.json").is_file():
            return cand_root
    raise CapsuleVerificationError("Archive did not contain a single valid <episode>.crux/ root")


def materialize_crux_bundle_safe(bundle_doc: dict[str, Any], dest_dir: Path) -> Path:
    """Materialize a `.bundle.json` (`{capsule_id, files}`) browser bundle into `dest_dir`."""
    if not isinstance(bundle_doc, dict) or not isinstance(bundle_doc.get("files"), dict) or not bundle_doc["files"]:
        raise CapsuleVerificationError("Bundle JSON must contain a non-empty 'files' object")
    raw_cid = str(bundle_doc.get("capsule_id") or "bundle.crux").strip()
    safe_cid = re.sub(r"[^A-Za-z0-9._-]", "_", raw_cid) or "bundle.crux"
    if not safe_cid.endswith(".crux"):
        safe_cid = f"{safe_cid}.crux"
    cdir = (dest_dir.resolve() / safe_cid).resolve()
    if dest_dir.resolve() not in cdir.parents:
        raise CapsuleVerificationError("Invalid capsule_id in bundle JSON")
    cdir.mkdir(parents=True, exist_ok=True)

    total_bytes = 0
    for rel, entry in bundle_doc["files"].items():
        _validate_container_relpath(rel)
        if isinstance(entry, str):
            raw = entry.encode("utf-8")
        elif isinstance(entry, dict) and set(entry.keys()) == {"b64"} and isinstance(entry.get("b64"), str):
            try:
                raw = base64.b64decode(entry["b64"], validate=True)
            except Exception as exc:
                raise CapsuleVerificationError(f"Invalid base64 in bundle member {rel!r}") from exc
        else:
            raise CapsuleVerificationError(f"Invalid bundle file entry for {rel!r}")
        total_bytes += len(raw)
        if total_bytes > 250 * 1024 * 1024:
            raise CapsuleVerificationError("Bundle exceeds 250 MiB safety ceiling")
        out_p = (cdir / rel).resolve()
        if cdir not in out_p.parents:
            raise CapsuleVerificationError(f"Bundle path escapes root: {rel!r}")
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(raw)
    return cdir


@contextmanager
def open_crux_capsule_dir(target: Path | str) -> Iterator[tuple[Path, str]]:
    """Open `<episode>.crux/` directory, `.crux.tar.gz` archive, or `.bundle.json`
    browser bundle as a verified local directory path `(capsule_dir, container_format)`."""
    raw_p = Path(target)
    if os.path.islink(os.fspath(raw_p)):
        raise CapsuleVerificationError(f"capsule target cannot be a symlink: {raw_p}")
    p = raw_p.resolve()
    if p.is_dir():
        yield p, "crux_dir"
        return
    if not p.is_file():
        raise CapsuleVerificationError(f"capsule target not found: {p}")

    raw_bytes = p.read_bytes()
    if not raw_bytes:
        raise CapsuleVerificationError(f"empty capsule target file: {p}")

    if raw_bytes[:2] == b"\x1f\x8b" or p.name.lower().endswith((".tar.gz", ".tgz")):
        with tempfile.TemporaryDirectory(prefix="onesesh_crux_tar_") as td:
            cdir = extract_crux_tarball_safe(raw_bytes, Path(td))
            yield cdir, "crux_tar_gz"
        return

    stripped = raw_bytes.lstrip()
    if stripped.startswith(b"{") or p.name.lower().endswith(".json"):
        doc = parse_strict_json(raw_bytes)
        if isinstance(doc, dict) and isinstance(doc.get("files"), dict):
            with tempfile.TemporaryDirectory(prefix="onesesh_crux_bundle_") as td:
                cdir = materialize_crux_bundle_safe(doc, Path(td))
                yield cdir, "crux_bundle_json"
            return
        raise CapsuleVerificationError(
            f"JSON file is not a .crux browser bundle ({{capsule_id, files}}): {p}"
        )

    raise CapsuleVerificationError(f"Unsupported .crux target format: {p}")


# ── Signed `cruxia` CLI `.crux.json` Receipt Verification ──

def _is_cruxia_cli_receipt_doc(doc: Any) -> bool:
    return (
        isinstance(doc, dict)
        and isinstance(doc.get("schema"), str)
        and doc["schema"].startswith("cruxia.")
        and doc.get("canon_version") == 2
        and "files" not in doc
    )


def verify_cruxia_cli_receipt_offline(
    doc: dict[str, Any],
    *,
    trusted_pubkeys: Optional[Iterable[str]] = None,
    require_tsa: bool = False,
    require_rekor: bool = False,
    require_cruxia_pin: bool = False,
    trusted_tsa_certs: Optional[Iterable[str | Path | bytes]] = None,
    allow_unpinned_tsa: bool = False,
) -> dict[str, Any]:
    """Verify a signed `cruxia` CLI `.crux.json` receipt (`schema: "cruxia.*"`, `canon_version: 2`)
    completely offline:
      1. Recompute `receipt_canon_v2_sha256` over `doc` minus `{"receipt_canon_v2_sha256", "signature"}`
         using `canonical_cruxia_receipt_v2_bytes`.
      2. Verify Ed25519 `signature.value` over `b"cruxia.receipt.v2\x00" + bytes.fromhex(receipt_canon_v2_sha256)`.
      3. Evaluate signer trust against `--pubkey` / Cruxia pinned signer registry and optional TSA/Rekor witnesses.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if not _is_cruxia_cli_receipt_doc(doc):
        raise CapsuleVerificationError("Document is not a cruxia canon_version=2 receipt")

    claimed_sha = doc.get("receipt_canon_v2_sha256")
    if not isinstance(claimed_sha, str) or not HEX64_RE.match(claimed_sha):
        raise CapsuleVerificationError("cruxia receipt missing valid 64-hex receipt_canon_v2_sha256")

    body = {k: v for k, v in doc.items() if k not in ("receipt_canon_v2_sha256", "signature")}
    recomputed_sha = sha256_hex(canonical_cruxia_receipt_v2_bytes(body))
    if recomputed_sha != claimed_sha:
        raise CapsuleVerificationError(
            f"cruxia receipt_canon_v2_sha256 mismatch: claimed {claimed_sha}, recomputed {recomputed_sha}"
        )

    sig_block = doc.get("signature")
    if not isinstance(sig_block, dict):
        raise CapsuleVerificationError("cruxia receipt is unsigned (missing Ed25519 signature object)")
    alg = str(sig_block.get("algorithm") or sig_block.get("alg") or "ed25519").lower()
    if alg != "ed25519":
        raise CapsuleVerificationError(f"unsupported cruxia receipt signature algorithm: {alg!r}")

    pub_field = sig_block.get("public_key") if "public_key" in sig_block else sig_block.get("pubkey")
    sig_field = sig_block.get("value") if "value" in sig_block else sig_block.get("signature")
    pub_raw = _decode_ed25519_flexible(pub_field, 32, "signature.public_key")
    sig_raw = _decode_ed25519_flexible(sig_field, 64, "signature.value")
    if _is_small_order(pub_raw) or _is_small_order(sig_raw[:32]):
        raise CapsuleVerificationError("degenerate small-order Ed25519 key or R point in cruxia receipt")

    msg = b"cruxia.receipt.v2\x00" + bytes.fromhex(recomputed_sha)
    try:
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig_raw, msg)
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise CapsuleVerificationError("cruxia receipt Ed25519 signature verification failed") from exc

    pub_b64 = _b64url_encode(pub_raw)
    signer_trust = evaluate_cruxia_signer_trust(
        pub_b64,
        trusted_pubkeys=trusted_pubkeys,
        require_cruxia_pin=require_cruxia_pin,
    )

    tsa_witness = doc.get("tsa_witness") or doc.get("rfc3161_witness")
    tsa_res: Optional[dict[str, Any]] = None
    if tsa_witness is not None:
        if not isinstance(tsa_witness, dict):
            raise CapsuleVerificationError("cruxia receipt tsa_witness must be an object")
        w_subj = str((tsa_witness.get("subject") or {}).get("value", "")).split(":", 1)[-1].lower()
        if w_subj != recomputed_sha:
            raise CapsuleVerificationError("cruxia receipt TSA witness subject does not match receipt_canon_v2_sha256")
        tsa_res = verify_rfc3161_witness_offline(
            tsa_witness,
            None,
            trusted_tsa_certs=trusted_tsa_certs,
            allow_unpinned_tsa=allow_unpinned_tsa,
        )
    elif require_tsa:
        raise CapsuleVerificationError("RFC-3161 TSA witness required but absent in cruxia receipt")

    rekor_witness = doc.get("rekor_witness")
    rekor_res: Optional[dict[str, Any]] = None
    if rekor_witness is not None:
        from .onesesh_rekor_witness import RekorVerificationError, verify_rekor_witness_offline

        try:
            rekor_res = verify_rekor_witness_offline(
                rekor_witness,
                expected_prediction_sha256=recomputed_sha,
                expected_ed25519_pubkey=pub_b64,
            )
        except RekorVerificationError as exc:
            raise CapsuleVerificationError(f"cruxia receipt Rekor verification failed: {exc}") from exc
    elif require_rekor:
        raise CapsuleVerificationError("Sigstore Rekor witness required but absent in cruxia receipt")

    out: dict[str, Any] = {
        "ok": True,
        "container_format": "cruxia_receipt_json",
        "schema": doc["schema"],
        "canon_version": 2,
        "module_name": doc.get("module_name"),
        "mode": doc.get("mode"),
        "silicon_id": doc.get("silicon_id"),
        "module_badge": doc.get("module_badge"),
        "whole_module_verified": doc.get("whole_module_verified"),
        "receipt_canon_v2_sha256": recomputed_sha,
        "signer_public_key": pub_b64,
        "signer_trust": signer_trust,
    }
    if tsa_res is not None:
        out["tsa_witness"] = tsa_res
    if rekor_res is not None:
        out["rekor_witness"] = rekor_res
    return out


# ── Offline Capsule Verification (`1sesh verify`) ──

def _verify_capsule_dir(
    cdir: Path,
    *,
    container_format: str = "crux_dir",
    trusted_pubkeys: Optional[Iterable[str]] = None,
    require_tsa: bool = False,
    require_rekor: bool = False,
    require_prereg_rekor: bool = False,
    expected_prereg_sha256: Optional[str] = None,
    require_cruxia_pin: bool = False,
    trusted_tsa_certs: Optional[Iterable[str | Path | bytes]] = None,
    allow_unpinned_tsa: bool = False,
) -> dict[str, Any]:
    manifest_path = cdir / "manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise CapsuleVerificationError("missing manifest.json")
    manifest_bytes = manifest_path.read_bytes()
    manifest = parse_strict_json(manifest_bytes)
    if not isinstance(manifest, dict):
        raise CapsuleVerificationError("manifest.json must be a JSON object")
    if canonical_v2_bytes(manifest) != manifest_bytes:
        raise CapsuleVerificationError("manifest.json is not in CANON_VERSION=2 canonical byte form")
    if manifest.get("schema") != BUNDLE_SCHEMA or manifest.get("capsule_schema") != CAPSULE_SCHEMA:
        raise CapsuleVerificationError("unsupported manifest schema or capsule_schema")
    if manifest.get("crux") != CRUX_VERSION or manifest.get("canon_version") != CANON_VERSION:
        raise CapsuleVerificationError("unsupported crux or canon_version")

    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or not files_map:
        raise CapsuleVerificationError("manifest.files must be a non-empty object")

    receipt_rel = manifest.get("receipt")
    if receipt_rel != RECEIPT_REL:
        raise CapsuleVerificationError(f"manifest.receipt must be {RECEIPT_REL!r}")

    mandatory = {
        "timelines.json",
        "catches.json",
        "events/CORPUS_MANIFEST.json",
        "events/events.jsonl",
        "packs/metrics_manifest.json",
        "mouths/instrument_profiles.json",
        "mouths/model_manifests.json",
        RECEIPT_REL,
    }
    missing = sorted(mandatory - set(files_map.keys()))
    if missing:
        raise CapsuleVerificationError(f"manifest.files missing mandatory members: {missing}")

    # 1. Enforce `mind/` & `report/` exclusion boundary and verify every file digest
    for rel, expected_sha in sorted(files_map.items()):
        _validate_bundle_relpath(rel)
        if not isinstance(expected_sha, str) or not HEX64_RE.match(expected_sha):
            raise CapsuleVerificationError(f"invalid SHA-256 digest for member {rel!r}")
        member_path = cdir / rel
        if not member_path.is_file() or member_path.is_symlink():
            raise CapsuleVerificationError(f"declared member missing on disk: {rel!r}")
        actual_sha = sha256_hex(member_path.read_bytes())
        if actual_sha != expected_sha:
            raise CapsuleVerificationError(
                f"SHA-256 mismatch on {rel!r}: expected {expected_sha}, got {actual_sha}"
            )

    # Reject undeclared unexternalized files dropped into the capsule directory
    actual_on_disk = _scan_declared_bundle_files(cdir)
    if set(actual_on_disk.keys()) != set(files_map.keys()):
        undeclared = sorted(set(actual_on_disk.keys()) - set(files_map.keys()))
        raise CapsuleVerificationError(f"undeclared files present inside capsule: {undeclared}")

    # 2. Recompute pre-receipt `capsule_content_root` and verify signed ER1 receipt
    recomputed_content_files = _scan_content_files(cdir)
    recomputed_content_root = sha256_hex(canonical_v2_bytes(recomputed_content_files))
    if manifest.get("capsule_content_root") != recomputed_content_root:
        raise CapsuleVerificationError("manifest.capsule_content_root does not match content files")

    receipt_obj = parse_strict_json((cdir / RECEIPT_REL).read_bytes())
    er1_res = verify_er1_receipt_standalone(receipt_obj, trusted_pubkeys=trusted_pubkeys)
    asserts = receipt_obj["action"]["asserts"]
    generation = str(manifest.get("generation", ""))
    episode_id = str(manifest.get("episode_id", ""))
    sequence = int(manifest.get("sequence", -1))
    head = str(manifest.get("head", ""))
    timelines_raw = (cdir / "timelines.json").read_bytes()
    catches_raw = (cdir / "catches.json").read_bytes()

    if (
        asserts.get("capsule_content_root") != recomputed_content_root
        or asserts.get("capsule_schema") != CAPSULE_SCHEMA
        or asserts.get("crux_version") != CRUX_VERSION
        or asserts.get("generation") != generation
        or asserts.get("ledger_head") != head
        or asserts.get("ledger_sequence") != str(sequence)
        or asserts.get("causal_chain_sha256") != sha256_hex(timelines_raw)
        or asserts.get("redacted_commitments_sha256") != sha256_hex(catches_raw)
        or receipt_obj["action"].get("resource") != f"crux://{generation}/{episode_id}"
    ):
        raise CapsuleVerificationError("signed ER1 receipt assertions do not match capsule contents")
    if manifest.get("receipt_hash") != er1_res["receipt_hash"]:
        raise CapsuleVerificationError("manifest.receipt_hash mismatch")
    if manifest.get("signer_public_key") != receipt_obj["signature"]["public_key"]:
        raise CapsuleVerificationError("manifest.signer_public_key mismatch")

    signer_trust = evaluate_cruxia_signer_trust(
        er1_res["signer"],
        content_root=recomputed_content_root,
        episode_id=episode_id,
        trusted_pubkeys=trusted_pubkeys,
        require_cruxia_pin=require_cruxia_pin,
    )

    # 3. Replay `onesesh.rust.event.v1\0` hash chain from genesis to `head`
    corpus = parse_strict_json((cdir / "events" / "CORPUS_MANIFEST.json").read_bytes())
    events_raw = (cdir / "events" / "events.jsonl").read_bytes()
    if (
        corpus.get("generation") != generation
        or corpus.get("event_count") != sequence
        or corpus.get("final_head") != head
        or corpus.get("genesis_head") != rust_genesis_head(generation)
        or corpus.get("events_jsonl_sha256") != sha256_hex(events_raw)
    ):
        raise CapsuleVerificationError("events/CORPUS_MANIFEST.json mismatch")

    raw_lines = [ln for ln in events_raw.split(b"\n") if ln]
    if len(raw_lines) != sequence:
        raise CapsuleVerificationError(
            f"events.jsonl line count {len(raw_lines)} != expected sequence {sequence}"
        )

    expected_prev = rust_genesis_head(generation)
    events_by_seq: dict[int, dict[str, Any]] = {}
    for idx, ln in enumerate(raw_lines, start=1):
        ev = parse_strict_json(ln)
        if not isinstance(ev, dict):
            raise CapsuleVerificationError(f"event {idx} is not a JSON object")
        if (
            ev.get("generation") != generation
            or ev.get("sequence") != idx
            or ev.get("previous_head") != expected_prev
        ):
            raise CapsuleVerificationError(f"event {idx} chain linkage mismatch")
        cmd = ev.get("command")
        if not isinstance(cmd, dict) or rust_request_hash(cmd) != ev.get("request_hash"):
            raise CapsuleVerificationError(f"event {idx} request_hash mismatch")
        if canonical_v2_bytes(ev) != ln:
            raise CapsuleVerificationError(f"event {idx} is not in canonical_v2 byte form")
        expected_prev = rust_event_head(ln)
        events_by_seq[idx] = ev

    if expected_prev != head:
        raise CapsuleVerificationError("replayed ledger chain head does not match manifest.head")

    # 4. Verify causal ordering (`seq(prediction) < seq(attempt.consume_start) < seq(result)`)
    timelines = parse_strict_json(timelines_raw)
    turns = timelines.get("causal_turns")
    if not isinstance(turns, list):
        raise CapsuleVerificationError("timelines.causal_turns must be a list")
    for turn in turns:
        if not isinstance(turn, dict):
            raise CapsuleVerificationError("causal turn entry must be an object")
        p_seq = turn.get("prediction_sequence")
        s_seq = turn.get("consume_start_sequence")
        r_seq = turn.get("result_sequence")
        if not (
            isinstance(p_seq, int)
            and not isinstance(p_seq, bool)
            and isinstance(s_seq, int)
            and not isinstance(s_seq, bool)
            and isinstance(r_seq, int)
            and not isinstance(r_seq, bool)
            and 1 <= p_seq < s_seq < r_seq <= sequence
        ):
            raise CapsuleVerificationError(
                f"causal non-retroactivity violated in turn {turn.get('turn_id')!r}: "
                f"require 1 <= prediction({p_seq}) < consume_start({s_seq}) < result({r_seq}) <= {sequence}"
            )
        if (
            events_by_seq[p_seq]["command"]["command_id"] != turn.get("prediction_command_id")
            or events_by_seq[s_seq]["command"]["command_id"] != turn.get("consume_start_command_id")
            or events_by_seq[r_seq]["command"]["command_id"] != turn.get("result_command_id")
        ):
            raise CapsuleVerificationError(
                f"causal turn {turn.get('turn_id')!r} command_id does not match committed event"
            )

    # Validate remaining mandatory JSON files for strict no-duplicate-keys / UTF-8
    parse_strict_json(catches_raw)
    parse_strict_json((cdir / "mouths" / "instrument_profiles.json").read_bytes())
    parse_strict_json((cdir / "mouths" / "model_manifests.json").read_bytes())

    # 5. Verify `packs/` bundled public blobs and metrics bindings
    metrics_manifest = parse_strict_json((cdir / "packs" / "metrics_manifest.json").read_bytes())
    if (
        metrics_manifest.get("generation") != generation
        or metrics_manifest.get("head") != head
        or metrics_manifest.get("sequence") != sequence
    ):
        raise CapsuleVerificationError("packs/metrics_manifest.json head/sequence mismatch")
    for blob in metrics_manifest.get("bundled_public_blobs") or []:
        b_sha = blob.get("sha256", "")
        b_rel = f"packs/blobs/{b_sha}"
        if b_rel not in files_map:
            raise CapsuleVerificationError(f"bundled blob {b_rel} missing from manifest.files")
        b_bytes = (cdir / b_rel).read_bytes()
        if len(b_bytes) != blob.get("size_bytes") or sha256_hex(b_bytes) != b_sha:
            raise CapsuleVerificationError(f"bundled blob {b_rel} size or SHA-256 mismatch")

    # 6. Verify externalized `mind/manifest.json` shape (if present)
    mind_file = cdir / "mind" / "manifest.json"
    mind_status = "absent"
    if mind_file.is_file():
        mind_doc = parse_strict_json(mind_file.read_bytes())
        if mind_doc.get("crux") != CRUX_VERSION or mind_doc.get("kind") != "belief-state":
            raise CapsuleVerificationError("externalized mind/manifest.json has invalid crux header")
        mind_status = "externalized_v2_valid"

    # 7. Hardened Offline RFC-3161 TSA Witness verification (if present or required)
    tsa_results: dict[str, Any] = {}
    pred_tsa_path = cdir / PRED_TSA_WITNESS_REL
    head_tsa_path = cdir / HEAD_TSA_WITNESS_REL
    if require_tsa and not head_tsa_path.is_file():
        raise CapsuleVerificationError(
            "RFC-3161 TSA witness required but witnesses/head.rfc3161.witness.json is absent"
        )
    if require_tsa and turns and not pred_tsa_path.is_file():
        raise CapsuleVerificationError(
            "RFC-3161 prediction TSA witness required for causal episode but witnesses/prediction.rfc3161.witness.json is absent"
        )

    if pred_tsa_path.is_file():
        w_pred_obj = parse_strict_json(pred_tsa_path.read_bytes())
        pred_subj_meta = w_pred_obj.get("subject") or {}
        if turns:
            if pred_subj_meta.get("kind") != "commitment_hash":
                raise CapsuleVerificationError(
                    "prediction RFC-3161 witness subject.kind must be 'commitment_hash' for causal episodes"
                )
            expect_pred_subj = sha256_hex(
                canonical_v2_bytes(
                    {
                        "generation": generation,
                        "turns": [
                            {
                                "turn_id": t["turn_id"],
                                "prediction_sequence": t["prediction_sequence"],
                                "prediction_command_id": t["prediction_command_id"],
                            }
                            for t in turns
                        ],
                    }
                )
            )
            actual_pred_subj = str(pred_subj_meta.get("value", "")).split(":", 1)[-1].lower()
            if actual_pred_subj != expect_pred_subj:
                raise CapsuleVerificationError(
                    "prediction RFC-3161 witness subject does not match canonical turn commitment_hash"
                )
        tsa_results["prediction"] = verify_rfc3161_witness_offline(
            w_pred_obj,
            cdir,
            trusted_tsa_certs=trusted_tsa_certs,
            allow_unpinned_tsa=allow_unpinned_tsa,
        )
    if head_tsa_path.is_file():
        w_head_obj = parse_strict_json(head_tsa_path.read_bytes())
        subj = str((w_head_obj.get("subject") or {}).get("value", "")).split(":", 1)[-1].lower()
        expect_subj = er1_res["receipt_hash"].split(":", 1)[-1].lower()
        if subj != expect_subj:
            raise CapsuleVerificationError("head RFC-3161 witness subject does not match ER1 receipt_hash")
        tsa_results["head"] = verify_rfc3161_witness_offline(
            w_head_obj,
            cdir,
            trusted_tsa_certs=trusted_tsa_certs,
            allow_unpinned_tsa=allow_unpinned_tsa,
        )

    if "prediction" in tsa_results and "head" in tsa_results:
        if tsa_results["prediction"]["gen_time_utc"] > tsa_results["head"]["gen_time_utc"]:
            raise CapsuleVerificationError(
                "TSA non-retroactivity violated: prediction TSA timestamp is later than head TSA timestamp"
            )

    # 8. Offline Sigstore Rekor Witness verification (Gate C6 — zero network sockets, including merkle-batch/v1)
    rekor_results: dict[str, Any] = {}
    pred_rekor_path = cdir / PRED_REKOR_WITNESS_REL
    head_rekor_path = cdir / HEAD_REKOR_WITNESS_REL
    if require_prereg_rekor and not (pred_rekor_path.is_file() and head_rekor_path.is_file()):
        raise CapsuleVerificationError(
            "Strict pre-registration Sigstore Rekor witness required: both prediction.rekor.inclusion.json and rekor.inclusion.json must be present"
        )
    if require_rekor and not (pred_rekor_path.is_file() or head_rekor_path.is_file()):
        raise CapsuleVerificationError(
            "Sigstore Rekor witness required but neither prediction.rekor.inclusion.json nor rekor.inclusion.json is present"
        )
    if pred_rekor_path.is_file() or head_rekor_path.is_file():
        from .onesesh_rekor_witness import RekorVerificationError, verify_rekor_witness_offline

        revoked_cutoff: Optional[int] = None
        pins_file = cdir / PINS_REL
        if pins_file.is_file():
            pins_doc = parse_strict_json(pins_file.read_bytes())
            if isinstance(pins_doc, dict) and isinstance(pins_doc.get("revoked_after_integrated_time"), dict):
                raw_cut = pins_doc["revoked_after_integrated_time"].get(er1_res["signer"])
                if raw_cut is not None:
                    if not isinstance(raw_cut, int) or isinstance(raw_cut, bool):
                        raise CapsuleVerificationError(
                            "bundled witnesses/PINS.json revoked_after_integrated_time cutoff must be an integer"
                        )
                    revoked_cutoff = raw_cut

        try:
            if pred_rekor_path.is_file():
                raw_pr = pred_rekor_path.read_bytes()
                w_pr_obj = parse_strict_json(raw_pr)
                if canonical_v2_bytes(w_pr_obj) != raw_pr:
                    raise CapsuleVerificationError(
                        f"{PRED_REKOR_WITNESS_REL} is not in CANON_VERSION=2 canonical byte form"
                    )
                pr_ver = verify_rekor_witness_offline(
                    w_pr_obj,
                    expected_prediction_sha256=expected_prereg_sha256,
                    expected_ed25519_pubkey=er1_res["signer"],
                    max_allowed_integrated_time=revoked_cutoff,
                )
                if require_prereg_rekor and episode_id and pr_ver["study_id"] != episode_id:
                    raise CapsuleVerificationError(
                        f"prediction Rekor study_id {pr_ver['study_id']!r} does not match capsule episode_id {episode_id!r}"
                    )
                rekor_results["prediction"] = pr_ver
            if head_rekor_path.is_file():
                raw_hr = head_rekor_path.read_bytes()
                w_hr_obj = parse_strict_json(raw_hr)
                if canonical_v2_bytes(w_hr_obj) != raw_hr:
                    raise CapsuleVerificationError(
                        f"{HEAD_REKOR_WITNESS_REL} is not in CANON_VERSION=2 canonical byte form"
                    )
                expect_rcpt_sha = er1_res["receipt_hash"].split(":", 1)[-1]
                hr_ver = verify_rekor_witness_offline(
                    w_hr_obj,
                    expected_prediction_sha256=expect_rcpt_sha,
                    expected_ed25519_pubkey=er1_res["signer"],
                    max_allowed_integrated_time=revoked_cutoff,
                )
                if hr_ver["dataset_sha256"] != recomputed_content_root:
                    raise CapsuleVerificationError(
                        "head Sigstore Rekor witness dataset_sha256 does not match capsule_content_root"
                    )
                rekor_results["head"] = hr_ver
        except RekorVerificationError as exc:
            raise CapsuleVerificationError(f"Sigstore Rekor offline verification failed: {exc}") from exc

    if "prediction" in rekor_results and "head" in rekor_results:
        pr_ver = rekor_results["prediction"]
        hr_ver = rekor_results["head"]
        if (
            pr_ver["integrated_time"] > hr_ver["integrated_time"]
            or pr_ver["virtual_log_index"] >= hr_ver["virtual_log_index"]
        ):
            raise CapsuleVerificationError(
                "Rekor non-retroactivity violated: prediction Rekor entry is not strictly earlier than head Rekor entry"
            )

    return {
        "ok": True,
        "container_format": container_format,
        "capsule_schema": CAPSULE_SCHEMA,
        "bundle_schema": BUNDLE_SCHEMA,
        "episode_id": manifest.get("episode_id"),
        "generation": generation,
        "sequence": sequence,
        "head": head,
        "content_root": recomputed_content_root,
        "manifest_sha256": sha256_hex(manifest_bytes),
        "declared_files": len(files_map),
        "causal_turns_verified": len(turns),
        "signer_public_key": er1_res["signer"],
        "signer_trust": signer_trust,
        "receipt_hash": er1_res["receipt_hash"],
        "mind_status": mind_status,
        "tsa_witnesses": tsa_results,
        "rekor_witnesses": rekor_results,
    }


def verify_capsule(
    capsule_target: Path | str,
    *,
    trusted_pubkeys: Optional[Iterable[str]] = None,
    require_tsa: bool = False,
    require_rekor: bool = False,
    require_prereg_rekor: bool = False,
    expected_prereg_sha256: Optional[str] = None,
    require_cruxia_pin: bool = False,
    trusted_tsa_certs: Optional[Iterable[str | Path | bytes]] = None,
    allow_unpinned_tsa: bool = False,
) -> dict[str, Any]:
    """Verify an `<episode>.crux/` directory, `.crux.tar.gz` archive, `.bundle.json`
    browser bundle, or signed `cruxia` CLI `.crux.json` receipt completely offline
    (zero network I/O).

    Raises `CapsuleVerificationError` on any structural, hash-chain, causal-order,
    artifact-digest, `mind/` boundary, Ed25519 signature, Cruxia pin hijack,
    Sigstore Rekor, or RFC-3161 TSA defect.
    """
    raw_p = Path(capsule_target)
    if os.path.islink(os.fspath(raw_p)):
        raise CapsuleVerificationError(f"capsule directory or target cannot be a symlink: {raw_p}")
    p = raw_p.resolve()
    if p.is_file():
        raw_bytes = p.read_bytes()
        if not raw_bytes:
            raise CapsuleVerificationError(f"empty target file: {p}")
        if raw_bytes[:2] != b"\x1f\x8b" and not p.name.lower().endswith((".tar.gz", ".tgz")):
            stripped = raw_bytes.lstrip()
            if stripped.startswith(b"{") or p.name.lower().endswith(".json"):
                doc = parse_strict_json(raw_bytes)
                if _is_cruxia_cli_receipt_doc(doc):
                    return verify_cruxia_cli_receipt_offline(
                        doc,
                        trusted_pubkeys=trusted_pubkeys,
                        require_tsa=require_tsa,
                        require_rekor=require_rekor,
                        require_cruxia_pin=require_cruxia_pin,
                        trusted_tsa_certs=trusted_tsa_certs,
                        allow_unpinned_tsa=allow_unpinned_tsa,
                    )

    with open_crux_capsule_dir(raw_p) as (cdir, container_format):
        return _verify_capsule_dir(
            cdir,
            container_format=container_format,
            trusted_pubkeys=trusted_pubkeys,
            require_tsa=require_tsa,
            require_rekor=require_rekor,
            require_prereg_rekor=require_prereg_rekor,
            expected_prereg_sha256=expected_prereg_sha256,
            require_cruxia_pin=require_cruxia_pin,
            trusted_tsa_certs=trusted_tsa_certs,
            allow_unpinned_tsa=allow_unpinned_tsa,
        )
