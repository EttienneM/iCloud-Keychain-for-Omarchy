"""High-level authentication flow: SRP login + 2FA + PET extraction."""

import logging
from typing import Callable

from .gsa import GSAClient, GSAError

logger = logging.getLogger(__name__)

# Called with the factor kind ("trusted" | "sms"); must return the 6-digit code.
TwoFactorCallback = Callable[[str], str]


def authenticate(gsa: GSAClient, username: str, password: str,
                 twofa: TwoFactorCallback) -> dict:
    """Return the decrypted server provisioning data (spd), handling 2FA transparently."""
    r, spd = gsa.authenticate(username, password)
    status = r.get("Status", {})
    au = status.get("au")
    # A 409 without an auth mode means Apple has already sent a trusted-device
    # code during the SRP exchange. The spd/PET from this round is untrusted:
    # loginDelegates rejects it, so a code must be submitted and re-auth run.
    code_sent = status.get("hsc") == 409 and not au

    if code_sent or au in ("trustedDeviceSecondaryAuth", "secondaryAuth"):
        dsid = spd.get("adsid") or spd.get("DsPrsId")
        idms = spd.get("GsIdmsToken") or spd.get("GsIdMS")
        if not dsid or not idms:
            raise GSAError(f"2FA required but missing dsid/GsIdMS in spd: keys={list(spd)}")

        if au == "secondaryAuth":
            gsa.trigger_sms_factor(dsid, idms)
            code = twofa("sms")
            if not gsa.submit_sms_factor(code, dsid, idms):
                raise GSAError("SMS 2FA rejected")
        else:
            # Requesting another code would invalidate the one Apple already sent.
            if not code_sent:
                gsa.trigger_trusted_factor(dsid, idms)
            code = twofa("trusted")
            if not gsa.submit_trusted_factor(code, dsid, idms):
                raise GSAError("trusted-device 2FA rejected")

        # Re-authenticate: the device is now trusted, so this should NOT prompt again.
        r, spd = gsa.authenticate(username, password)
        status = r.get("Status", {})
        if status.get("au") or status.get("hsc") == 409:
            raise GSAError("still being asked for 2FA after submitting a code")

    return spd


def extract_pet(spd: dict) -> tuple[str, str, int | None]:
    """Return (dsid, pet, expiry_ms) from spd. The PET is a password-equivalent token."""
    dsid = spd.get("adsid") or spd.get("DsPrsId")
    tokens = spd.get("t", {})
    pet_entry = tokens.get("com.apple.gs.idms.pet", {})
    pet = pet_entry.get("token")
    if not dsid or not pet:
        raise GSAError(f"no PET in spd (keys={list(spd)}, token keys={list(tokens)})")
    return dsid, pet, pet_entry.get("expiry")
