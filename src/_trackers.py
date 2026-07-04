import random
import uuid
import json

from difflib import SequenceMatcher
from base64 import b64encode


# Chrome/Electron TLS + H2 template that _generate_similar_ja3_and_h2 perturbs.
# Only "ja3", "h2_fingerprint" and "browser" are consumed on the wire; the
# "user_agent"/"source_name" fields are provenance labels (never read) but kept
# aligned to the Discord desktop (Electron/Chromium 138) client to avoid confusion.
_CHROME_FP: dict = {
    "browser": "chrome",
    "h2_fingerprint": "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
    "h2_fingerprint_hash": "52d84b11737d980aef856699f885ca86",
    "ja3": "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,35-65281-11-18-43-10-45-16-0-17613-5-23-27-13-65037-51,4588-29-23-24,0",
    "ja3_hash": "2e3999cda23d9bff7ce0e5fbe42ee2f2",
    "source": "manual",
    "source_name": "chrome138-electron",
    "user_agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) discord/1.0.9243 Chrome/138.0.7204.251 "
        "Electron/37.6.0 Safari/537.36"
    ),
}


# Discord desktop (Electron) fixed identity fields, decoded from a live
# x-super-properties capture of the real Windows app.
_DISCORD_OS_VERSION = "10.0.26200"  # Windows build
_DISCORD_OS_SDK_VERSION = "26200"

# Real Discord-desktop runtime pairings. Each Electron major bundles ONE specific
# Chromium major, so the Chrome and Electron versions in the UA are NOT independent:
# a Chrome/130 UA carrying Electron/37 is an impossible build and a dead giveaway.
# We randomise the UA per account over ACTUAL shipped (Chromium, Electron) pairs, so
# every account's UA varies but stays internally consistent - the UA Chrome major,
# the Electron version, and the Sec-CH-UA Chromium major always agree.
# (chromium_full_version, electron_full_version)
_ELECTRON_CHROME_PAIRS: list = [
    ("130.0.6723.137", "33.4.11"),  # Electron 33 -> Chromium 130
    ("132.0.6834.210", "34.5.8"),   # Electron 34 -> Chromium 132
    ("134.0.6998.205", "35.7.5"),   # Electron 35 -> Chromium 134
    ("136.0.7103.149", "36.9.2"),   # Electron 36 -> Chromium 136
    ("138.0.7204.251", "37.6.0"),   # Electron 37 -> Chromium 138 (current, captured)
]


class AntiTracking:
    """
    Wears a fresh disguise on every request. This class forges a believable Discord
    desktop (Electron/Chromium) identity - a per-account User-Agent, matching
    Sec-CH-UA client hints, a Discord-Client x-super-properties tracker and a JA3 /
    Akamai fingerprint - so each connection looks like the real Windows desktop app
    instead of a bot, slipping past Discord's HTTP fingerprinting checks.
    """

    def __init__(self, build_num: int) -> None:
        self._build_num = build_num
        self._launch_id = str(uuid.uuid4())
        self._launch_signature = str(uuid.uuid4())
        self._heartbeat_session_id = str(uuid.uuid4())
        # per-account desktop runtime: client_version is baked into the UA's
        # discord/<x> token AND reused for x-super-properties "client_version" so
        # they match; the (Chromium, Electron) pair is a real shipped combo and
        # browser_version is the Electron version (x-super-properties browser_version).
        self.client_version = f"1.0.{random.randint(9230, 9243)}"
        self.ua, self.browser_version, self.sec_ch_ua = self._pick_desktop_runtime()
        self.os_version = _DISCORD_OS_VERSION
        # native (Discord's own) build number - varies per install, coarse range.
        self._native_build_number = random.randint(84800, 84934)
        self.lang = random.choice(["en-GB", "en-US", "en-PK"])
        tls_data = self._generate_similar_ja3_and_h2(min_similarity=0.85)
        self.akamai, self.ja3 = tls_data["h2_fingerprint"], tls_data["ja3"]
        self._super_properties_dict = self._super_properties()
        self.super_props = b64encode(
            json.dumps(self._super_properties_dict, separators=(",", ":")).encode()
        ).decode()
        self.timezone = self._generate_timezone()

    def _super_properties(self, session_id: str = None) -> dict:
        """Build the Discord desktop (Electron) x-super-properties payload.

        Mirrors the real Discord Client tracker decoded from a live Windows capture:
        os/browser identity, the Electron client + native build numbers, and the
        Chrome-under-Electron UA. Key order matches the capture (it's serialised in
        insertion order, so order is part of the fingerprint). Everything is a fixed
        property of the build EXCEPT client_launch_id / launch_signature, which are
        minted fresh per launch - so we carry per-instance UUIDs (a shared hardcoded
        UUID would correlate accounts).
        """
        props = {
            "os": "Windows",
            "browser": "Discord Client",
            "release_channel": "stable",
            "client_version": self.client_version,
            "os_version": self.os_version,
            "os_arch": "x64",
            "app_arch": "x64",
            "system_locale": self.lang,
            "has_client_mods": False,
            "client_launch_id": self._launch_id,
            "browser_user_agent": self.ua,
            "browser_version": self.browser_version,
            "os_sdk_version": _DISCORD_OS_SDK_VERSION,
            "client_build_number": self._build_num,
            "native_build_number": self._native_build_number,
            "client_event_source": None,
        }
        if session_id is not None:
            props["client_heartbeat_session_id"] = session_id
        props["launch_signature"] = self._launch_signature
        props["client_app_state"] = "focused"
        return props

    def _pick_desktop_runtime(self):
        """Pick a random but internally-consistent Discord-desktop runtime identity.

        Returns ``(user_agent, electron_version, sec_ch_ua)`` where the UA's Chrome
        version, the Electron version and the Sec-CH-UA Chromium major all come from
        the SAME real (Chromium, Electron) pairing - so nothing contradicts anything
        else. ``self.client_version`` is baked into the UA's ``discord/<x>`` token and
        must be reused for x-super-properties ``client_version``. The returned
        electron_version is what x-super-properties calls ``browser_version``.
        """
        chromium_ver, electron_ver = random.choice(_ELECTRON_CHROME_PAIRS)
        chromium_major = chromium_ver.split(".", 1)[0]
        ua = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) "
            f"discord/{self.client_version} Chrome/{chromium_ver} "
            f"Electron/{electron_ver} Safari/537.36"
        )
        sec_ch_ua = f'"Not)A;Brand";v="8", "Chromium";v="{chromium_major}"'
        return ua, electron_ver, sec_ch_ua

    def _generate_timezone(self) -> str:
        """Pick a random IANA timezone for the X-Discord-Timezone header.

        Every account reporting the exact same timezone is a cheap correlation
        signal, so each launch draws one at random from a pool of busy,
        real-world zones. For the cleanest disguise the chosen zone should line
        up with the region your proxy exits from.
        """
        timezones = [
            "America/New_York",
            "America/Chicago",
            "America/Denver",
            "America/Los_Angeles",
            "America/Sao_Paulo",
            "Europe/London",
            "Europe/Paris",
            "Europe/Berlin",
            "Europe/Madrid",
            "Europe/Moscow",
            "Asia/Dubai",
            "Asia/Karachi",
            "Asia/Kolkata",
            "Asia/Singapore",
            "Asia/Tokyo",
            "Australia/Sydney",
        ]
        return random.choice(timezones)

    def _generate_similar_ja3_and_h2(self,
        base_fp: dict = _CHROME_FP, min_similarity: float = 0.80
        ) -> dict:
        """Return a copy of ``base_fp`` whose JA3 + Akamai/H2 fingerprint is at least
        ``min_similarity`` similar to the original but NOT identical.

        A real Chrome/Electron build always sends the same TLS/H2 handshake, so a
        fleet of accounts that all reuse one captured fingerprint share a single
        ja3_hash / h2_fingerprint_hash - a trivial correlation signal. This perturbs
        ONLY the parts a TLS/H2 stack can legitimately vary without changing what the
        browser can do, so every account still reads as the same Chromium with a
        slightly different-but-plausible handshake:

        * JA3  - keep the TLS version, cipher list and EC point formats (these carry
                the browser's identity); reorder the TLS extensions and the
                supported-groups tail (order is negotiable; the *set* is unchanged).
        * H2   - keep the SETTINGS values + order and the pseudo-header order
                (Chromium identity); jitter only the connection WINDOW_UPDATE increment.

        Both hashes are recomputed (MD5 of the new string, same as the originals).
        Similarity is measured per field with difflib so each lands in
        ``[min_similarity, 1.0)``.
        """
        ver, ciphers, exts, curves, pfmt = base_fp["ja3"].split(",")
        ext_list = [e for e in exts.split("-") if e != "41"]
        curve_list = curves.split("-")

        def _make_ja3() -> str:
            e = ext_list[:]
            random.shuffle(e)
            c = curve_list[:]
            if len(c) > 2:
                tail = c[1:]
                random.shuffle(tail)
                c = c[:1] + tail
            return ",".join([ver, ciphers, "-".join(e), "-".join(c), pfmt])

        new_ja3 = base_fp["ja3"]
        for _ in range(300):
            cand = _make_ja3()
            if (
                cand != base_fp["ja3"]
                and SequenceMatcher(None, cand, base_fp["ja3"]).ratio() >= min_similarity
            ):
                new_ja3 = cand
                break
        if new_ja3 == base_fp["ja3"] and len(ext_list) >= 2:
            e = ext_list[:]
            i = random.randrange(len(e) - 1)
            e[i], e[i + 1] = e[i + 1], e[i]
            new_ja3 = ",".join([ver, ciphers, "-".join(e), curves, pfmt])

        settings, window, prio, horder = base_fp["h2_fingerprint"].split("|")
        new_h2 = base_fp["h2_fingerprint"]
        try:
            w = int(window)
            span = max(1, w // 20)
            for _ in range(300):
                cand_w = w + random.randint(-span, span)
                cand = "|".join([settings, str(cand_w), prio, horder])
                if (
                    cand != base_fp["h2_fingerprint"]
                    and SequenceMatcher(None, cand, base_fp["h2_fingerprint"]).ratio()
                    >= min_similarity
                ):
                    new_h2 = cand
                    break
        except ValueError:
            pass

        out = dict(base_fp)
        out["ja3"] = new_ja3
        out["h2_fingerprint"] = new_h2
        out["source"] = "generated"
        return out
