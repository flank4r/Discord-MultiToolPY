import random, json, re
from httpz import Client
from colorama import Fore, Style
from base64 import b64encode as b
import httpz


class Utility:
    def __init__(self):
        self.config = self.getConfig()
        self.proxy = self.getProxy()

    def getConfig(self):
        return json.loads(open("config.json").read())

    def hasProxies(self):
        """True if input/proxies.txt holds at least one non-empty line."""
        try:
            return any(
                line.strip()
                for line in open("input/proxies.txt").read().splitlines()
            )
        except FileNotFoundError:
            return False

    def getProxy(self, forceProxies: bool = False):
        proxyless = self.config["proxy"]["proxyless"]
        # Raid features can force proxies on (only when proxyless is currently on,
        # the config opts in, and we actually have proxies to use).
        if (
            forceProxies
            and proxyless
            and self.config["proxy"].get("turn_off_proxyless_on_raid")
            and self.hasProxies()
        ):
            proxyless = False
        if proxyless:
            return None
        lines = [
            line.strip()
            for line in open("input/proxies.txt").read().splitlines()
            if line.strip()
        ]
        return f"{self.config['proxy']['protocol']}://{random.choice(lines)}"

    def getBuildNum(self):
        """Gets the build number that discord is currently on, makes the x-super-properties header more realistic."""
        try:
            client = Client(impersonate="chrome148", timeout=30)
            page = client.get("https://discord.com/login").text
            assets = re.compile(
                r'<script defer src="/assets/((?:[a-zA-Z0-9]+\.)?[a-zA-Z0-9]+\.js)',
                re.I,
            ).findall(page)
            for asset in reversed(assets):
                body = client.get(f"https://discord.com/assets/{asset}").text.replace(
                    " ", ""
                )
                if 'buildNumber:"' not in body:
                    continue
                return body.split('buildNumber:"')[1].split('"')[0]
        except Exception:
            pass
        return "555975"

    def getContextProperties(self, guildId: str, channelId: str) -> str:
        return b(
            json.dumps(
                {
                    "location": "Join Guild",
                    "location_guild_id": guildId,
                    "location_channel_id": channelId,
                    "location_channel_type": 0,
                },
                separators=(",", ":"),
            ).encode()
        ).decode()

    def getInviteInfo(self, rawInvite):
        res = httpz.get(
            f"https://discord.com/api/v9/invites/{rawInvite}?with_counts=true",
            headers={"Authorization": "undefined"},
            timeout=30,
        ).json()
        return res


class MPrint:
    def w_print(self, message: str):
        """Print warning"""
        print(
            f"[{Style.BRIGHT}{Fore.RED}WARN{Style.RESET_ALL}] {Style.BRIGHT}{Fore.YELLOW}{message}{Style.RESET_ALL}"
        )

    def s_print(self, message: str):
        """Print SUCCESS"""
        print(
            f"[{Style.BRIGHT}{Fore.MAGENTA}SUCCESS{Style.RESET_ALL}] {Style.BRIGHT}{Fore.GREEN}{message}{Style.RESET_ALL}"
        )

    def f_print(self, message: str):
        """Print FAIL"""
        print(
            f"[{Style.BRIGHT}{Fore.YELLOW}FAILED{Style.RESET_ALL}] {Style.BRIGHT}{Fore.RED}{message}{Style.RESET_ALL}"
        )


console = MPrint()

# Discord desktop (Electron / Chromium 138) User-Agent, matching the captured
# build that AntiTracking impersonates. Used where a single fixed UA is needed
# (captcha solver + scrapper gateway), so those layers read as the same client.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "discord/1.0.9243 Chrome/138.0.7204.251 Electron/37.6.0 Safari/537.36"
)

BUILD_NUM = Utility().getBuildNum()


def gatewayProperties() -> dict:
    """Gateway IDENTIFY `properties`, kept in lockstep with the HTTP
    super-properties identity (Windows / Discord desktop Electron) so the two
    layers agree - a Firefox gateway under an Electron HTTP client would be an
    obvious contradiction."""
    return {
        "os": "Windows",
        "browser": "Discord Client",
        "release_channel": "stable",
        "client_version": "1.0.9243",
        "os_version": "10.0.26200",
        "os_arch": "x64",
        "app_arch": "x64",
        "system_locale": "en-US",
        "has_client_mods": False,
        "browser_user_agent": USER_AGENT,
        "browser_version": "37.6.0",
        "os_sdk_version": "26200",
        "client_build_number": int(BUILD_NUM),
        "native_build_number": random.randint(84800, 84934),
        "client_event_source": None,
    }
