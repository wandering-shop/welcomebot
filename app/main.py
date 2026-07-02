"""yttrx welcome-bot + abuse-bot webhook server.

Receives Mastodon admin webhook deliveries, verifies the HMAC signature,
and dispatches by event:

* ``account.created`` / ``account.approved`` — direct-messages each new local
  account a welcome toot via the welcome bot's token (scope ``write:statuses``).
  Both events are handled so the welcome works whether or not registration
  approval is enabled; the dedup store welcomes each account exactly once.
* ``report.created`` — evaluates the reported account and, when enough
  *distinct* reporters have open reports against a young or dormant account,
  auto-**silences** it (reversible) and DMs a moderator for review. Uses a
  separate moderator bot token with admin scopes.

Mastodon signs every delivery with:

    X-Hub-Signature: sha256=<hex hmac-sha256 of the raw body, keyed by the
                            webhook's secret>

One Mastodon webhook subscribing to both events points at /webhook; both
share the single WEBHOOK_SECRET. See README.md for the deploy + Mastodon-side
configuration runbook.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import BackgroundTasks, FastAPI, Header, HTTPException, Request
from ipwhois import IPWhois

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("welcomebot")

# --- Configuration (from environment / .env) -------------------------------

WEBHOOK_SECRET = os.environ.get("WEBHOOK_SECRET", "")
BOT_ACCESS_TOKEN = os.environ.get("BOT_ACCESS_TOKEN", "")
MASTODON_BASE_URL = os.environ.get("MASTODON_BASE_URL", "https://yttrx.com").rstrip("/")
# {acct} is substituted with the new account's handle (e.g. "alice").
WELCOME_MESSAGE = os.environ.get(
    "WELCOME_MESSAGE",
    "👋 Welcome to yttrx, @{acct}! Glad to have you here. "
    "If you have any questions, check out https://help.yttrx.com or just reply to this message.",
)
# Only welcome accounts that are local to this instance (domain is null/empty).
LOCAL_ONLY = os.environ.get("LOCAL_ONLY", "true").lower() in ("1", "true", "yes")
DB_PATH = os.environ.get("DB_PATH", "/data/welcomed.db")

# --- Abuse-bot configuration -----------------------------------------------
# Moderator bot token. The account holding it must have a role with the
# "Manage Users" + "Manage Reports" permissions, and the token these scopes:
#   admin:write:accounts  admin:read:reports  read:statuses  write:statuses
ABUSE_BOT_TOKEN = os.environ.get("ABUSE_BOT_TOKEN", "")
# Master switch; report handling is also disabled if ABUSE_BOT_TOKEN is empty.
ABUSE_ENABLED = os.environ.get("ABUSE_ENABLED", "true").lower() in ("1", "true", "yes")
# Don't actually silence — just log + DM what *would* happen. Safe for rollout.
ABUSE_DRY_RUN = os.environ.get("ABUSE_DRY_RUN", "false").lower() in ("1", "true", "yes")
# Moderation action to take. "silence" is reversible and the agreed default;
# "suspend" is also accepted.
ABUSE_ACTION = os.environ.get("ABUSE_ACTION", "silence").lower()
# Only auto-act on accounts local to this instance.
ABUSE_LOCAL_ONLY = os.environ.get("ABUSE_LOCAL_ONLY", "true").lower() in ("1", "true", "yes")
# An account is "young" if its OLDEST post is newer than this many days.
ABUSE_YOUNG_MAX_DAYS = int(os.environ.get("ABUSE_YOUNG_MAX_DAYS", "30"))
# An account is "dormant" if its NEWEST post is older than this many days.
ABUSE_DORMANT_MIN_DAYS = int(os.environ.get("ABUSE_DORMANT_MIN_DAYS", "30"))
# Distinct-reporter thresholds: young/dormant (or no-posts) vs normally-active.
ABUSE_SOURCES_NEWDORMANT = int(os.environ.get("ABUSE_SOURCES_NEWDORMANT", "2"))
ABUSE_SOURCES_ACTIVE = int(os.environ.get("ABUSE_SOURCES_ACTIVE", "3"))
# Safety cap on the backward status scan (40 statuses/page).
ABUSE_MAX_STATUS_PAGES = int(os.environ.get("ABUSE_MAX_STATUS_PAGES", "5"))
# Comma-separated handles (acct, no leading @) never to auto-act on.
ABUSE_ALLOWLIST = {
    h.strip().lstrip("@").lower()
    for h in os.environ.get("ABUSE_ALLOWLIST", "").split(",")
    if h.strip()
}
# Automatically never auto-act on accounts that hold a staff role
# (Admin/Owner/Moderator — any assigned, non-default UserRole). Read from the
# report payload's target_account.role, so new staff are protected with no
# allowlist upkeep. Belt-and-suspenders with ABUSE_ALLOWLIST.
ABUSE_SKIP_PRIVILEGED = os.environ.get(
    "ABUSE_SKIP_PRIVILEGED", "true"
).lower() in ("1", "true", "yes")
# Handle (acct, no @) to DM with a review summary. Empty disables the DM.
MOD_ALERT_ACCT = os.environ.get("MOD_ALERT_ACCT", "").strip().lstrip("@")
# Help/appeals page linked in the DM sent to a silenced user.
ABUSE_HELP_URL = os.environ.get(
    "ABUSE_HELP_URL", "https://welcome.yttrx.com/posts/account-limited/"
)
# DM sent to the silenced user. {acct} and {help_url} are substituted; the
# message must mention @{acct} for it to reach them. Empty disables the DM.
ABUSE_USER_DM = os.environ.get(
    "ABUSE_USER_DM",
    "Hi @{acct} — your yttrx account has been temporarily limited while we "
    "review some reports. This is reversible and a moderator will take a look. "
    "Here's what happened and how to appeal: {help_url}",
)

# --- IP-based signup scrutiny -----------------------------------------------
# Classifies each new signup's IP (already delivered free on the
# account.created payload as Admin::Account.ip) via RDAP org lookup, and
# treats non-residential/non-mobile ("datacenter") signups with more scrutiny.
IP_SCRUTINY_ENABLED = os.environ.get("IP_SCRUTINY_ENABLED", "true").lower() in ("1", "true", "yes")
# Log/DM only — no held welcome, no ip_blocks write. Rollout safety, same role
# as ABUSE_DRY_RUN.
IP_SCRUTINY_DRY_RUN = os.environ.get("IP_SCRUTINY_DRY_RUN", "true").lower() in ("1", "true", "yes")
# Hold the welcome DM for a flagged signup until account.approved fires
# (i.e. until a human clears the existing approval-required registration
# gate), instead of welcoming immediately on account.created.
IP_SCRUTINY_HOLD_WELCOME = os.environ.get("IP_SCRUTINY_HOLD_WELCOME", "true").lower() in ("1", "true", "yes")
# Distinct-reporter threshold used INSTEAD of the tier's usual threshold (via
# min()) when the reported account's signup IP was flagged.
IP_SCRUTINY_ABUSE_THRESHOLD = int(os.environ.get("IP_SCRUTINY_ABUSE_THRESHOLD", "1"))
# Auto-register flagged IPs into Mastodon's native Admin::IpBlock.
IP_SCRUTINY_AUTO_IPBLOCK = os.environ.get("IP_SCRUTINY_AUTO_IPBLOCK", "true").lower() in ("1", "true", "yes")
# severity: sign_up_requires_approval | sign_up_block | no_access
IP_SCRUTINY_IPBLOCK_SEVERITY = os.environ.get("IP_SCRUTINY_IPBLOCK_SEVERITY", "sign_up_requires_approval")
# Org-name keyword regexes (case-insensitive) used to classify the RDAP
# asn_description/network name. Anything matching neither is "residential".
IP_SCRUTINY_HOSTING_RE = re.compile(os.environ.get(
    "IP_SCRUTINY_HOSTING_RE",
    r"amazon|aws|google|microsoft|azure|digitalocean|ovh|hetzner|linode|vultr|"
    r"contabo|choopa|m247|scaleway|leaseweb|hostinger|namecheap|godaddy|"
    r"cloudflare|oracle|alibaba|tencent|akamai|fastly|packet|vpn|proxy|hosting|"
    r"datacenter|data center|colo(?:cation)?|server",
), re.I)
IP_SCRUTINY_MOBILE_RE = re.compile(os.environ.get(
    "IP_SCRUTINY_MOBILE_RE",
    r"mobile|wireless|cellular|verizon|t-mobile|tmobile|at&t|att mobility|"
    r"vodafone|telstra|sprint|three\b|orange mobile|deutsche telekom|o2\b",
), re.I)

if not WEBHOOK_SECRET:
    log.warning("WEBHOOK_SECRET is empty — signature verification will reject all requests.")
if not BOT_ACCESS_TOKEN:
    log.warning("BOT_ACCESS_TOKEN is empty — the bot cannot post welcome messages.")
if ABUSE_ENABLED and not ABUSE_BOT_TOKEN:
    log.warning("ABUSE_BOT_TOKEN is empty — report.created handling is disabled.")

app = FastAPI(title="yttrx welcome-bot + abuse-bot")

# --- Dedup / action store --------------------------------------------------
# Mastodon retries deliveries on any non-2xx response and may deliver more
# than once; persist what we've done so we never act twice.

_db_lock = threading.Lock()


def _init_db() -> None:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS welcomed ("
            "  account_id TEXT PRIMARY KEY,"
            "  acct       TEXT,"
            "  welcomed_at TEXT DEFAULT CURRENT_TIMESTAMP"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS abuse_actions ("
            "  target_id  TEXT PRIMARY KEY,"
            "  acct       TEXT,"
            "  action     TEXT,"
            "  tier       TEXT,"
            "  sources    INTEGER,"
            "  report_id  TEXT,"
            "  acted_at   TEXT DEFAULT CURRENT_TIMESTAMP"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS signup_ip ("
            "  account_id TEXT PRIMARY KEY,"
            "  acct       TEXT,"
            "  ip         TEXT,"
            "  classification TEXT,"
            "  org        TEXT,"
            "  flagged    INTEGER,"
            "  ipblock_registered INTEGER DEFAULT 0,"
            "  classified_at TEXT DEFAULT CURRENT_TIMESTAMP"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS whois_cache ("
            "  ip         TEXT PRIMARY KEY,"
            "  org        TEXT,"
            "  cached_at  TEXT DEFAULT CURRENT_TIMESTAMP"
            ")"
        )


@contextmanager
def _db():
    with _db_lock:
        conn = sqlite3.connect(DB_PATH)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def already_welcomed(account_id: str) -> bool:
    with _db() as conn:
        row = conn.execute(
            "SELECT 1 FROM welcomed WHERE account_id = ?", (account_id,)
        ).fetchone()
        return row is not None


def mark_welcomed(account_id: str, acct: str) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO welcomed (account_id, acct) VALUES (?, ?)",
            (account_id, acct),
        )


def already_actioned(target_id: str) -> bool:
    with _db() as conn:
        row = conn.execute(
            "SELECT 1 FROM abuse_actions WHERE target_id = ?", (target_id,)
        ).fetchone()
        return row is not None


def record_action(target_id: str, acct: str, action: str, tier: str,
                  sources: int, report_id: str) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO abuse_actions "
            "(target_id, acct, action, tier, sources, report_id) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (target_id, acct, action, tier, sources, report_id),
        )


def record_signup_ip(account_id: str, acct: str, ip: str, classification: str,
                     org: str, flagged: bool) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO signup_ip "
            "(account_id, acct, ip, classification, org, flagged, "
            " ipblock_registered) "
            "VALUES (?, ?, ?, ?, ?, ?, "
            "  COALESCE((SELECT ipblock_registered FROM signup_ip WHERE account_id = ?), 0))",
            (account_id, acct, ip, classification, org, int(flagged), account_id),
        )


def get_signup_flag(account_id: str) -> bool:
    with _db() as conn:
        row = conn.execute(
            "SELECT flagged FROM signup_ip WHERE account_id = ?", (account_id,)
        ).fetchone()
        return bool(row and row[0])


def mark_ipblock_registered(account_id: str) -> None:
    with _db() as conn:
        conn.execute(
            "UPDATE signup_ip SET ipblock_registered = 1 WHERE account_id = ?",
            (account_id,),
        )


def cached_whois_org(ip: str) -> str | None:
    with _db() as conn:
        row = conn.execute(
            "SELECT org FROM whois_cache WHERE ip = ?", (ip,)
        ).fetchone()
        return row[0] if row else None


def cache_whois_org(ip: str, org: str) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO whois_cache (ip, org) VALUES (?, ?)",
            (ip, org),
        )


_init_db()

# --- Signature verification ------------------------------------------------


def verify_signature(raw_body: bytes, header_value: str | None) -> bool:
    """Constant-time check of the X-Hub-Signature header."""
    if not WEBHOOK_SECRET or not header_value:
        return False
    if not header_value.startswith("sha256="):
        return False
    sent = header_value[len("sha256=") :].strip()
    expected = hmac.new(
        WEBHOOK_SECRET.encode(), raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(sent, expected)


# --- Mastodon API (welcome) ------------------------------------------------


def send_welcome(account_id: str, acct: str) -> None:
    """Post a direct-visibility welcome status mentioning the new user."""
    if already_welcomed(account_id):
        log.info("already welcomed account_id=%s acct=%s, skipping", account_id, acct)
        return

    message = WELCOME_MESSAGE.format(acct=acct)
    try:
        resp = httpx.post(
            f"{MASTODON_BASE_URL}/api/v1/statuses",
            headers={"Authorization": f"Bearer {BOT_ACCESS_TOKEN}"},
            data={"status": message, "visibility": "direct"},
            timeout=15.0,
        )
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        # Leave it un-marked so a Mastodon retry (or manual replay) can succeed.
        log.error("failed to send welcome to acct=%s: %s", acct, exc)
        return

    mark_welcomed(account_id, acct)
    log.info("welcomed acct=%s account_id=%s status_id=%s",
             acct, account_id, resp.json().get("id"))


def process_signup(account_id: str, acct: str, ip: str) -> None:
    """Classify a new signup's IP and act on account.created.

    Non-flagged (or IP-scrutiny disabled / no ip in payload) signups are
    welcomed immediately, same as before this feature existed. Flagged
    (datacenter) signups get a moderator DM, an optional ip_blocks
    registration, and — unless dry-run — have their welcome held until
    account.approved fires (see _handle_account_created).
    """
    if not (IP_SCRUTINY_ENABLED and ip):
        send_welcome(account_id, acct)
        return

    classification, org = classify_signup_ip(ip)
    flagged = classification == "datacenter"
    record_signup_ip(account_id, acct, ip, classification, org, flagged)

    if not flagged:
        send_welcome(account_id, acct)
        return

    log.warning("flagged signup acct=%s ip=%s classification=%s org=%s",
                acct, ip, classification, org)

    if IP_SCRUTINY_AUTO_IPBLOCK and not IP_SCRUTINY_DRY_RUN:
        register_ip_block(ip, acct, org)
        mark_ipblock_registered(account_id)

    hold = IP_SCRUTINY_HOLD_WELCOME and not IP_SCRUTINY_DRY_RUN
    prefix = "[DRY-RUN] " if IP_SCRUTINY_DRY_RUN else ""
    dm_moderator(
        f"{prefix}⚠️ Flagged signup @{acct} from {ip} ({org or 'unknown org'}, "
        f"datacenter/hosting)."
        + (" Welcome DM held pending approval." if hold else "")
    )

    if not hold:
        send_welcome(account_id, acct)
    # else: held — sent later if/when account.approved fires (human review).


# --- Mastodon API (abuse) --------------------------------------------------


def _parse_ts(value: str | None) -> datetime | None:
    """Parse a Mastodon ISO-8601 timestamp into an aware UTC datetime."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        log.warning("could not parse timestamp %r", value)
        return None


def _admin_headers() -> dict:
    return {"Authorization": f"Bearer {ABUSE_BOT_TOKEN}"}


def classify_account(target_id: str) -> dict:
    """Walk the target's authored statuses (newest→oldest) and classify.

    Returns {has_posts, young, dormant, newest_at, oldest_seen, truncated}.

    * ``young``   — the oldest authored post is newer than ABUSE_YOUNG_MAX_DAYS.
                    Decided by paging backward and bailing out the moment we
                    see a post older than the window (so established accounts
                    cost one page).
    * ``dormant`` — the newest authored post is older than ABUSE_DORMANT_MIN_DAYS.
    * ``truncated`` — hit the page cap while everything was still inside the
                    young window, so ``young`` is treated as unknown→False.
    """
    now = datetime.now(timezone.utc)
    young_cutoff = now - timedelta(days=ABUSE_YOUNG_MAX_DAYS)
    dormant_cutoff = now - timedelta(days=ABUSE_DORMANT_MIN_DAYS)

    newest_at: datetime | None = None
    oldest_seen: datetime | None = None
    found_older_than_young = False
    truncated = False
    max_id: str | None = None

    for page_num in range(ABUSE_MAX_STATUS_PAGES):
        params = {"limit": 40, "exclude_reblogs": "true"}
        if max_id:
            params["max_id"] = max_id
        resp = httpx.get(
            f"{MASTODON_BASE_URL}/api/v1/accounts/{target_id}/statuses",
            headers=_admin_headers(), params=params, timeout=15.0,
        )
        resp.raise_for_status()
        page = resp.json()
        if not page:
            break

        for status in page:
            ts = _parse_ts(status.get("created_at"))
            if ts is None:
                continue
            if newest_at is None or ts > newest_at:
                newest_at = ts
            if oldest_seen is None or ts < oldest_seen:
                oldest_seen = ts
            if ts < young_cutoff:
                found_older_than_young = True

        max_id = str(page[-1].get("id"))
        if found_older_than_young or len(page) < 40:
            break
        if page_num == ABUSE_MAX_STATUS_PAGES - 1 and not found_older_than_young:
            # Still all-recent at the cap — can't prove the true oldest.
            truncated = True

    has_posts = newest_at is not None
    young = has_posts and not found_older_than_young and not truncated
    dormant = has_posts and newest_at < dormant_cutoff
    if truncated:
        log.info("status scan truncated at %d pages for target_id=%s; "
                 "treating young=unknown→False", ABUSE_MAX_STATUS_PAGES, target_id)
    return {
        "has_posts": has_posts, "young": young, "dormant": dormant,
        "newest_at": newest_at, "oldest_seen": oldest_seen, "truncated": truncated,
    }


def classify_signup_ip(ip: str) -> tuple[str, str]:
    """Classify a signup IP as 'datacenter' | 'mobile' | 'residential' | 'unknown'.

    Looks up the owning org via RDAP (cached indefinitely in sqlite — an IP's
    *owning org* doesn't change on the timescale that matters here) and
    keyword-matches it against IP_SCRUTINY_HOSTING_RE / IP_SCRUTINY_MOBILE_RE.
    RDAP failure yields 'unknown', which is deliberately never flagged —
    scrutiny should never trigger on our own lookup errors.
    """
    org = cached_whois_org(ip)
    if org is None:
        try:
            result = IPWhois(ip).lookup_rdap(depth=1)
            org = result.get("asn_description") or (result.get("network") or {}).get("name") or ""
        except Exception as exc:  # noqa: BLE001 - any RDAP failure -> unknown, never raise
            log.warning("RDAP lookup failed for ip=%s: %s", ip, exc)
            return "unknown", ""
        cache_whois_org(ip, org)

    if IP_SCRUTINY_HOSTING_RE.search(org):
        return "datacenter", org
    if IP_SCRUTINY_MOBILE_RE.search(org):
        return "mobile", org
    return "residential", org


def register_ip_block(ip: str, acct: str, org: str) -> None:
    """Register a flagged signup IP in Mastodon's native Admin::IpBlock."""
    try:
        prefix_len = 32 if ipaddress.ip_address(ip).version == 4 else 128
    except ValueError:
        log.warning("skipping ip_block registration for unparseable ip=%r (acct=%s)", ip, acct)
        return
    cidr = f"{ip}/{prefix_len}"
    comment = f"welcomebot: flagged signup @{acct} ({org or 'unknown org'})"[:200]
    try:
        resp = httpx.post(
            f"{MASTODON_BASE_URL}/api/v1/admin/ip_blocks",
            headers=_admin_headers(),
            data={"ip": cidr, "severity": IP_SCRUTINY_IPBLOCK_SEVERITY, "comment": comment},
            timeout=15.0,
        )
        if resp.status_code == 422:
            log.info("ip_block for %s already exists, treating as registered", cidr)
        else:
            resp.raise_for_status()
    except httpx.HTTPError as exc:
        log.error("failed to register ip_block for %s (acct=%s): %s", cidr, acct, exc)
        return


def count_distinct_reporters(target_id: str) -> int:
    """Count distinct accounts with an OPEN report against the target.

    Self-reports (reporter == target) are excluded.
    """
    resp = httpx.get(
        f"{MASTODON_BASE_URL}/api/v1/admin/reports",
        headers=_admin_headers(),
        params={"target_account_id": target_id, "resolved": "false", "limit": 200},
        timeout=15.0,
    )
    resp.raise_for_status()
    reports = resp.json()
    if len(reports) >= 200:
        log.warning("hit 200-report cap counting reporters for target_id=%s; "
                    "count may be undercounted", target_id)
    reporters = set()
    for rep in reports:
        reporter = (rep.get("account") or {}).get("id")
        if reporter and str(reporter) != str(target_id):
            reporters.add(str(reporter))
    return len(reporters)


def apply_action(target_id: str, action: str, text: str) -> None:
    """POST the moderation action WITHOUT report_id, so the report stays open."""
    resp = httpx.post(
        f"{MASTODON_BASE_URL}/api/v1/admin/accounts/{target_id}/action",
        headers=_admin_headers(),
        data={"type": action, "text": text},
        timeout=15.0,
    )
    resp.raise_for_status()


def _post_direct(text: str, *, what: str) -> None:
    """Post a direct-visibility status from the moderator bot."""
    try:
        resp = httpx.post(
            f"{MASTODON_BASE_URL}/api/v1/statuses",
            headers=_admin_headers(),
            data={"status": text, "visibility": "direct"},
            timeout=15.0,
        )
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        log.error("failed to send %s DM: %s", what, exc)


def dm_moderator(message: str) -> None:
    """DM the configured moderator account."""
    if not MOD_ALERT_ACCT:
        return
    _post_direct(f"@{MOD_ALERT_ACCT} {message}", what="moderator")


def dm_silenced_user(acct: str) -> None:
    """DM the silenced user a link to the appeals/help page."""
    if not ABUSE_USER_DM:
        return
    _post_direct(ABUSE_USER_DM.format(acct=acct, help_url=ABUSE_HELP_URL),
                 what="silenced-user")


def handle_report(report_id: str, target_id: str, acct: str, is_local: bool,
                  suspended: bool, silenced: bool, privileged: bool = False) -> None:
    """Evaluate a reported account and silence it if the policy is met."""
    if not (ABUSE_ENABLED and ABUSE_BOT_TOKEN):
        return
    if ABUSE_LOCAL_ONLY and not is_local:
        log.info("report %s: target acct=%s is remote, skipping", report_id, acct)
        return
    if privileged and ABUSE_SKIP_PRIVILEGED:
        log.info("report %s: target acct=%s holds a staff role, skipping", report_id, acct)
        return
    if acct.split("@")[0].lower() in ABUSE_ALLOWLIST or acct.lower() in ABUSE_ALLOWLIST:
        log.info("report %s: target acct=%s is allowlisted, skipping", report_id, acct)
        return
    if suspended or silenced:
        log.info("report %s: target acct=%s already limited, skipping", report_id, acct)
        return
    if already_actioned(target_id):
        log.info("report %s: target acct=%s already auto-actioned, skipping",
                 report_id, acct)
        return

    try:
        profile = classify_account(target_id)
        sources = count_distinct_reporters(target_id)
    except httpx.HTTPError as exc:
        log.error("report %s: Mastodon API error evaluating acct=%s: %s",
                  report_id, acct, exc)
        return

    if not profile["has_posts"]:
        tier, required = "no-posts", ABUSE_SOURCES_NEWDORMANT
    elif profile["young"] or profile["dormant"]:
        tier = "young" if profile["young"] else "dormant"
        required = ABUSE_SOURCES_NEWDORMANT
    else:
        tier, required = "active", ABUSE_SOURCES_ACTIVE

    flagged_ip = get_signup_flag(target_id)
    if flagged_ip:
        required = min(required, IP_SCRUTINY_ABUSE_THRESHOLD)

    log.info("report %s: acct=%s tier=%s distinct_sources=%d required=%d%s",
             report_id, acct, tier, sources, required,
             " (lowered: flagged signup IP)" if flagged_ip else "")

    if sources < required:
        log.info("report %s: acct=%s below threshold (%d/%d), leaving for review",
                 report_id, acct, sources, required)
        return

    report_url = f"{MASTODON_BASE_URL}/admin/reports/{report_id}"
    ip_note = " Signup IP was flagged (datacenter/hosting) — threshold lowered." if flagged_ip else ""
    note = (f"Auto-{ABUSE_ACTION} by abuse-bot: {sources} distinct reporters, "
            f"account tier={tier}. Pending human review (report left open).{ip_note}")

    if ABUSE_DRY_RUN:
        log.warning("[DRY-RUN] would %s acct=%s (tier=%s, sources=%d). %s",
                    ABUSE_ACTION, acct, tier, sources, report_url)
        record_action(target_id, acct, f"dry-run:{ABUSE_ACTION}", tier, sources, report_id)
        dm_moderator(f"[DRY-RUN] would {ABUSE_ACTION} @{acct} — {sources} distinct "
                     f"reporters, tier={tier}.{ip_note} Review: {report_url}")
        return

    try:
        apply_action(target_id, ABUSE_ACTION, note)
    except httpx.HTTPError as exc:
        log.error("report %s: failed to %s acct=%s: %s",
                  report_id, ABUSE_ACTION, acct, exc)
        return

    record_action(target_id, acct, ABUSE_ACTION, tier, sources, report_id)
    log.warning("auto-%sd acct=%s (tier=%s, %d distinct reporters); report left open",
                ABUSE_ACTION, acct, tier, sources)
    dm_moderator(f"🚨 Auto-{ABUSE_ACTION}d @{acct} — {sources} distinct reporters, "
                 f"account tier={tier}.{ip_note} Report left open for review: {report_url}")
    dm_silenced_user(acct)


# --- Routes ----------------------------------------------------------------


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/webhook")
async def webhook(
    request: Request,
    background: BackgroundTasks,
    x_hub_signature: str | None = Header(default=None),
):
    raw = await request.body()

    if not verify_signature(raw, x_hub_signature):
        log.warning("rejected delivery: bad/missing signature")
        raise HTTPException(status_code=401, detail="invalid signature")

    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="invalid JSON")

    event = payload.get("event")
    obj = payload.get("object") or {}

    # Welcome on either event so it works whether registration approval is on
    # (account.created fires at signup, account.approved later) or off. The
    # dedup store ensures each account is welcomed exactly once.
    if event in ("account.created", "account.approved"):
        return _handle_account_created(obj, background, event)
    if event == "report.created":
        return _handle_report_created(obj, background)

    log.info("ignoring event=%s", event)
    return {"ok": True, "ignored": event}


def _handle_account_created(obj: dict, background: BackgroundTasks, event: str):
    # object is an Admin::Account; the public Account is nested under "account".
    nested = obj.get("account") or {}
    account_id = str(nested.get("id") or obj.get("id") or "")
    acct = nested.get("acct") or obj.get("username") or ""

    if not account_id or not acct:
        log.warning("could not extract account from payload: %s", obj)
        raise HTTPException(status_code=422, detail="no account in payload")

    if LOCAL_ONLY and ("@" in acct or obj.get("domain")):
        log.info("skipping non-local account acct=%s domain=%s", acct, obj.get("domain"))
        return {"ok": True, "skipped": "remote account"}

    # Respond 200 immediately; do the API call out-of-band so Mastodon's
    # delivery doesn't block on our outbound request.
    if event == "account.created":
        # First sighting of this account — classify its signup IP (Admin::Account.ip)
        # and decide whether to welcome now or hold for account.approved.
        ip = obj.get("ip") or ""
        background.add_task(process_signup, account_id, acct, ip)
    else:
        # account.approved: a human has cleared the approval-required
        # registration gate. Always welcome (dedup makes this safe) — this is
        # what lifts a held welcome for a previously-flagged signup.
        background.add_task(send_welcome, account_id, acct)
    return {"ok": True, "queued": acct}


def _handle_report_created(obj: dict, background: BackgroundTasks):
    # object is an Admin::Report; target_account is the reported Admin::Account.
    report_id = str(obj.get("id") or "")
    target = obj.get("target_account") or {}
    nested = target.get("account") or {}
    target_id = str(target.get("id") or nested.get("id") or "")
    acct = nested.get("acct") or target.get("username") or ""
    is_local = not (target.get("domain") or "@" in acct)

    # Admin::Account.role: regular users get the default "everyone" role
    # (id -99); staff hold an assigned role with a positive id.
    role = target.get("role") or {}
    try:
        role_id = int(role.get("id")) if role.get("id") is not None else None
    except (TypeError, ValueError):
        role_id = None
    privileged = role_id is not None and role_id > 0

    if not report_id or not target_id or not acct:
        log.warning("could not extract report/target from payload: %s", obj)
        raise HTTPException(status_code=422, detail="no report/target in payload")

    background.add_task(
        handle_report, report_id, target_id, acct, is_local,
        bool(target.get("suspended")), bool(target.get("silenced")), privileged,
    )
    return {"ok": True, "report": report_id, "target": acct}
