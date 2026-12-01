from __future__ import annotations

import base64
import html
import difflib
import ipaddress
import json
import logging
import os
import re
import secrets
import smtplib
import socket
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import feedparser
import httpx
from apscheduler.jobstores.sqlalchemy import SQLAlchemyJobStore
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, create_engine, func, or_, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker

load_dotenv()

APP_DIR = Path(__file__).parent
DATA_DIR = Path(os.getenv("DATA_DIR", "./data")).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'intelligence.db'}")
if DB_URL.startswith("postgres://"):
    DB_URL = DB_URL.replace("postgres://", "postgresql://", 1)
connect_args = {"check_same_thread": False} if DB_URL.startswith("sqlite") else {}
engine = create_engine(DB_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
logger = logging.getLogger("ict_intelligence")
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s %(message)s")

CATEGORIES = [
    "Artificial Intelligence and Machine Learning", "Cybersecurity and Ethical Hacking",
    "Software Engineering and Programming", "Web Development and Full-Stack Development",
    "Networking and Telecommunications", "Cloud Computing and Virtualisation",
    "Computer Hardware and Maintenance", "Operating Systems and System Administration",
    "Data Science and Database Administration", "ICT Education and Digital Learning",
    "Internet Technologies and Digital Transformation", "Emerging Technologies and Innovations",
    "Technology Startups and Industry Developments", "African Technology Developments",
    "IT Careers, Certifications and Professional Opportunities",
]

DEFAULT_SOURCES = [
    ("The Verge", "https://www.theverge.com/rss/index.xml", "International technology"),
    ("TechCrunch", "https://techcrunch.com/feed/", "Startups and industry"),
    ("Ars Technica", "https://feeds.arstechnica.com/arstechnica/index", "Technology and science"),
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/", "Cybersecurity"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "Cybersecurity"),
    ("GitHub Blog", "https://github.blog/feed/", "Developer resources"),
    ("AWS What's New", "https://aws.amazon.com/about-aws/whats-new/recent/feed/", "Cloud and infrastructure"),
    ("TechCabal", "https://techcabal.com/feed/", "African technology"),
    ("Techpoint Africa", "https://techpoint.africa/feed/", "African technology"),
    ("Google AI Blog", "https://blog.research.google/feeds/posts/default?alt=rss", "AI and research"),
    ("CISA News", "https://www.cisa.gov/news.xml", "Cybersecurity advisories"),
]

class Base(DeclarativeBase):
    pass

class Source(Base):
    __tablename__ = "sources"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    feed_url: Mapped[str] = mapped_column(String(1000), unique=True, nullable=False)
    category_hint: Mapped[str] = mapped_column(String(120), default="Technology")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Article(Base):
    __tablename__ = "articles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    title: Mapped[str] = mapped_column(String(700), nullable=False)
    url: Mapped[str] = mapped_column(String(1800), unique=True, nullable=False)
    publisher: Mapped[str] = mapped_column(String(180), nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    summary: Mapped[str] = mapped_column(Text, default="")
    significance: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(160), default="Emerging Technologies and Innovations")
    verification_status: Mapped[str] = mapped_column(String(50), default="Unverified — source link only")
    importance: Mapped[float] = mapped_column(Float, default=0.5)
    source_id: Mapped[int | None] = mapped_column(ForeignKey("sources.id"), nullable=True)
    source: Mapped[Source | None] = relationship()

class Delivery(Base):
    __tablename__ = "deliveries"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    edition: Mapped[str] = mapped_column(String(120), nullable=False)
    recipient: Mapped[str] = mapped_column(String(320), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    article_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(120), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)

Base.metadata.create_all(engine)


def db_session():
    with SessionLocal() as session:
        yield session


def require_admin(authorization: str | None = Header(default=None)):
    expected = os.getenv("ADMIN_TOKEN", "")
    if len(expected) < 24:
        raise HTTPException(503, "Admin access is not configured. Set a random ADMIN_TOKEN (at least 24 characters).")
    provided = authorization.removeprefix("Bearer ") if authorization else ""
    if not secrets.compare_digest(provided, expected):
        raise HTTPException(401, "Authentication required")


def now_local() -> datetime:
    try:
        tz = ZoneInfo(os.getenv("TIMEZONE", "Africa/Blantyre"))
    except ZoneInfoNotFoundError:
        tz = timezone.utc
    return datetime.now(tz)


def clean_html(text: str) -> str:
    text = re.sub(r"<script\b[^>]*>.*?</script>", " ", text or "", flags=re.I | re.S)
    text = re.sub(r"<style\b[^>]*>.*?</style>", " ", text, flags=re.I | re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", text))).strip()


@lru_cache(maxsize=1024)
def safe_url(url: str) -> bool:
    """Reject non-web URLs and targets resolving to local/private address space (SSRF guard)."""
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            return False
        host = parsed.hostname.rstrip(".").lower()
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".localhost") or host.endswith(".local"):
            return False
        try:
            addresses = [ipaddress.ip_address(host)]
        except ValueError:
            addresses = [ipaddress.ip_address(item[4][0]) for item in socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)]
        return bool(addresses) and all(address.is_global for address in addresses)
    except Exception:
        return False


def classify(title: str, summary: str, hint: str = "") -> str:
    text = f"{title} {summary} {hint}".lower()
    rules = [
        ("African Technology Developments", ("africa", "african", "malawi", "nigeria", "kenya", "ghana", "south africa", "techcabal", "techpoint")),
        ("Cybersecurity and Ethical Hacking", ("cyber", "security", "vulnerability", "malware", "ransomware", "breach", "hack", "cve-", "patch", "phishing")),
        ("Artificial Intelligence and Machine Learning", ("artificial intelligence", "machine learning", " ai ", "llm", "chatgpt", "generative", "neural network", "deepmind", "openai")),
        ("Cloud Computing and Virtualisation", ("cloud", "aws", "azure", "kubernetes", "virtual machine", "container", "infrastructure")),
        ("Networking and Telecommunications", ("network", "telecom", "5g", "6g", "broadband", "router", "wireless", "spectrum")),
        ("Data Science and Database Administration", ("database", "sql", "data science", "analytics", "postgres", "data lake")),
        ("Computer Hardware and Maintenance", ("chip", "processor", "gpu", "hardware", "laptop", "semiconductor", "memory")),
        ("Operating Systems and System Administration", ("linux", "windows", "operating system", "kernel", "sysadmin")),
        ("Web Development and Full-Stack Development", ("web development", "javascript", "react", "frontend", "backend", "web browser")),
        ("Software Engineering and Programming", ("developer", "programming", "software", "github", "open source", "code", "api")),
        ("ICT Education and Digital Learning", ("course", "education", "learning", "scholarship", "training", "certification")),
        ("IT Careers, Certifications and Professional Opportunities", ("hiring", "job", "career", "internship", "remote role")),
        ("Technology Startups and Industry Developments", ("startup", "funding", "acquisition", "ipo", "venture capital")),
    ]
    padded = f" {text} "
    for category, keywords in rules:
        if any(word in padded for word in keywords):
            return category
    return "Emerging Technologies and Innovations"


def title_is_duplicate(title: str, existing_titles: list[str]) -> bool:
    """Catch cross-publisher duplicates without conflating loosely related headlines."""
    normalized = re.sub(r"[^a-z0-9 ]", " ", title.lower())
    normalized = re.sub(r"\s+", " ", normalized).strip()
    tokens = set(normalized.split())
    if not normalized:
        return False
    for prior in existing_titles:
        other = re.sub(r"[^a-z0-9 ]", " ", prior.lower())
        other = re.sub(r"\s+", " ", other).strip()
        if normalized == other:
            return True
        other_tokens = set(other.split())
        union = tokens | other_tokens
        if union and len(tokens & other_tokens) / len(union) >= 0.84:
            return True
        if min(len(normalized), len(other)) >= 36 and difflib.SequenceMatcher(None, normalized, other).ratio() >= 0.9:
            return True
    return False


def fallback_summary(title: str, description: str) -> tuple[str, str]:
    excerpt = clean_html(description)
    if not excerpt:
        return (f"The publisher has reported: {title}. Open the original report for the full details.", "The item may affect technology decisions; review the source for scope, evidence and practical impact.")
    excerpt = excerpt[:650].rstrip()
    return (excerpt, "This development may be relevant to technology teams. The linked publisher report is the source of record; details have not been independently verified.")


def ai_enrich(title: str, description: str, publisher: str, url: str) -> tuple[str, str, str, str]:
    summary, significance = fallback_summary(title, description)
    category = classify(title, description, publisher)
    api_key = os.getenv("OPENAI_API_KEY", "")
    if not api_key:
        return summary, significance, category, "Unverified — source link only"
    model = os.getenv("AI_MODEL", "gpt-4o-mini")
    prompt = {
        "task": "Summarize this RSS item only from the supplied text. Do not add facts. If details are insufficient, say so. Return JSON with summary (max 70 words), significance (max 35 words), category (choose one from the allowed list), confidence (0 to 1).",
        "title": title, "publisher": publisher, "description": clean_html(description)[:5000], "url": url,
        "allowed_categories": CATEGORIES,
    }
    try:
        with httpx.Client(timeout=18) as client:
            response = client.post("https://api.openai.com/v1/chat/completions", headers={"Authorization": f"Bearer {api_key}"}, json={"model": model, "temperature": 0.1, "response_format": {"type": "json_object"}, "messages": [{"role": "user", "content": json.dumps(prompt)}]})
            response.raise_for_status()
            data = json.loads(response.json()["choices"][0]["message"]["content"])
        category = data.get("category") if data.get("category") in CATEGORIES else category
        return str(data.get("summary") or summary)[:1200], str(data.get("significance") or significance)[:600], category, "AI-assisted; primary source only, not independently verified"
    except Exception as exc:
        logger.warning("AI enrichment unavailable for item (%s)", type(exc).__name__)
        return summary, significance, category, "Unverified — source link only"


def get_or_create_setting(session: Session, key: str, default: str) -> str:
    setting = session.get(Setting, key)
    if setting:
        return setting.value
    session.add(Setting(key=key, value=default))
    session.flush()
    return default


def article_payload(article: Article) -> dict[str, Any]:
    published = article.published_at.isoformat() if article.published_at else None
    return {"id": article.id, "title": article.title, "url": article.url, "publisher": article.publisher, "published_at": published, "collected_at": article.collected_at.isoformat(), "summary": article.summary, "significance": article.significance, "category": article.category, "verification_status": article.verification_status, "importance": article.importance}


def collect_news() -> dict[str, int]:
    created = 0
    errors = 0
    ai_enriched = 0
    ai_limit = max(0, int(os.getenv("AI_MAX_ENRICHMENTS_PER_RUN", "30")))
    with SessionLocal() as session:
        sources = list(session.scalars(select(Source).where(Source.active.is_(True))))
        known_urls = set(session.scalars(select(Article.url)))
        known_titles = list(session.scalars(select(Article.title).order_by(Article.collected_at.desc()).limit(5000)))
        for source in sources:
            try:
                feed_url = source.feed_url
                with httpx.Client(timeout=15, follow_redirects=False, headers={"User-Agent": "ICTIntelligenceAgent/1.0 (+RSS reader; respect publisher terms)"}) as client:
                    for _ in range(4):
                        if not safe_url(feed_url):
                            raise ValueError("Feed URL or redirect resolved to a non-public address")
                        response = client.get(feed_url)
                        if response.is_redirect:
                            target = response.headers.get("location", "")
                            if not target:
                                raise ValueError("Feed redirect did not provide a destination")
                            feed_url = urljoin(feed_url, target)
                            continue
                        response.raise_for_status()
                        break
                    else:
                        raise ValueError("Feed exceeded redirect limit")
                parsed = feedparser.parse(response.content)
                if parsed.bozo and not parsed.entries:
                    raise ValueError("Feed could not be parsed")
                for entry in parsed.entries[:50]:
                    link = str(entry.get("link", "")).strip()
                    title = clean_html(str(entry.get("title", "")))[:690]
                    if not title or not safe_url(link):
                        continue
                    if link in known_urls or title_is_duplicate(title, known_titles):
                        continue
                    description = str(entry.get("summary", ""))
                    # Keep attribution at the configured publisher/source level; RSS author fields may name only an individual reporter.
                    publisher = source.name
                    if os.getenv("OPENAI_API_KEY") and ai_enriched < ai_limit:
                        summary, significance, category, verification = ai_enrich(title, description, publisher, link)
                        ai_enriched += 1
                    else:
                        summary, significance = fallback_summary(title, description)
                        category, verification = classify(title, description, source.category_hint), "Unverified — source link only"
                    published = None
                    parsed_date = entry.get("published_parsed") or entry.get("updated_parsed")
                    if parsed_date:
                        try:
                            from calendar import timegm
                            published = datetime.fromtimestamp(timegm(parsed_date), timezone.utc)
                        except Exception:
                            pass
                    category = category or classify(title, description, source.category_hint)
                    article = Article(title=title, url=link, publisher=publisher, published_at=published, summary=summary, significance=significance, category=category, verification_status=verification, importance=0.75 if any(x in title.lower() for x in ("critical", "zero-day", "breach", "launch", "release")) else 0.5, source_id=source.id)
                    session.add(article)
                    known_urls.add(link)
                    known_titles.append(title)
                    created += 1
            except Exception as exc:
                errors += 1
                logger.warning("Source collection failed for %s: %s", source.name, type(exc).__name__)
        session.commit()
    logger.info("Collection finished: %s new articles, %s source errors", created, errors)
    return {"created": created, "errors": errors, "sources_checked": len(sources)}


def _escape(value: Any) -> str:
    return html.escape(str(value or ""), quote=True)


def build_email(edition: str, articles: list[Article], recipient: str) -> tuple[str, str]:
    local_now = now_local()
    stamp = local_now.strftime("%A, %d %B %Y · %H:%M CAT")
    slot_number = {"morning": "01", "midday": "02", "evening": "03", "daily-digest": "04"}.get(edition.strip().lower(), "ADHOC")
    edition_label = f"Edition #{local_now:%Y%m%d}-{slot_number} · {edition}"
    selected = articles[:12]
    category_html: list[str] = []
    text_sections: list[str] = []
    for article in selected:
        date = article.published_at.strftime("%d %b %Y") if article.published_at else "Date not provided by publisher"
        category_html.append(f'''<tr><td style="padding:20px 24px;border-bottom:1px solid #e8edf5"><div style="font-size:11px;font-weight:700;color:#2563eb;text-transform:uppercase;letter-spacing:.08em">{_escape(article.category)}</div><h2 style="font-size:19px;line-height:1.35;margin:8px 0;color:#11213b"><a style="color:#11213b;text-decoration:none" href="{_escape(article.url)}">{_escape(article.title)}</a></h2><div style="font-size:12px;color:#64748b">{_escape(article.publisher)} &nbsp;·&nbsp; {_escape(date)}</div><p style="font-size:14px;line-height:1.65;color:#334155;margin:12px 0">{_escape(article.summary)}</p><p style="font-size:13px;line-height:1.5;color:#475569;margin:0 0 12px"><b>Why it matters:</b> {_escape(article.significance)}</p><a href="{_escape(article.url)}" style="font-size:13px;color:#2563eb;font-weight:700">Read original report →</a></td></tr>''')
        text_sections.append(f"{article.title}\n{article.category} | {article.publisher} | {date}\n{article.summary}\nWhy it matters: {article.significance}\nOriginal: {article.url}\n")
    if not selected:
        empty = "No new stories were collected for this edition. The agent will check again at the next scheduled run."
        category_html.append(f'<tr><td style="padding:24px;color:#475569">{empty}</td></tr>')
        text_sections.append(empty)
    tech_categories = {CATEGORIES[i] for i in (0, 1, 2, 4, 5, 6, 7, 8)}
    technical_items = [a for a in selected if a.category in tech_categories][:3]
    tech_html = "<br>".join(f'<a href="{_escape(a.url)}" style="color:#2563eb;font-weight:700;text-decoration:none">{_escape(a.title)}</a> <span style="color:#64748b">— {_escape(a.publisher)}: {_escape(a.summary[:180])}</span>' for a in technical_items) or "No dedicated technical update was identified in this edition."
    tech_text = "\\n".join(f"{a.title} — {a.publisher}: {a.summary[:180]} ({a.url})" for a in technical_items) or "No dedicated technical update was identified in this edition."
    tips = ["Use a password manager to create a unique password for every service, and enable multi-factor authentication wherever available.", "Before applying a critical patch, confirm the affected product and version, review vendor guidance, then verify the fix in your change record.", "Use `git diff --check` before committing to catch whitespace errors and review exactly what changed.", "Back up important data using the 3-2-1 rule: three copies, two different media, and one copy off-site.", "When troubleshooting DNS, compare `nslookup example.com` with a direct IP connectivity test to separate name-resolution issues from network reachability.", "Treat unexpected links and attachments cautiously; verify the sender through a separate, trusted channel.", "Keep software dependencies current and remove packages your application no longer needs.", "Use least privilege: grant each account only the access required for its task."]
    tip = tips[now_local().timetuple().tm_yday % len(tips)]
    topics = ", ".join(dict.fromkeys(a.category for a in selected[:5])) or "No significant topics identified in this edition."
    opportunity_text = "No verified course, scholarship, job, internship or event opportunity was confirmed in this automated pass. Check original publisher pages for current application details."
    html_body = f'''<!doctype html><html><body style="margin:0;background:#f1f5f9;font-family:Arial,Helvetica,sans-serif;color:#172554"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f1f5f9;padding:24px 8px"><tr><td align="center"><table role="presentation" width="640" cellspacing="0" cellpadding="0" style="width:100%;max-width:640px;background:#fff;border-radius:14px;overflow:hidden"><tr><td style="background:#0b1730;padding:27px 28px;color:#fff"><div style="color:#93c5fd;font-size:11px;font-weight:bold;letter-spacing:.15em;text-transform:uppercase">Technology intelligence · Africa and beyond</div><h1 style="margin:9px 0 5px;font-size:25px;line-height:1.2">IT &amp; ICT Intelligence Report</h1><div style="font-size:13px;color:#cbd5e1">{_escape(stamp)} &nbsp;·&nbsp; {_escape(edition_label)}</div></td></tr><tr><td style="padding:21px 24px;background:#eff6ff;color:#334155;font-size:14px;line-height:1.6">Your curated briefing of recent technology developments. Summaries are based on publisher feed descriptions; follow the original links for full context. Claims are not independently verified unless stated otherwise.</td></tr><tr><td style="padding:18px 24px 0"><h2 style="font-size:17px;color:#11213b;margin:0">Top technology headlines</h2></td></tr>{''.join(category_html)}<tr><td style="padding:19px 24px;background:#f1f6ff"><h2 style="font-size:16px;margin:0 0 10px;color:#11213b">Technical insights</h2><p style="font-size:13px;line-height:1.8;color:#475569;margin:0">{tech_html}</p></td></tr><tr><td style="padding:19px 24px"><h2 style="font-size:16px;margin:0 0 8px;color:#11213b">Opportunities</h2><p style="font-size:13px;line-height:1.6;color:#64748b;margin:0">{_escape(opportunity_text)}</p></td></tr><tr><td style="padding:22px 24px;background:#f8fafc"><h2 style="font-size:16px;margin:0 0 9px;color:#11213b">Daily IT/ICT knowledge</h2><p style="font-size:14px;line-height:1.6;color:#475569;margin:0">{_escape(tip)}</p></td></tr><tr><td style="padding:21px 24px"><h2 style="font-size:16px;margin:0 0 8px;color:#11213b">Key developments to watch</h2><p style="font-size:14px;line-height:1.6;color:#475569;margin:0">Topics in this edition: {_escape(topics)}.</p></td></tr><tr><td style="padding:18px 24px;background:#0b1730;color:#cbd5e1;font-size:12px;line-height:1.6">Prepared automatically by IT &amp; ICT Intelligence Agent.<br>Sources consulted: {_escape(', '.join(dict.fromkeys(a.publisher for a in selected)) or 'No active feed returned stories')}.<br><span style="color:#93c5fd">Always consult and cite the original publisher report.</span></td></tr></table></td></tr></table></body></html>'''
    plain = f"IT & ICT Intelligence Report\n{stamp} | {edition_label}\n\nCurated recent developments. Summaries reflect publisher-provided feeds; verify details in original sources.\n\n" + "\n".join(text_sections) + f"\nTechnical insights\n{tech_text}\n\nDaily IT/ICT knowledge\n{tip}\n\nTopics to watch: {topics}\n\nOpportunities\n{opportunity_text}\n\nAutomated briefing sent to {recipient}."
    return html_body, plain


def send_gmail(to: str, subject: str, body_html: str, body_text: str) -> None:
    client_id = os.getenv("GMAIL_CLIENT_ID", "")
    client_secret = os.getenv("GMAIL_CLIENT_SECRET", "")
    refresh_token = os.getenv("GMAIL_REFRESH_TOKEN", "")
    sender = os.getenv("SENDER_EMAIL", "")
    if client_id and client_secret and refresh_token and sender:
        token_response = httpx.post("https://oauth2.googleapis.com/token", data={"client_id": client_id, "client_secret": client_secret, "refresh_token": refresh_token, "grant_type": "refresh_token"}, timeout=20)
        token_response.raise_for_status()
        access_token = token_response.json()["access_token"]
        message = EmailMessage()
        message["To"] = to
        message["From"] = sender
        message["Subject"] = subject
        message["Date"] = format_datetime(datetime.now(timezone.utc))
        message.set_content(body_text)
        message.add_alternative(body_html, subtype="html")
        raw = base64.urlsafe_b64encode(message.as_bytes()).decode().rstrip("=")
        sent = httpx.post("https://gmail.googleapis.com/gmail/v1/users/me/messages/send", headers={"Authorization": f"Bearer {access_token}"}, json={"raw": raw}, timeout=20)
        sent.raise_for_status()
        return
    host, user, password = (os.getenv(k, "") for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD"))
    sender = os.getenv("SENDER_EMAIL", user)
    if not all((host, user, password, sender)):
        raise RuntimeError("Email is not configured. Set Gmail OAuth variables or SMTP_HOST, SMTP_USER, SMTP_PASSWORD and SENDER_EMAIL.")
    msg = EmailMessage()
    msg["To"] = to
    msg["From"] = sender
    msg["Subject"] = subject
    msg.set_content(body_text)
    msg.add_alternative(body_html, subtype="html")
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=25) as smtp:
        smtp.starttls()
        smtp.login(user, password)
        smtp.send_message(msg)


def deliver_briefing(edition: str) -> dict[str, Any]:
    with SessionLocal() as session:
        recipient = get_or_create_setting(session, "recipient_email", os.getenv("RECIPIENT_EMAIL", "bdarlingtone@gmail.com"))
        hours = int(os.getenv("BRIEFING_LOOKBACK_HOURS", "30"))
        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        articles = list(session.scalars(select(Article).where(or_(Article.published_at >= cutoff, Article.published_at.is_(None))).order_by(Article.importance.desc(), Article.published_at.desc().nullslast(), Article.collected_at.desc()).limit(12)))
        subject = f"IT & ICT Intelligence Report | {edition} | {now_local().strftime('%d %b %Y')}"
        body_html, body_text = build_email(edition, articles, recipient)
        delivery = Delivery(edition=edition, recipient=recipient, status="sending", article_count=len(articles))
        session.add(delivery)
        session.commit()
        delivery_id = delivery.id
    try:
        last_error = None
        for attempt in range(3):
            try:
                send_gmail(recipient, subject, body_html, body_text)
                last_error = None
                break
            except Exception as exc:
                last_error = exc
                if attempt < 2:
                    delay = 2 ** attempt
                    logger.warning("Email attempt %s failed for %s; retrying in %ss (%s)", attempt + 1, edition, delay, type(exc).__name__)
                    time.sleep(delay)
        if last_error:
            raise last_error
        status, error = "sent", None
        logger.info("Briefing sent: %s (%s articles)", edition, len(articles))
    except Exception as exc:
        status, error = "failed", f"{type(exc).__name__}: {str(exc)[:700]}"
        logger.exception("Briefing delivery failed: %s", edition)
    with SessionLocal() as session:
        delivery = session.get(Delivery, delivery_id)
        if delivery:
            delivery.status, delivery.error = status, error
            session.commit()
    if status == "failed":
        raise RuntimeError(error)
    return {"status": status, "articles": len(articles), "recipient": recipient}


def scheduled_run(edition: str) -> None:
    try:
        collect_news()
        deliver_briefing(edition)
    except Exception:
        logger.exception("Scheduled run failed for %s", edition)


class SourceInput(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    feed_url: HttpUrl
    category_hint: str = Field(default="Technology", max_length=120)
    active: bool = True

class SettingsInput(BaseModel):
    recipient_email: str = Field(min_length=5, max_length=320)
    timezone: str = Field(default="Africa/Blantyre", max_length=80)
    delivery_times: list[str] = Field(default_factory=lambda: ["07:00", "12:00", "17:00", "21:00"], min_length=4, max_length=4)

class ManualBriefing(BaseModel):
    edition: str = Field(default="On-demand briefing", max_length=120)

scheduler: AsyncIOScheduler | None = None


def configured_delivery_times(session: Session) -> list[str]:
    raw = get_or_create_setting(session, "delivery_times", os.getenv("DELIVERY_TIMES", "07:00,12:00,17:00,21:00"))
    times = [part.strip() for part in raw.split(",") if part.strip()]
    if len(times) != 4 or len(set(times)) != 4 or any(not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value) for value in times):
        logger.error("Invalid DELIVERY_TIMES or saved delivery schedule; using default CAT schedule")
        return ["07:00", "12:00", "17:00", "21:00"]
    return times


def configure_schedule(times: list[str]) -> None:
    if not scheduler or not scheduler.running:
        return
    edition_names = ["morning", "midday", "evening", "daily-digest"]
    for edition, time_value in zip(edition_names, sorted(times)):
        hour, minute = (int(part) for part in time_value.split(":"))
        scheduler.add_job(scheduled_run, CronTrigger(hour=hour, minute=minute, timezone=os.getenv("TIMEZONE", "Africa/Blantyre")), args=[edition], id=f"briefing-{edition}", replace_existing=True, misfire_grace_time=21600, coalesce=True, max_instances=1)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global scheduler
    Base.metadata.create_all(engine)
    with SessionLocal() as session:
        if not session.scalar(select(func.count(Source.id))):
            session.add_all([Source(name=n, feed_url=u, category_hint=c) for n, u, c in DEFAULT_SOURCES])
        configured_delivery_times(session)
        session.commit()
    jobstore_url = DB_URL
    try:
        scheduler = AsyncIOScheduler(timezone=os.getenv("TIMEZONE", "Africa/Blantyre"), jobstores={"default": SQLAlchemyJobStore(url=jobstore_url, **({"engine_options": {"connect_args": connect_args}} if connect_args else {}))})
        scheduler.start()
        with SessionLocal() as session:
            configure_schedule(configured_delivery_times(session))
        logger.info("Scheduler started in %s; four daily editions configured", os.getenv("TIMEZONE", "Africa/Blantyre"))
    except Exception:
        logger.exception("Scheduler could not start; API remains available")
    yield
    if scheduler and scheduler.running:
        scheduler.shutdown(wait=False)

app = FastAPI(title="IT & ICT Intelligence Agent", version="1.0.0", description="RSS-powered technology news intelligence and briefing automation", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")

@app.get("/", response_class=HTMLResponse)
def dashboard():
    return FileResponse(APP_DIR / "static" / "index.html")

@app.get("/health")
def health():
    try:
        with SessionLocal() as session:
            session.execute(select(1))
        return {"status": "ok", "database": "connected", "scheduler": bool(scheduler and scheduler.running), "timezone": os.getenv("TIMEZONE", "Africa/Blantyre")}
    except Exception:
        raise HTTPException(503, "Database unavailable")

@app.get("/api/auth")
def auth_check(_: None = Depends(require_admin)):
    return {"authenticated": True}

@app.get("/api/overview")
def overview(_: None = Depends(require_admin), session: Session = Depends(db_session)):
    total = session.scalar(select(func.count(Article.id))) or 0
    sources_total = session.scalar(select(func.count(Source.id))) or 0
    active_sources = session.scalar(select(func.count(Source.id)).where(Source.active.is_(True))) or 0
    sent = session.scalar(select(func.count(Delivery.id)).where(Delivery.status == "sent")) or 0
    failed = session.scalar(select(func.count(Delivery.id)).where(Delivery.status == "failed")) or 0
    by_category = session.execute(select(Article.category, func.count(Article.id)).group_by(Article.category).order_by(func.count(Article.id).desc()).limit(8)).all()
    recent = list(session.scalars(select(Article).order_by(Article.collected_at.desc()).limit(6)))
    recipient = get_or_create_setting(session, "recipient_email", os.getenv("RECIPIENT_EMAIL", "bdarlingtone@gmail.com"))
    times = configured_delivery_times(session)
    return {"total_articles": total, "sources": sources_total, "active_sources": active_sources, "delivered": sent, "failed": failed, "categories": [{"name": c, "count": n} for c, n in by_category], "recent": [article_payload(a) for a in recent], "recipient": recipient, "schedule": [f"{time_value} {edition.replace('-', ' ').title()}" for time_value, edition in zip(sorted(times), ["morning", "midday", "evening", "daily-digest"])], "timezone": os.getenv("TIMEZONE", "Africa/Blantyre"), "next_runs": [{"edition": j.name, "next_run": j.next_run_time.isoformat() if j.next_run_time else None} for j in (scheduler.get_jobs() if scheduler and scheduler.running else [])]}

@app.get("/api/articles")
def articles(_: None = Depends(require_admin), session: Session = Depends(db_session), q: str = Query(default="", max_length=200), category: str = Query(default=""), limit: int = Query(default=80, ge=1, le=200), offset: int = Query(default=0, ge=0)):
    stmt = select(Article)
    if q:
        pattern = f"%{q.strip()}%"
        stmt = stmt.where(or_(Article.title.ilike(pattern), Article.summary.ilike(pattern), Article.publisher.ilike(pattern)))
    if category:
        stmt = stmt.where(Article.category == category)
    stmt = stmt.order_by(Article.published_at.desc().nullslast(), Article.collected_at.desc()).offset(offset).limit(limit)
    return {"items": [article_payload(a) for a in session.scalars(stmt)], "categories": CATEGORIES}

@app.get("/api/sources")
def list_sources(_: None = Depends(require_admin), session: Session = Depends(db_session)):
    rows = session.scalars(select(Source).order_by(Source.name)).all()
    return [{"id": s.id, "name": s.name, "feed_url": s.feed_url, "category_hint": s.category_hint, "active": s.active} for s in rows]

@app.post("/api/sources", status_code=201)
def add_source(payload: SourceInput, _: None = Depends(require_admin), session: Session = Depends(db_session)):
    url = str(payload.feed_url)
    if not safe_url(url):
        raise HTTPException(400, "Only HTTP(S) feed URLs are allowed")
    if session.scalar(select(Source.id).where(Source.feed_url == url)):
        raise HTTPException(409, "This feed is already monitored")
    source = Source(name=payload.name.strip(), feed_url=url, category_hint=payload.category_hint.strip(), active=payload.active)
    session.add(source)
    session.commit()
    return {"id": source.id, "name": source.name, "feed_url": source.feed_url, "category_hint": source.category_hint, "active": source.active}

@app.patch("/api/sources/{source_id}")
def update_source(source_id: int, payload: SourceInput, _: None = Depends(require_admin), session: Session = Depends(db_session)):
    source = session.get(Source, source_id)
    if not source:
        raise HTTPException(404, "Source not found")
    url = str(payload.feed_url)
    if not safe_url(url):
        raise HTTPException(400, "Only public HTTP(S) feed URLs are allowed")
    duplicate = session.scalar(select(Source.id).where(Source.feed_url == url, Source.id != source_id))
    if duplicate:
        raise HTTPException(409, "This feed is already monitored")
    source.name, source.feed_url, source.category_hint, source.active = payload.name.strip(), url, payload.category_hint.strip(), payload.active
    session.commit()
    return {"ok": True}

@app.delete("/api/sources/{source_id}")
def delete_source(source_id: int, _: None = Depends(require_admin), session: Session = Depends(db_session)):
    source = session.get(Source, source_id)
    if not source:
        raise HTTPException(404, "Source not found")
    session.delete(source)
    session.commit()
    return {"ok": True}

@app.post("/api/collect")
def collect(_: None = Depends(require_admin)):
    return collect_news()

@app.get("/api/deliveries")
def deliveries(_: None = Depends(require_admin), session: Session = Depends(db_session)):
    rows = session.scalars(select(Delivery).order_by(Delivery.created_at.desc()).limit(100)).all()
    return [{"id": d.id, "edition": d.edition, "recipient": d.recipient, "status": d.status, "article_count": d.article_count, "error": d.error, "created_at": d.created_at.isoformat()} for d in rows]

@app.post("/api/briefing")
def immediate_briefing(payload: ManualBriefing, _: None = Depends(require_admin)):
    try:
        return deliver_briefing(payload.edition)
    except Exception as exc:
        raise HTTPException(502, f"Briefing delivery failed after retries: {str(exc)[:300]}")

@app.get("/api/settings")
def get_settings(_: None = Depends(require_admin), session: Session = Depends(db_session)):
    recipient = get_or_create_setting(session, "recipient_email", os.getenv("RECIPIENT_EMAIL", "bdarlingtone@gmail.com"))
    times = configured_delivery_times(session)
    return {"recipient_email": recipient, "timezone": os.getenv("TIMEZONE", "Africa/Blantyre"), "delivery_times": times, "ai_configured": bool(os.getenv("OPENAI_API_KEY")), "email_configured": bool((os.getenv("GMAIL_REFRESH_TOKEN") and os.getenv("GMAIL_CLIENT_ID") and os.getenv("GMAIL_CLIENT_SECRET") and os.getenv("SENDER_EMAIL")) or (os.getenv("SMTP_HOST") and os.getenv("SMTP_USER") and os.getenv("SMTP_PASSWORD") and os.getenv("SENDER_EMAIL"))), "model": os.getenv("AI_MODEL", "gpt-4o-mini")}

@app.put("/api/settings")
def update_settings(payload: SettingsInput, _: None = Depends(require_admin), session: Session = Depends(db_session)):
    if "@" not in payload.recipient_email:
        raise HTTPException(422, "Enter a valid recipient email address")
    if len(set(payload.delivery_times)) != 4 or any(not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value) for value in payload.delivery_times):
        raise HTTPException(422, "Provide exactly four unique delivery times in 24-hour HH:MM format")
    try:
        ZoneInfo(payload.timezone)
    except ZoneInfoNotFoundError:
        raise HTTPException(422, "Use a valid IANA timezone, for example Africa/Blantyre")
    # Scheduler timezone is configured via environment and must be changed/redeployed; do not silently claim a live change.
    if payload.timezone != os.getenv("TIMEZONE", "Africa/Blantyre"):
        raise HTTPException(422, "Timezone is deployment configuration. Update TIMEZONE and restart the service to apply it.")
    setting = session.get(Setting, "recipient_email")
    if setting:
        setting.value = payload.recipient_email.strip()
    else:
        session.add(Setting(key="recipient_email", value=payload.recipient_email.strip()))
    schedule_setting = session.get(Setting, "delivery_times")
    schedule_value = ",".join(sorted(payload.delivery_times))
    if schedule_setting:
        schedule_setting.value = schedule_value
    else:
        session.add(Setting(key="delivery_times", value=schedule_value))
    session.commit()
    configure_schedule(payload.delivery_times)
    return {"recipient_email": payload.recipient_email.strip(), "timezone": payload.timezone, "delivery_times": sorted(payload.delivery_times)}

@app.get("/api/tasks")
def tasks(_: None = Depends(require_admin)):
    return [{"id": j.id, "name": j.args[0] if j.args else j.id, "next_run": j.next_run_time.isoformat() if j.next_run_time else None, "trigger": str(j.trigger)} for j in (scheduler.get_jobs() if scheduler and scheduler.running else [])]
