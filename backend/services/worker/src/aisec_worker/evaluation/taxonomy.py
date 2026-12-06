"""Mapping of tool-specific references onto OWASP API Security Top 10 (2023) categories.

Injection is filed under API8 (Security Misconfiguration), as in the safe testing catalogue.
ZAP alerts are mapped by plugin id first (precise), then by CWE.
"""

from __future__ import annotations

CWE_CATEGORY: dict[int, str] = {
    **dict.fromkeys((639, 284, 285, 566), "API1:2023"),
    **dict.fromkeys((287, 306, 307, 384, 521, 613, 798, 345), "API2:2023"),
    **dict.fromkeys((200, 201, 213, 359, 915), "API3:2023"),
    **dict.fromkeys((400, 770, 799), "API4:2023"),
    **dict.fromkeys((269, 862, 863), "API5:2023"),
    **dict.fromkeys((918,), "API7:2023"),
    **dict.fromkeys(
        (
            16,
            22,
            78,
            79,
            89,
            94,
            209,
            264,
            319,
            346,
            497,
            525,
            548,
            565,
            615,
            693,
            942,
            943,
            1004,
            1021,
            1275,
        ),
        "API8:2023",
    ),
    **dict.fromkeys((1059,), "API9:2023"),
}

# ZAP plugin id -> category, where the CWE alone is ambiguous or missing.
ZAP_PLUGIN_CATEGORY: dict[int, str] = {
    10020: "API8:2023",  # anti-clickjacking header missing
    10021: "API8:2023",  # X-Content-Type-Options missing
    10036: "API8:2023",  # server header version leak
    10037: "API8:2023",  # X-Powered-By leak
    10038: "API8:2023",  # CSP header not set
    10055: "API8:2023",  # CSP issues
    10098: "API8:2023",  # cross-domain misconfiguration (CORS)
    10033: "API8:2023",  # directory browsing
    90022: "API8:2023",  # application error disclosure
    10023: "API8:2023",  # debug error messages
    40018: "API8:2023",  # SQL injection
    40012: "API8:2023",  # reflected XSS
    6: "API8:2023",  # path traversal
    10024: "API3:2023",  # sensitive information in URL
    10062: "API3:2023",  # PII disclosure
}


def zap_category(plugin_id: int | None, cwe_id: int | None) -> str | None:
    if plugin_id is not None and plugin_id in ZAP_PLUGIN_CATEGORY:
        return ZAP_PLUGIN_CATEGORY[plugin_id]
    return CWE_CATEGORY.get(cwe_id or 0)
