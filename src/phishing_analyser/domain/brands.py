"""Reference data: brands commonly impersonated, shorteners, risky TLDs.

This is a small hand-maintained list for a portfolio tool, not a threat
intelligence feed. It is deliberately explicit so every finding can be
explained to an analyst.
"""

# brand keyword -> legitimate registrable domains
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.com.au"),
    "microsoft": ("microsoft.com", "outlook.com", "office.com", "live.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.com.au"),
    "netflix": ("netflix.com",),
    "commbank": ("commbank.com.au",),
    "westpac": ("westpac.com.au",),
    "anz": ("anz.com.au", "anz.com"),
    "nab": ("nab.com.au",),
    "auspost": ("auspost.com.au",),
    "australiapost": ("auspost.com.au",),
    "mygov": ("mygov.au",),
    "ato": ("ato.gov.au",),
    "google": ("google.com", "google.com.au", "gmail.com"),
    "facebook": ("facebook.com", "meta.com"),
    "linkedin": ("linkedin.com",),
    "dhl": ("dhl.com", "dhl.com.au"),
    "fedex": ("fedex.com",),
    "telstra": ("telstra.com.au", "telstra.com"),
    "optus": ("optus.com.au",),
    "office365": ("office.com", "microsoft.com"),
    "sharepoint": ("sharepoint.com", "microsoft.com"),
    "docusign": ("docusign.com", "docusign.net"),
    "dropbox": ("dropbox.com",),
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
}

# TLDs that show up disproportionately in bulk-registered phishing kits.
# Presence alone is weak evidence, so it carries a low weight.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "link", "live", "online", "site",
    "fun", "icu", "buzz", "work", "support", "today", "info", "rest",
    "quest", "sbs", "cfd", "bond", "cyou",
}

EXECUTABLE_EXTENSIONS = {
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "jar",
    "msi", "com", "pif", "hta", "lnk", "reg", "cpl", "dll", "sh",
}
MACRO_EXTENSIONS = {"docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlam"}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "tar", "gz", "iso", "img", "cab"}
DOCUMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv",
    "png", "jpg", "jpeg", "gif",
}
