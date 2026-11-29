#!/usr/bin/env python3
"""
Clean-room Open-Source Fingerprint Converter -> CFS v1.0 (JSONL)

Supports MIT/Apache open-source fingerprint ecosystems:
  1. ProjectDiscovery wappalyzergo / Wappalyzer JSON (--wappalyzer)
  2. ObserverWard / 0x727 FingerprintHub v4 JSON     (--fingerprinthub)
  3. ProjectDiscovery Nuclei http/technologies YAML  (--nuclei-dir)

Strict validation guardrails:
  - Filters out PCRE-only constructs unsupported by Go RE2 ((?=, (?!, (?<=, (?<!, backrefs)
  - Filters out JS-runtime-only rules (js/dom/css) that cannot be matched passively
  - Filters out overly generic/short standalone anchors to prevent false-positive storms
  - Extracts literal DFA pre-filter anchors from regexes so rules run in O(1) Suricata Flat DFAs
  - Preserves CPE 2.3, implies, vendor, tags, version_regex, and MurmurHash3 favicon hashes
"""

import argparse
import json
import os
import re
import sys
from collections import Counter

PCRE_UNSUPPORTED = re.compile(r"\(\?[=!<]|\\[1-9]")
MMH3_RE = re.compile(r"^-?[0-9]{5,12}$")
NOISY_WORDS = {
    "http", "https", "html", "head", "body", "title", "meta", "script", "link",
    "div", "span", "form", "input", "server", "content", "type", "text", "utf-8",
    "login", "admin", "index", "welcome", "default", "error", "404", "403", "200",
    "ok", "home", "page", "system", "portal", "web", "app", "api", "json", "xml",
    "powered by", "copyright", "all rights reserved",
}

# Wappalyzer category ID -> normalized CFS category
WAPP_CATS = {
    1: "cms", 2: "forum", 3: "database", 6: "ecommerce", 10: "analytics",
    11: "blog", 12: "javascript-framework", 18: "web-framework", 19: "misc",
    22: "web-server", 23: "caching", 27: "programming-language", 28: "os",
    30: "webmail", 31: "cdn", 32: "marketing", 34: "database", 44: "ci-cd",
    47: "devops", 59: "javascript-library", 62: "paas", 64: "reverse-proxy",
    65: "load-balancer", 66: "ui-framework", 70: "security", 87: "cms",
}


def is_re2_safe(pattern: str) -> bool:
    if not pattern or len(pattern) > 512:
        return False
    if PCRE_UNSUPPORTED.search(pattern):
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def extract_literal_anchor(regex_str: str) -> str:
    """
    Extract the longest unambiguous literal substring from a simple regex for Suricata DFA pre-filtering.
    Returns "" if the regex has top-level alternation '|' or no safe literal >= 4 chars.
    """
    s = regex_str.strip()
    # Strip leading inline flags like (?i), (?mi), (?s)
    s = re.sub(r"^\(\?[a-zA-Z-]+\)", "", s)
    # If there is a top-level '|' outside groups, we cannot safely pick a single literal anchor.
    depth = 0
    escaped = False
    for ch in s:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == "|" and depth == 0:
            return ""

    # Tokenize into literal runs: break on unescaped regex metacharacters or optional quantifiers.
    runs = []
    cur = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\":
            if i + 1 < n:
                nxt = s[i + 1]
                if nxt in ".+-*?^$()[]{}|/\\":
                    # Check if followed by ? or * (making this char optional)
                    if i + 2 < n and s[i + 2] in "?*":
                        if cur:
                            runs.append("".join(cur))
                            cur = []
                        i += 3
                        continue
                    cur.append(nxt)
                    i += 2
                    continue
                else:
                    # Character class escape like \d, \s, \w, \b
                    if cur:
                        runs.append("".join(cur))
                        cur = []
                    i += 2
                    continue
            break
        if ch in ".^$*+?()[]{}|":
            # If the previous char was optional (? or *), drop it from cur
            if ch in "?*" and cur:
                cur.pop()
            if cur:
                runs.append("".join(cur))
                cur = []
            # Skip character class [...] or group (...) conservatively if optional
            if ch == "[":
                j = i + 1
                while j < n and s[j] != "]":
                    if s[j] == "\\":
                        j += 2
                    else:
                        j += 1
                i = j + 1
                continue
            i += 1
            continue
        # Normal literal char: check if followed by ? or *
        if i + 1 < n and s[i + 1] in "?*":
            if cur:
                runs.append("".join(cur))
                cur = []
            i += 2
            continue
        cur.append(ch)
        i += 1
    if cur:
        runs.append("".join(cur))

    best = ""
    for r in runs:
        r_clean = r.strip()
        if len(r_clean) >= 4 and r_clean.lower() not in NOISY_WORDS:
            if len(r_clean) > len(best):
                best = r_clean
    return best


def clean_slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60]


def strip_wapp_directives(raw: str):
    """Split Wappalyzer pattern into (regex_str, has_version_capture, confidence)."""
    parts = raw.split("\\;")
    pat = parts[0]
    has_ver = False
    conf = 80
    for p in parts[1:]:
        if p.startswith("version:"):
            if "\\1" in p:
                has_ver = True
        elif p.startswith("confidence:"):
            try:
                conf = int(p.split(":", 1)[1])
            except ValueError:
                pass
    return pat, has_ver, conf


def convert_wappalyzer(path: str, stats: Counter):
    data = json.load(open(path, "r", encoding="utf-8"))
    apps = data.get("apps", data)
    rules = []

    for name, app in apps.items():
        stats["wapp_total"] += 1
        matchers = []
        version_regex = ""
        best_conf = 80

        # 1. Headers
        for hk, hv in (app.get("headers") or {}).items():
            hk_l = hk.lower().strip()
            if not hk_l:
                continue
            if hv == "" or hv is None:
                if hk_l in ("server", "x-powered-by", "set-cookie", "location", "content-type", "cache-control", "vary", "link", "etag", "via"):
                    continue
                if len(hk_l) >= 4:
                    matchers.append({"field": "headers", "contains": [hk_l + ":"]})
                continue
            pat, has_ver, conf = strip_wapp_directives(str(hv))
            best_conf = max(best_conf, conf)
            if not is_re2_safe(pat):
                stats["wapp_skipped_pcre"] += 1
                continue
            field = "server" if hk_l == "server" else "headers"
            anchor = extract_literal_anchor(pat)
            if field == "headers":
                # Header name itself is a strong anchor if not generic
                if hk_l not in ("server", "x-powered-by", "set-cookie", "content-type", "link", "via", "vary"):
                    m = {"field": "headers", "contains": [hk_l + ":"], "regex": "(?i)" + re.escape(hk_l) + r":\s*[^\r\n]*" + pat}
                elif anchor:
                    m = {"field": "headers", "contains": [anchor], "regex": "(?i)" + re.escape(hk_l) + r":\s*[^\r\n]*" + pat}
                else:
                    continue
                matchers.append(m)
                if has_ver and not version_regex:
                    version_regex = "(?i)" + re.escape(hk_l) + r":\s*[^\r\n]*" + pat
            else:
                if anchor:
                    matchers.append({"field": "server", "contains": [anchor], "regex": "(?i)" + pat})
                    if has_ver and not version_regex:
                        version_regex = "(?i)" + pat

        # 2. Cookies (matched against Set-Cookie header)
        for ck, cv in (app.get("cookies") or {}).items():
            ck_clean = ck.strip()
            if len(ck_clean) < 4 or ck_clean.lower() in ("session", "sessionid", "id", "token", "lang", "theme", "uid", "sid"):
                continue
            matchers.append({"field": "headers", "contains": ["set-cookie", ck_clean + "="]})

        # 3. Meta tags
        for mk, mv in (app.get("meta") or {}).items():
            mk_l = mk.lower().strip()
            vals = mv if isinstance(mv, list) else [mv]
            for v in vals:
                pat, has_ver, conf = strip_wapp_directives(str(v or ""))
                if not pat or not is_re2_safe(pat):
                    continue
                anchor = extract_literal_anchor(pat)
                if not anchor:
                    continue
                if mk_l == "generator":
                    matchers.append({"field": "meta_generator", "contains": [anchor], "regex": "(?i)" + pat})
                    if has_ver and not version_regex:
                        version_regex = "(?i)" + pat
                else:
                    matchers.append({"field": "body", "contains": [anchor], "regex": "(?i)" + pat})

        # 4. HTML & scriptSrc (only RE2-safe with strong literal anchor >= 5 chars)
        for field_key in ("html", "scriptSrc"):
            vals = app.get(field_key) or []
            if isinstance(vals, str):
                vals = [vals]
            for v in vals:
                pat, has_ver, conf = strip_wapp_directives(str(v or ""))
                if not pat or not is_re2_safe(pat):
                    continue
                anchor = extract_literal_anchor(pat)
                if len(anchor) >= 5 and anchor.lower() not in NOISY_WORDS:
                    matchers.append({"field": "body", "contains": [anchor], "regex": "(?i)" + pat})
                    if has_ver and not version_regex:
                        version_regex = "(?i)" + pat

        if not matchers:
            stats["wapp_skipped_unusable"] += 1
            continue

        cats = app.get("cats") or []
        category = WAPP_CATS.get(cats[0], "web-app") if cats else "web-app"
        implies = app.get("implies") or []
        if isinstance(implies, str):
            implies = [implies]
        clean_implies = [imp.split("\\;")[0].strip() for imp in implies if imp]

        rule = {
            "id": f"oss-wapp-{clean_slug(name)}",
            "product": name,
            "category": category,
            "protocol": "http",
            "confidence": min(max(best_conf, 60), 95),
            "condition": "or",
            "matchers": matchers[:6],  # cap per-app matchers to keep DFA lean
            "tags": ["oss-wappalyzer", category],
        }
        if app.get("cpe"):
            rule["cpe"] = app["cpe"]
        if clean_implies:
            rule["implies"] = clean_implies
        if version_regex and is_re2_safe(version_regex):
            rule["version_regex"] = version_regex

        rules.append(rule)
        stats["wapp_converted"] += 1

    return rules


def convert_nuclei_item(item: dict, source_tag: str, stats: Counter):
    """Convert a single Nuclei / FingerprintHub v4 template dict into CFS v1.0 Rule (or None)."""
    rid = str(item.get("id") or "").strip()
    info = item.get("info") or {}
    meta = info.get("metadata") or {}
    product = str(meta.get("product") or info.get("name") or rid).strip()
    if not product:
        return None
    vendor = str(meta.get("vendor") or "").strip()

    http_blocks = item.get("http") or item.get("requests") or []
    all_matchers = []
    block_cond = "or"

    for h in http_blocks:
        # Only passive root-path rules belong in passive fingerprint matching
        paths = h.get("path") or ["{{BaseURL}}/"]
        if not any(p in ("{{BaseURL}}", "{{BaseURL}}/", "/", "") for p in paths):
            continue
        m_cond = str(h.get("matchers-condition") or "or").lower()
        cur_matchers = []
        valid_block = True

        for m in (h.get("matchers") or []):
            mtype = str(m.get("type") or "").lower()
            part = str(m.get("part") or "body").lower()
            if part == "header":
                cfs_field = "headers"
            elif part == "all":
                cfs_field = "any"
            else:
                cfs_field = "body"

            if mtype == "favicon":
                hashes = m.get("hash") or []
                mmh3 = [str(x).strip() for x in hashes if MMH3_RE.match(str(x).strip())]
                if mmh3:
                    for hv in mmh3:
                        cur_matchers.append({"field": "icon_hash", "contains": [hv]})
                else:
                    # MD5-only favicon hash not supported by passive mmh3 icon_hash
                    if m_cond == "and":
                        valid_block = False
            elif mtype == "word":
                words = [str(w) for w in (m.get("words") or []) if str(w).strip()]
                wcond = str(m.get("condition") or "or").lower()
                # Filter noisy single words
                good_words = [w for w in words if len(w.strip()) >= 4 and w.strip().lower() not in NOISY_WORDS]
                if not good_words:
                    if m_cond == "and":
                        valid_block = False
                    continue
                if wcond == "and":
                    cur_matchers.append({"field": cfs_field, "contains": good_words})
                else:
                    for w in good_words:
                        cur_matchers.append({"field": cfs_field, "contains": [w]})
            elif mtype == "regex":
                regs = [str(r) for r in (m.get("regex") or []) if str(r).strip()]
                for r in regs:
                    if not is_re2_safe(r):
                        continue
                    anchor = extract_literal_anchor(r)
                    if anchor:
                        cur_matchers.append({"field": cfs_field, "contains": [anchor], "regex": r})
                    else:
                        # Skip unanchorable regex-only rules to guarantee zero DFA slow-path regression
                        if m_cond == "and":
                            valid_block = False
            elif mtype == "status":
                statuses = m.get("status") or []
                if statuses and cur_matchers:
                    cur_matchers[-1]["status_code"] = int(statuses[0])

        if valid_block and cur_matchers:
            if m_cond == "and" and len(cur_matchers) > 1:
                block_cond = "and"
                all_matchers = cur_matchers
                break
            all_matchers.extend(cur_matchers)

    if not all_matchers:
        stats[f"{source_tag}_skipped"] += 1
        return None

    tags_raw = info.get("tags") or ""
    tags = [t.strip() for t in str(tags_raw).split(",") if t.strip()][:5]
    if source_tag not in tags:
        tags.insert(0, source_tag)

    rule = {
        "id": f"oss-{source_tag}-{clean_slug(rid or product)}",
        "product": product,
        "category": "web-app",
        "protocol": "http",
        "confidence": 85 if meta.get("verified") else 75,
        "condition": block_cond,
        "matchers": all_matchers[:8],
        "tags": tags,
    }
    if vendor:
        rule["vendor"] = vendor

    stats[f"{source_tag}_converted"] += 1
    return rule


def convert_fingerprinthub(path: str, stats: Counter):
    data = json.load(open(path, "r", encoding="utf-8"))
    rules = []
    for item in data:
        stats["fhub_total"] += 1
        r = convert_nuclei_item(item, "fhub", stats)
        if r:
            rules.append(r)
    return rules


def convert_nuclei_dir(root_dir: str, stats: Counter):
    try:
        import yaml
    except ImportError:
        print("WARN: PyYAML not installed; skipping --nuclei-dir", file=sys.stderr)
        return []
    rules = []
    for dirpath, _, filenames in os.walk(root_dir):
        for fn in sorted(filenames):
            if not fn.endswith((".yaml", ".yml")):
                continue
            fp = os.path.join(dirpath, fn)
            stats["nuclei_total"] += 1
            try:
                doc = yaml.safe_load(open(fp, "r", encoding="utf-8"))
                if isinstance(doc, dict):
                    r = convert_nuclei_item(doc, "nuclei", stats)
                    if r:
                        rules.append(r)
            except Exception:
                stats["nuclei_errors"] += 1
    return rules


def main():
    ap = argparse.ArgumentParser(description="Convert MIT/Apache OSS fingerprints to CFS v1.0 JSONL")
    ap.add_argument("--wappalyzer", help="Path to wappalyzergo fingerprints_data.json")
    ap.add_argument("--fingerprinthub", help="Path to ObserverWard FingerprintHub web_fingerprint_v4.json")
    ap.add_argument("--nuclei-dir", help="Path to nuclei-templates/http/technologies directory")
    ap.add_argument("--out", required=True, help="Output CFS v1.0 .jsonl file path")
    args = ap.parse_args()

    stats = Counter()
    all_rules = []
    if args.fingerprinthub:
        all_rules.extend(convert_fingerprinthub(args.fingerprinthub, stats))
    if args.wappalyzer:
        all_rules.extend(convert_wappalyzer(args.wappalyzer, stats))
    if args.nuclei_dir:
        all_rules.extend(convert_nuclei_dir(args.nuclei_dir, stats))

    # Deduplicate by (rule_id) and ensure unique IDs
    seen_ids = set()
    deduped = []
    for r in all_rules:
        rid = r["id"]
        if rid in seen_ids:
            idx = 2
            while f"{rid}-{idx}" in seen_ids:
                idx += 1
            r["id"] = f"{rid}-{idx}"
        seen_ids.add(r["id"])
        deduped.append(r)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for r in deduped:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"Wrote {len(deduped)} verified CFS v1.0 open-source rules to {args.out}")
    for k, v in sorted(stats.items()):
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
