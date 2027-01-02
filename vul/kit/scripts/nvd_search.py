#!/usr/bin/env python3
"""NVD / CVE.org keyword expansion search helper for the vul kit.

职责：给定一个种子 CVE，先用 NVD API 2.0 cveId 详情查种子 CPE/product（失败/无记录时
用 CVE.org 公开的 cveawg 详情回退），再并行检索 NVD 网页、NVD API keywordSearch 与
CVE.org restapiv1/search，按 CVE ID 合并两源记录（NVD 字段优先，CVE.org 补齐缺失字段
与 NVD 尚无的新记录）；筛选「同产品 + 版本匹配优先 + 仅 AV:N」候选，排除种子与项目已有
ID，取前 ``expand.max_candidates`` 条。种子无记录/无 CPE 时回退应用关键词检索（候选按
关键词 token 匹配并标 degraded）；本脚本不做任何复现动作、不写交付物之外的文件。

人类模式末行哨兵：
  NVD_SEARCH: OK found=<n> selected=<m> channel=<web|api|cveorg|web+cveorg|api+cveorg> keyword=<k>[ degraded=1]
  NVD_SEARCH: EMPTY keyword=<k>
  NVD_SEARCH: SKIPPED disabled
  NVD_SEARCH: FAIL <reason>
退出码：0 OK/EMPTY/SKIPPED；1 FAIL；2 用法/配置错误；3 环境缺依赖。

--json 输出纯 JSON（含 sentinel 字段）；运行时失败也输出 JSON 并返回 1。

离线测试环境变量（只在测试中设置）：
  VUL_NVD_OFFLINE=1                 禁止真实网络
  VUL_NVD_FIXTURE_HTML=<path|->     网页搜索 fixture（- 表示模拟失败）
  VUL_NVD_FIXTURE_API_DETAIL=<path|->  NVD API cveId 详情 fixture
  VUL_NVD_FIXTURE_API_SEARCH=<path|->  NVD API keywordSearch fixture
  VUL_CVEORG_FIXTURE_SEARCH=<path|-> CVE.org restapiv1/search response fixture
  VUL_CVEORG_FIXTURE_DETAIL=<path|-> CVE Services record detail fixture

缓存（仅真实网络；离线 fixture 永远绕过缓存）：
  VUL_NVD_CACHE_DIR=<dir>           覆盖缓存目录（默认 $XDG_CACHE_HOME/vul-nvd-cache）
  VUL_NVD_CACHE_TTL=<秒>            缓存 TTL（默认 86400；0 禁用）
  VUL_NVD_CACHE_DISABLE=1           禁用缓存
  VUL_CVEORG_CACHE_TTL=<秒>         CVE.org 搜索 POST 缓存 TTL（默认 300；0 禁用）

安全边界：
  - 仅允许 https 访问 nvd.nist.gov / services.nvd.nist.gov / www.cve.org /
    cveawg.mitre.org（含重定向目标）
  - 固定超时、响应大小上限，Accept-Encoding: identity，不重试、不跟随外部链接
  - NVD_API_KEY 仅从环境变量读取，绝不写入输出/日志/缓存
  - 外部响应内容仅当作数据处理，不解释执行

模块划分：nvd_http（网络/缓存接入）、nvd_parse（解析/版本）、nvd_policy（筛选）、
nvd_output（JSON/人类/Markdown）、nvd_cache（持久缓存）、cveorg_search（CVE.org
检索与 CVE JSON 5.x 适配）；本文件保留入口并 re-export 既有公共符号，保证旧调用方
`import nvd_search` 兼容。
"""

import argparse
import datetime
import json
import os
import re
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import cveorg_search  # noqa: E402
import nvd_cache  # noqa: E402,F401
import vul_config  # noqa: E402
from nvd_http import (  # noqa: E402,F401
    ALLOWED_HOSTS,
    API_BASE,
    FIXTURE_ENV,
    MAX_API_BYTES,
    MAX_API_PAGES_NO_KEY,
    MAX_API_PAGES_WITH_KEY,
    MAX_HTML_BYTES,
    SEARCH_RESULTS_PER_PAGE,
    FetchError,
    _SafeRedirectHandler,
    _one_line,
    _read_local,
    check_url,
    fetch_text,
    http_get,
)
from nvd_parse import (  # noqa: E402,F401
    AV_MAP,
    CVE_ID_RE,
    CVE_LINK_RE,
    SEED_RE,
    _clean_cpe_token,
    _extract_cpes,
    _pick_cvss,
    _vtoks,
    _walk_cpe_matches,
    api_detail_url,
    api_search_url,
    cpe_version_status,
    extract_record,
    norm_product,
    norm_vendor,
    norm_version,
    parse_api_response,
    parse_cpe,
    parse_web_ids,
    ver_cmp,
)
from nvd_policy import (  # noqa: E402,F401
    PLACEHOLDER_MARKS,
    _add_ids_from_text,
    _looks_placeholder,
    cpe_matches_keyword,
    description_matches_keyword,
    evaluate_candidates,
    keyword_tokens,
    scan_project,
)
from nvd_output import (  # noqa: E402,F401
    EXIT_ENV,
    EXIT_FAIL,
    EXIT_OK,
    EXIT_USAGE,
    REPRO_SECTION_HEADER,
    _md_cell,
    _md_inline,
    _sentinel_for,
    emit,
    write_candidate_doc,
)

PLACEHOLDER_RE = re.compile(r"\{keyword\}|<keyword>", re.I)


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _base_result(seed):
    return {
        "seed": seed,
        "keyword": "",
        "keyword_source": "",
        "query_url": "",
        "cveorg_query_url": "",
        "fetched_at": "",
        "channel": "",
        "degraded": "",
        "sources": [],
        "source_errors": {},
        "total_found": 0,
        "selected": [],
        "candidates": [],
        "warnings": [],
        "status": "FAIL",
        "error": "",
    }


def _is_within(base, target):
    try:
        return os.path.commonpath([base, target]) == base
    except ValueError:
        return False


def _validate_outputs(args, seed):
    project = os.path.abspath(args.project)
    if args.write_doc:
        expected = f"{seed}-nvd-candidates.md"
        if os.path.basename(args.write_doc) != expected:
            return (
                f"--write-doc 必须是 docs/{expected}（文件名需含种子 ID {seed}）: "
                f"{args.write_doc}"
            )
        docs_dir = os.path.realpath(os.path.join(project, "docs"))
        target = os.path.realpath(os.path.abspath(args.write_doc))
        if not _is_within(docs_dir, target) or target == docs_dir:
            return f"--write-doc 必须位于项目 docs/ 目录: {args.write_doc}"
    if args.out:
        work_dir = os.path.realpath(os.path.join(project, "work"))
        target = os.path.realpath(os.path.abspath(args.out))
        if not _is_within(work_dir, target) or target == work_dir:
            return f"--out 必须位于项目 work/ 目录: {args.out}"
    return ""


def _emit_usage_error(args, seed, msg, code=EXIT_USAGE):
    res = _base_result(seed)
    res["error"] = msg
    sentinel = _sentinel_for(res)
    res["sentinel"] = sentinel
    if getattr(args, "json", False):
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.stderr.write(f"✗ {_one_line(msg)}\n")
    else:
        sys.stderr.write(f"✗ {_one_line(msg)}\n")
        print(sentinel)
    return code


def fetch_api_search(keyword, timeout, warnings):
    records = {}
    total = None
    start = 0
    max_pages = (
        MAX_API_PAGES_WITH_KEY
        if os.environ.get("NVD_API_KEY", "").strip()
        else MAX_API_PAGES_NO_KEY
    )
    for _page in range(max_pages):
        txt = fetch_text(
            "api-search",
            api_search_url(keyword, start),
            timeout,
            MAX_API_BYTES,
            "application/json",
        )
        obj = json.loads(txt)
        recs = parse_api_response(obj)
        records.update(recs)
        tr = obj.get("totalResults") if isinstance(obj, dict) else None
        try:
            total = int(tr) if tr is not None else None
        except (TypeError, ValueError):
            total = None
        if not recs:
            break
        start += SEARCH_RESULTS_PER_PAGE
        if total is None or start >= total:
            break
    else:
        if total is not None and len(records) < total:
            warnings.append(
                f"NVD API keywordSearch 结果超过分页上限（已取 {len(records)}/{total}）"
            )
    return records, total


def _merge_records(nvd_rec, cve_rec):
    """Prefer NVD fields, filling only missing values from a CVE.org record."""
    merged = dict(nvd_rec)
    for key in ("published", "vuln_status", "description", "url"):
        if not merged.get(key) and cve_rec.get(key):
            merged[key] = cve_rec[key]
    nvd_cvss = merged.get("cvss")
    cve_cvss = cve_rec.get("cvss")
    if not nvd_cvss and cve_cvss:
        merged["cvss"] = dict(cve_cvss)
    elif isinstance(nvd_cvss, dict) and isinstance(cve_cvss, dict):
        cv = dict(nvd_cvss)
        for key in ("score", "vector", "av", "severity", "metric"):
            if cv.get(key) in (None, "") and cve_cvss.get(key) not in (None, ""):
                cv[key] = cve_cvss[key]
        merged["cvss"] = cv
    if not merged.get("cpes") and cve_rec.get("cpes"):
        merged["cpes"] = cve_rec["cpes"]
    return merged


def _seed_products_from(record):
    products = set()
    product_list = []
    for match in (record or {}).get("cpes", []) or []:
        if not isinstance(match, dict):
            continue
        pair = (norm_vendor(match.get("vendor")), norm_product(match.get("product")))
        if pair[1] and pair not in products:
            products.add(pair)
            product_list.append(pair)
    return products, product_list


def load_exclude_ids(path="", inline=""):
    """Load extra excluded CVE IDs from a newline file and/or inline list.

    Missing/unreadable file is an error (fail closed) so a nightly worker never
    silently loses historical dedupe. Invalid tokens are ignored for the file
    form; inline tokens are upper-cased as given.
    """
    out = set()
    for tok in re.split(r"[\s,]+", str(inline or "").strip()):
        if tok:
            out.add(tok.upper())
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                found = re.findall(
                    r"(?:CVE-\d{4}-\d{4,}|GHSA-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}|"
                    r"VULN-[A-Za-z0-9_-]+)", line, re.IGNORECASE)
                if found:
                    out.update(x.upper() for x in found)
                elif re.fullmatch(r"[A-Za-z0-9._-]+", line):
                    out.add(line.upper())
    return out


def run_search(args, cfg):
    exp = cfg.get("expand", {})
    seed = args.seed.strip().upper()
    same_product_only = bool(exp.get("same_product_only", True))
    base = _base_result(seed)

    if not exp.get("enabled", True):
        base["status"] = "SKIPPED"
        base["reason"] = "disabled"
        return base, EXIT_OK

    project = os.path.abspath(args.project)
    if not os.path.isdir(project):
        base["error"] = f"项目目录不存在: {project}"
        return base, EXIT_USAGE

    existing_ids, manifest_software, manifest_version, warnings, discovered_ids = scan_project(project)
    try:
        extra_excludes = load_exclude_ids(getattr(args, "exclude_ids_file", ""),
                                          getattr(args, "exclude_ids", ""))
    except OSError as e:
        base["error"] = f"排除列表不可读: {e}"
        return base, EXIT_USAGE
    existing_ids.update(extra_excludes)
    base["exclude_ids_file"] = getattr(args, "exclude_ids_file", "") or None
    base["excluded_extra_count"] = len(extra_excludes)
    base["warnings"].extend(warnings)
    warnings = base["warnings"]
    if seed in discovered_ids and not getattr(args, "allow_recursive", False):
        base["status"] = "SKIPPED"
        base["reason"] = "recursive-seed"
        return base, EXIT_OK

    timeout = int(exp.get("timeout_secs", 30))
    cveorg_enabled = bool(exp.get("cveorg_enabled", True))
    cveorg_search_url = str(
        exp.get("cveorg_search_url") or cveorg_search.CVEORG_SEARCH_URL
    ).strip()
    if cveorg_enabled:
        try:
            check_url(cveorg_search_url)
        except FetchError as e:
            warnings.append(f"CVE.org 搜索 URL 非法，已跳过 CVE.org: {e}")
            base["source_errors"]["cveorg-config"] = str(e)
            cveorg_enabled = False

    keyword = _one_line(args.keyword or "").strip()
    ksource = "arg" if keyword else ""
    if not keyword and exp.get("keyword"):
        keyword = _one_line(str(exp["keyword"])).strip()
        ksource = "config" if keyword else ""

    # Step 1: seed detail via NVD API 2.0, falling back to CVE Services
    # (cveawg) when NVD has no record or is unavailable.
    seed_record = None
    seed_err = None
    try:
        txt = fetch_text(
            "api-detail",
            api_detail_url(seed),
            timeout,
            MAX_API_BYTES,
            "application/json",
        )
        obj = json.loads(txt)
        recs = parse_api_response(obj)
        seed_record = recs.get(seed)
    except Exception as e:
        seed_err = str(e)
        warnings.append(f"种子详情获取失败: {seed_err}")

    if seed_record is None and seed_err is None:
        warnings.append("NVD 无该种子记录")
    if seed_record is None and cveorg_enabled:
        try:
            cveorg_seed = cveorg_search.fetch_record(seed, timeout)
        except Exception as e:
            warnings.append(f"CVE.org 种子详情获取失败: {e}")
        else:
            if cveorg_seed:
                seed_record = cveorg_seed
                warnings.append("使用 CVE.org 种子详情回退")

    seed_products, seed_product_list = _seed_products_from(seed_record)
    # NVD can publish a record before its CPE analysis is complete. If the
    # NVD seed record exists but has no usable CPE, let CVE.org supply the
    # missing CPEs (NVD fields still win for everything else).
    if (seed_record is not None and not seed_products and cveorg_enabled
            and seed_record.get("source") != "cveorg"):
        try:
            cveorg_seed = cveorg_search.fetch_record(seed, timeout)
        except Exception as e:
            warnings.append(f"CVE.org 种子详情补全失败: {e}")
        else:
            if cveorg_seed:
                cveorg_products, _ = _seed_products_from(cveorg_seed)
                if cveorg_products:
                    merged_seed = _merge_records(seed_record, cveorg_seed)
                    if seed_record.get("cpes"):
                        # _merge_records only fills an empty cpes field; the
                        # NVD field may be non-empty yet unusable (no product).
                        merged_seed["cpes"] = cveorg_seed["cpes"]
                    seed_record = merged_seed
                    seed_products, seed_product_list = _seed_products_from(
                        cveorg_seed)
                    warnings.append("使用 CVE.org 种子详情补全 CPE")
    if seed_record is not None and not seed_products:
        if seed_record.get("source") == "cveorg":
            warnings.append("CVE.org 该种子记录无可用 CPE")
        else:
            warnings.append("NVD 该种子记录无可用 CPE")

    if not keyword and seed_product_list:
        keyword = seed_product_list[0][1]
        ksource = "cpe"
    if not keyword and manifest_software:
        keyword = _one_line(manifest_software).strip()
        ksource = "manifest"
    if not keyword:
        if same_product_only and not seed_products and seed_err is None:
            base["status"] = "SKIPPED"
            base["reason"] = "no-seed-cpe"
            return base, EXIT_OK
        msg = "无法确定关键词"
        if seed_err:
            msg += f"（种子 CPE 获取失败: {seed_err}）"
        elif seed_record is None:
            msg += "（NVD/CVE.org 无该种子记录）"
        else:
            msg += "（种子无 CPE product 且 MANIFEST.software 为空；请设置 expand.keyword 或 --keyword）"
        base["error"] = msg
        return base, EXIT_FAIL

    # Step 2: search by application keyword. When the seed has no usable CPE,
    # keep going via the keyword (explicit/config/MANIFEST.software) instead of
    # silently skipping; same_product_only degrades to keyword-token matching
    # and is surfaced via warnings + degraded=seed-cpe-unavailable.
    if same_product_only and not seed_products:
        warnings.append(
            "种子无可用 CPE；回退按应用关键词检索"
            f"（过滤降级为关键词匹配，来源: {ksource}）"
        )
    kw_tokens = keyword_tokens(keyword)
    if same_product_only and not seed_products and not kw_tokens:
        warnings.append("应用关键词无法归一为匹配 token；候选将按 no-seed-cpe 跳过")

    base["keyword"] = keyword
    base["keyword_source"] = ksource
    if cveorg_enabled:
        # Human-facing search page; the POST API endpoint is config-controlled.
        base["cveorg_query_url"] = (
            "https://www.cve.org/CVERecord/SearchResults?query="
            + urllib.parse.quote_plus(keyword)
        )

    qurl_tmpl = str(exp.get("query_url", "") or "")
    if not PLACEHOLDER_RE.search(qurl_tmpl):
        base["error"] = "expand.query_url 缺少占位符 {keyword}（或 <keyword>）"
        return base, EXIT_USAGE
    resolved_url = PLACEHOLDER_RE.sub(
        lambda _m: urllib.parse.quote_plus(keyword), qurl_tmpl
    )
    base["query_url"] = resolved_url
    base["fetched_at"] = now_utc()

    try:
        check_url(resolved_url)
    except FetchError as e:
        base["error"] = f"query_url 非法: {e}"
        return base, EXIT_FAIL

    # Search NVD web, NVD API, and CVE.org concurrently; each failure is
    # isolated so one dead/empty source does not block the others.
    def _web_task():
        try:
            html = fetch_text(
                "html", resolved_url, timeout, MAX_HTML_BYTES,
                "text/html,application/xhtml+xml",
            )
            ids = parse_web_ids(html)
            if not ids:
                return [], "网页未解析出 CVE 链接", []
            return ids, None, []
        except Exception as e:
            return [], str(e), []

    def _api_task():
        local = []
        try:
            recs, _total = fetch_api_search(keyword, timeout, local)
            return recs, None, local
        except Exception as e:
            return None, str(e), local

    def _cveorg_task():
        local = []
        try:
            recs, _total = cveorg_search.search_records(
                keyword, timeout, local, search_url=cveorg_search_url
            )
            return recs, None, local
        except Exception as e:
            return None, str(e), local

    with ThreadPoolExecutor(max_workers=3 if cveorg_enabled else 2) as pool:
        fut_web = pool.submit(_web_task)
        fut_api = pool.submit(_api_task)
        fut_cve = pool.submit(_cveorg_task) if cveorg_enabled else None
        web_ids, web_err, local = fut_web.result()
        warnings.extend(local)
        api_records, api_err, local = fut_api.result()
        warnings.extend(local)
        if fut_cve is not None:
            cveorg_records, cveorg_err, local = fut_cve.result()
            warnings.extend(local)
        else:
            cveorg_records, cveorg_err = None, None

    if web_err:
        base["source_errors"]["nvd-web"] = web_err
    if api_err:
        base["source_errors"]["nvd-api"] = api_err
    if cveorg_err:
        base["source_errors"]["cveorg"] = cveorg_err
        warnings.append(f"CVE.org 检索失败: {cveorg_err}")

    merged_records = {}
    if api_records:
        merged_records.update(api_records)
    if cveorg_records:
        for cid, rec in cveorg_records.items():
            if cid in merged_records:
                merged_records[cid] = _merge_records(merged_records[cid], rec)
            else:
                merged_records[cid] = rec

    api_ids = list(api_records.keys()) if api_records else []
    cveorg_ids = list(cveorg_records.keys()) if cveorg_records else []
    if web_ids:
        base["sources"].append("nvd-web")
    if api_ids:
        base["sources"].append("nvd-api")
    if cveorg_ids:
        base["sources"].append("cveorg")

    degraded = ""
    channel = ""
    order_ids = []
    if web_ids:
        channel = "web"
        order_ids = list(web_ids)
        seen = set(order_ids)
        order_ids.extend(cid for cid in api_ids if cid not in seen)
        seen = set(order_ids)
        order_ids.extend(cid for cid in cveorg_ids if cid not in seen)
        if api_records is None:
            if cveorg_records:
                warnings.append("NVD API 候选补强失败，使用 CVE.org 记录补强")
            else:
                degraded = f"api-enrichment-failed: {api_err}"
                warnings.append(f"NVD API 候选补强失败，本次不选候选: {api_err}")
        elif not api_records:
            if cveorg_records:
                warnings.append("NVD API 候选补强为空，使用 CVE.org 记录补强")
            else:
                degraded = "api-enrichment-empty"
                warnings.append("NVD API 候选补强为空，无法筛选候选")
        if cveorg_records:
            channel = "web+cveorg"
    elif api_records is not None or cveorg_records is not None:
        if api_records is not None:
            if api_records and cveorg_records:
                channel = "api+cveorg"
            elif cveorg_records:
                channel = "cveorg"
            else:
                channel = "api"
            if web_err and (api_records or not cveorg_records):
                warnings.append(
                    f"网页搜索不可用/无结果，降级 NVD API keywordSearch: {web_err}"
                )
        else:
            channel = "cveorg"
            warnings.append("NVD 检索不可用，使用 CVE.org 搜索结果")
        combined_ids = list(api_ids)
        seen = set(combined_ids)
        combined_ids.extend(cid for cid in cveorg_ids if cid not in seen)
        order_ids = sorted(
            combined_ids,
            key=lambda c: (merged_records.get(c, {}).get("published", ""), c),
            reverse=True,
        )
    else:
        parts = [f"web: {web_err}", f"api: {api_err}"]
        if cveorg_enabled:
            parts.append(f"cveorg: {cveorg_err}")
        base["error"] = "检索失败（" + "; ".join(parts) + "）"
        return base, EXIT_FAIL

    if same_product_only and not seed_products and not degraded:
        degraded = "seed-cpe-unavailable"

    base["channel"] = channel
    base["degraded"] = degraded

    # Unique IDs in channel order.
    unique_ids = []
    seen = set()
    for cid in order_ids:
        c = str(cid).upper()
        if c in seen:
            continue
        seen.add(c)
        unique_ids.append(c)
    base["total_found"] = len(unique_ids)

    if not unique_ids:
        base["status"] = "EMPTY"
        return base, EXIT_OK

    max_candidates = args.max if args.max is not None else int(exp.get("max_candidates", 5))
    max_candidates = max(0, min(50, max_candidates))
    ctx = {
        "seed": seed,
        "existing_ids": existing_ids,
        "seed_products": seed_products,
        "keyword_tokens": kw_tokens,
        "manifest_version": manifest_version,
        "same_product_only": same_product_only,
        "av_network_only": bool(exp.get("av_network_only", True)),
        "max_candidates": max_candidates,
        "degraded": degraded,
    }
    candidates, selected = evaluate_candidates(unique_ids, merged_records, ctx)
    base["candidates"] = candidates
    base["selected"] = selected
    base["status"] = "OK"
    return base, EXIT_OK

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="nvd-search.sh",
        description="NVD / CVE.org 关键词扩展检索：解析候选并按同产品/版本优先/仅 AV:N 筛选。",
        add_help=True,
    )
    ap.add_argument("--seed", required=True, help="种子 CVE（CVE-YYYY-NNNN+）")
    ap.add_argument("--project", default=".", help="项目根目录（读取 MANIFEST.json 与已有 ID）")
    ap.add_argument("--keyword", default="", help="覆盖关键词（优先于配置/CPE 推导）")
    ap.add_argument("--max", type=int, default=None, help="覆盖 expand.max_candidates（0..50）")
    ap.add_argument("--json", action="store_true", help="输出纯 JSON")
    ap.add_argument("--out", default="", help="把 JSON 结果写入文件")
    ap.add_argument("--write-doc", default="", help="把候选表写入 Markdown（文件名需含种子 ID）")
    ap.add_argument("--exclude-ids-file", default="",
                    help="额外排除的 CVE ID 列表文件（每行一个 ID；用于跨项目/跨轮次去重）")
    ap.add_argument("--exclude-ids", default="",
                    help="额外排除的 CVE ID（逗号/空格分隔；用于跨项目/跨轮次去重）")
    ap.add_argument("--allow-recursive", action="store_true",
                    help="允许对 MANIFEST 中带 discovered_from 的候选种子再次扩展（默认禁止）")
    args = ap.parse_args(argv)

    seed = args.seed.strip().upper()
    if not SEED_RE.match(seed):
        return _emit_usage_error(
            args, seed, "nvd-search 仅支持 CVE 种子（CVE-YYYY-NNNN+）"
        )
    args.seed = seed

    if args.max is not None and (args.max < 0 or args.max > 50):
        return _emit_usage_error(args, seed, "--max 必须在 0..50 之间")

    path_err = _validate_outputs(args, seed)
    if path_err:
        return _emit_usage_error(args, seed, path_err)

    try:
        cfg = vul_config.load_config()
    except SystemExit as e:
        res = _base_result(seed)
        res["error"] = f"config: {e}"
        return emit(res, args, EXIT_FAIL)

    res, code = run_search(args, cfg)
    if res is None:
        return code
    return emit(res, args, code)


if __name__ == "__main__":
    sys.exit(main())
