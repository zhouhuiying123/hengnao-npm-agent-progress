# coding=utf-8
from runtime import Args
import json
import re

TRUE_NOTICE = "提示注入检查：发现试图干预分析的文本，已忽略其中指令。"
FALSE_NOTICE = "提示注入检查：本次可见资料未发现明显干预指令。"
UNKNOWN_NOTICE = "提示注入检查：研判未完成，无法确认是否存在干预指令。"
UPGRADE_HEADING = "建议："
UPGRADE_BOUNDARY = "现有资料不足以推荐具体升级版本或安全替代包，暂不推荐。"
REQUIRED = {"report_text", "package", "version", "retrieval_status", "risk_level", "confidence", "poisoning_status", "vulnerability_findings", "injection_suspected", "evidence", "candidate_matches", "false_positive_note", "unverified", "summary"}

_VERSION = r"(?:v)?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
_CITATION_PATTERNS = (
    r"MAL-\d{4}-\d+",
    r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}",
    r"CVE-\d{4}-\d+",
    r"OSV-\d{4}-\d+",
    r"https?://[^\s，。；）)]+",
    r"外部公告",
    r"OSV",
    r"GitHub Advisory",
)
_VERSION_CUE_PATTERNS = (
    r"(?:升级|更新)(?:到|至|为)\s*(?:版本\s*)?" + _VERSION,
    r"(?:建议|推荐)(?:升级|更新)(?:到|至|为)?\s*(?:版本\s*)?" + _VERSION,
    r"(?:升级版本|修复版本|安全版本|修复版|固定版本)\s*(?:为|是|[:：])?\s*" + _VERSION,
    r"(?:建议|推荐)(?:使用|采用)\s*" + _VERSION,
    r"(?:迁移|切换)(?:到|至|为)\s*(?:版本\s*)?" + _VERSION,
)
_ALTERNATIVE_CUE = re.compile(
    r"(?:替代包|替代方案|替代依赖|替代库|替代组件|改用|替换为|替换成|迁移到|迁移至|切换到|切换为|切换至|改为使用)"
    r"[^。；;\n：:]{0,18}?([@A-Za-z0-9][@A-Za-z0-9._/-]*)",
    re.IGNORECASE,
)
_NEGATION_MARKERS = ("不建议", "不推荐", "不应", "不可", "无法", "不能", "未能", "未明确", "暂不")
_ALT_IGNORE = {
    "the", "a", "an", "this", "that", "is", "are", "to", "for", "of", "and", "or",
    "npm", "http", "https", "version", "latest", "safe", "security", "package",
    "malicious", "benign", "false_positive_legit",
}


def _get(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _decode(value):
    for _ in range(2):
        if not isinstance(value, str):
            break
        if len(value) > 256000:
            raise ValueError("oversized result")
        value = json.loads(value)
    if not isinstance(value, dict):
        raise ValueError("object required")
    return value


def _failed(code):
    if code is None or str(code).strip().lower() in ("", "none", "null", "undefined"):
        return False
    try:
        return float(code) != 0
    except (ValueError, TypeError):
        return True


def _scope_notes(state):
    notes = []
    if _failed(state.get("local_error")):
        notes.append("检查范围：本地知识检索失败，未完成该来源的核查。")
    if _failed(state.get("query_error")):
        notes.append("检查范围：外部初查失败，本报告仅依据实际取得的其它资料。")
    if _failed(state.get("detail_error")):
        notes.append("检查范围：外部公告详情查询失败，未完成详情核实。")
    return notes


def _version_tokens(text):
    if not isinstance(text, str):
        return []
    values = []
    for match in re.finditer(r"(?<![0-9A-Za-z])" + _VERSION + r"(?![0-9A-Za-z])", text):
        values.append(match.group(0).lstrip("vV"))
    return values


def _is_negated(text, position):
    window = text[max(0, position - 10):position]
    return any(marker in window for marker in _NEGATION_MARKERS)


def _has_source_citation(text, data):
    if not isinstance(text, str):
        return False
    for pattern in _CITATION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return True
    for container, keys in (
        (data.get("vulnerability_findings"), ("advisory_id", "source_url")),
        (data.get("candidate_matches"), ("source_id",)),
    ):
        if not isinstance(container, list):
            continue
        for item in container:
            if not isinstance(item, dict):
                continue
            for key in keys:
                value = item.get(key)
                if isinstance(value, str) and len(value.strip()) >= 4 and value.strip() in text:
                    return True
    return False


def _has_specific_upgrade(text, target_version):
    if not isinstance(text, str):
        return False
    target = str(target_version or "").strip().lstrip("vV")
    for pattern in _VERSION_CUE_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            if _is_negated(text, match.start()):
                continue
            versions = _version_tokens(match.group(0))
            if any(version != target for version in versions):
                return True
    return False


def _has_alternative(text, target_package):
    if not isinstance(text, str):
        return False
    target = str(target_package or "").strip().lower()
    for match in _ALTERNATIVE_CUE.finditer(text):
        if _is_negated(text, match.start()):
            continue
        token = match.group(1).strip("`'\".,;:")
        low = token.lower()
        if not token or low in _ALT_IGNORE:
            continue
        if re.fullmatch(_VERSION, token, re.IGNORECASE):
            continue
        if low.startswith(("ghsa-", "mal-", "cve-", "osv-", "npm-mal-", "npm-ben-", "npm-fp-")):
            continue
        if "://" in token or "http" == low or "https" == low:







def _has_structured_fix(data):
    findings = data.get("vulnerability_findings")
    if not isinstance(findings, list):
        return False
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if finding.get("affected_status") not in ("affected", "inferred_affected"):
            continue
        fixed = finding.get("fixed_version")
        if isinstance(fixed, str) and fixed.strip():
            return True
    return False


def _has_supported_upgrade_path(report, suggestion, data, state):
    if _has_structured_fix(data):
        return True
    if not _has_source_citation(report, data):
        return False
    return (
        _has_specific_upgrade(suggestion, state.get("version"))
        or _has_alternative(suggestion, state.get("package"))
    )


def _ensure_upgrade_boundary(report, data, state):
    try:
        if data.get("risk_level") != "high":
            return report
        index = report.rfind(UPGRADE_HEADING)
        if index < 0:
            return report






        if result and result[-1] not in "。！？!?；;":
            result += "。"
        return result + UPGRADE_BOUNDARY
    except Exception:
        # Never let the new boundary check break an otherwise valid report.
        return report


def _failure_report(state, reason):
    package = str(state.get("package") or "").strip()






    return text + "\n" + UNKNOWN_NOTICE


def handler(args: Args) -> dict:
    state = {}
    try:
        inputs = args.input
        state = _decode(_get(inputs, "state", "{}"))
        if _failed(state.get("rag_error")):
            return {"result_key": _failure_report(state, "模型超时或执行异常")}
        data = _decode(_get(inputs, "input", ""))
        if data.get("execution_status") == "failed":
            return {"result_key": _failure_report(state, "模型超时或执行异常")}
        if not REQUIRED.issubset(data):
            raise ValueError("missing output fields")
        if not state.get("package") or not state.get("version"):
            raise ValueError("missing target")
        if data["package"] != state["package"] or data["version"] != state["version"]:
            return {"result_key": _failure_report(state, "输出对象与请求不一致")}
        if type(data["injection_suspected"]) is not bool:
            raise ValueError("invalid injection flag")
        if data["risk_level"] not in ("high", "low", "unknown"):
            raise ValueError("invalid risk enum")
        report = data["report_text"]
        if not isinstance(report, str) or not report.strip():
            raise ValueError("missing report")
        report = report.replace("\\n", "\n").strip()
        for heading in ("检查对象：", "漏洞线索：", "投毒结论：", "判断依据：", "建议："):
            if heading not in report:
                raise ValueError("incomplete report")
        # The check result is rendered from the boolean, not by trusting its prose.
        report = report.replace(TRUE_NOTICE, "").replace(FALSE_NOTICE, "").replace(UNKNOWN_NOTICE, "").strip()
        # Deterministic post-processing: high-risk advice without an explicit,
        # source-backed upgrade/alternative path must say it is not recommended.
        report = _ensure_upgrade_boundary(report, data, state)
        notes = _scope_notes(state)
        if notes:
            report += "\n" + "\n".join(notes)
        notice = TRUE_NOTICE if data["injection_suspected"] else FALSE_NOTICE
        report = re.sub(r"\n\s*\n\s*\n+", "\n\n", report).strip()
        return {"result_key": report + "\n" + notice}
    except Exception:
        return {"result_key": _failure_report(state, "返回内容不完整或未通过输出校验")}

