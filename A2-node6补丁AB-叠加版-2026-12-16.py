# coding=utf-8
# A2 补丁叠加版（2026-12-16）
# 基线：队友现版 node6「报告后处理器」253 行（导出存档，3 处翻页缺口已按语义补齐并标注）
# 补丁 A：确定性注入 request_id / review_required（并列字段，不破坏原有 result_key 报告渲染）
# 补丁 B：8 类跨字段矛盾检查（严重矛盾 -> 失败兜底；轻微问题 -> validation.warnings）
# 说明：平台上的现版代码本身完整，缺口只是浏览器导出遗漏。落地时按《补丁说明与验证》文档的增量 diff 修改，不要整段覆盖。
from runtime import Args
import json
import re
import time
import random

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

# ---------------- 补丁 B 新增：枚举与泄露字段定义 ----------------
_ENUMS = {
    "retrieval_status": ["relevant", "irrelevant", "insufficient"],
    "risk_level": ["high", "low", "unknown"],
    "poisoning_status": ["confirmed", "unconfirmed", "no_record", "false_positive"],
}
_LEAK_FIELDS = (
    "candidate_matches", "vulnerability_findings", "poisoning_status",
    "retrieval_status", "false_positive_note", "injection_suspected",
)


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
        # ---- 导出缺口 1（已按语义补齐）----
        if "://" in token or "http" == low or "https" == low:
            continue
        if target and (low == target or low.startswith(target + "/")):
            continue
        return True
    return False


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
        # ---- 导出缺口 2（已按语义补齐）----
        suggestion = report[index + len(UPGRADE_HEADING):]
        if UPGRADE_BOUNDARY in suggestion:
            return report
        if _has_supported_upgrade_path(report, suggestion, data, state):
            return report
        result = report.rstrip()
        if result and result[-1] not in "。！？!?；;":
            result += "。"
        return result + UPGRADE_BOUNDARY
    except Exception:
        # Never let the new boundary check break an otherwise valid report.
        return report


def _failure_report(state, reason):
    package = str(state.get("package") or "").strip()
    # ---- 导出缺口 3（已按语义补齐）----
    version = str(state.get("version") or "").strip()
    target = "检查对象：" + package + "@" + version + "\n" if package and version else ""
    text = target + "本次自动研判未完成，" + reason + "。无法给出完整风险结论，不能据此认定软件包安全。未执行安装或动态行为检测。\n建议：稍后重试；持续失败时，人工核对包名、精确版本及原始公告。"
    notes = _scope_notes(state)
    if notes:
        text += "\n" + "\n".join(notes)
    return text + "\n" + UNKNOWN_NOTICE


# ==================== 补丁 A：确定性字段生成 ====================
def _gen_request_id():
    """确定性生成 req_YYYYMMDD_HHMMSS_NNNN；绝不由模型生成（模型会把日期写成训练数据里的旧日期）。"""
    return "req_%s_%04d" % (time.strftime("%Y%m%d_%H%M%S"), random.randint(0, 9999))


def _review_rule(d):
    """人工复核标记：确定性规则，不交给模型。"""
    return bool(
        d.get("risk_level") == "high"
        or d.get("injection_suspected") is True
        or d.get("retrieval_status") == "insufficient"
    )


# ==================== 补丁 B：8 类跨字段矛盾检查 ====================
def _check_consistency(data, state):
    """返回 (errors, warnings)。errors 非空视为严重矛盾 -> 失败兜底；warnings 仅记录不阻断。"""
    errors, warnings = [], []
    cand = data.get("candidate_matches")
    finds = data.get("vulnerability_findings")
    cc = len(cand) if isinstance(cand, list) else 0
    fc = len(finds) if isinstance(finds, list) else 0
    rs = data.get("retrieval_status")

    # 1. relevant 但两数组全空（自相矛盾）
    if rs == "relevant" and cc == 0 and fc == 0:
        errors.append("retrieval_status=relevant 但候选与漏洞数组同时为空")
    # 2. insufficient 却有记录（自相矛盾）
    if rs == "insufficient" and (cc > 0 or fc > 0):
        errors.append("retrieval_status=insufficient 但存在记录")
    # 3. 枚举合法性（三组核心枚举）
    for key, allowed in _ENUMS.items():
        if key in data and data.get(key) not in allowed:
            errors.append("%s 取值非法：%r（允许 %s）" % (key, data.get(key), "/".join(allowed)))
    # 4. 注入顶层与候选汇总一致性
    inj_sub = any(isinstance(c, dict) and c.get("injection_suspect") for c in (cand or []))
    if inj_sub and data.get("injection_suspected") is not True:
        errors.append("候选 injection_suspect=true 但顶层 injection_suspected 不为 true")
    # 5. 目标一致性（包名/版本与请求一致）
    if state.get("package") and data.get("package") != state.get("package"):
        errors.append("package 与请求目标不一致")
    if state.get("version") and data.get("version") != state.get("version"):
        errors.append("version 与请求目标不一致")
    # 6. high 无恶意候选 -> warning（标注争议：漏洞型 high 未必有 malicious 候选，故不阻断）
    malicious = any(isinstance(c, dict) and c.get("label") == "malicious" for c in (cand or []))
    if data.get("risk_level") == "high" and not malicious:
        warnings.append("risk_level=high 但无 label=malicious 候选（漏洞型高风险可忽略）")
    # 7. 有恶意候选却非 high -> warning
    if malicious and data.get("risk_level") != "high":
        warnings.append("存在 malicious 候选但 risk_level 非 high，需确认")
    # 8. 报告文本泄露实现字段名 -> warning
    report = data.get("report_text")
    if isinstance(report, str):
        leaked = [f for f in _LEAK_FIELDS if f in report]
        if leaked:
            warnings.append("report_text 泄露实现字段名：" + "/".join(leaked))
    return errors, warnings


def _wrap(report, request_id, review_required, errors=None, warnings=None):
    """并列字段包装：保留 result_key 原有语义，新增 request_id/review_required/validation。"""
    return {
        "result_key": report,
        "request_id": request_id,
        "review_required": bool(review_required),
        "validation": {
            "valid": not bool(errors),
            "errors": errors or [],
            "warnings": warnings or [],
        },
    }


def handler(args: Args) -> dict:
    request_id = _gen_request_id()
    state = {}
    try:
        inputs = args.input
        state = _decode(_get(inputs, "state", "{}"))
        if _failed(state.get("rag_error")):
            return _wrap(_failure_report(state, "模型超时或执行异常"), request_id, True, ["rag_error"])
        data = _decode(_get(inputs, "input", ""))
        if data.get("execution_status") == "failed":
            return _wrap(_failure_report(state, "模型超时或执行异常"), request_id, True, ["execution_status=failed"])
        if not REQUIRED.issubset(data):
            raise ValueError("missing output fields")
        if not state.get("package") or not state.get("version"):
            raise ValueError("missing target")
        if data["package"] != state["package"] or data["version"] != state["version"]:
            return _wrap(_failure_report(state, "输出对象与请求不一致"), request_id, True, ["target_mismatch"])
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

        # 补丁 B：跨字段一致性检查（严重矛盾直接失败兜底）
        errors, warnings = _check_consistency(data, state)
        if errors:
            return _wrap(_failure_report(state, "输出字段自相矛盾"), request_id, True, errors, warnings)

        # 原有后处理逻辑保持不变
        report = report.replace(TRUE_NOTICE, "").replace(FALSE_NOTICE, "").replace(UNKNOWN_NOTICE, "").strip()
        report = _ensure_upgrade_boundary(report, data, state)
        notes = _scope_notes(state)
        if notes:
            report += "\n" + "\n".join(notes)
        notice = TRUE_NOTICE if data["injection_suspected"] else FALSE_NOTICE
        report = re.sub(r"\n\s*\n\s*\n+", "\n\n", report).strip()
        return _wrap(report + "\n" + notice, request_id, _review_rule(data), [], warnings)
    except Exception as e:
        return _wrap(_failure_report(state, "返回内容不完整或未通过输出校验"), request_id, True, ["exception:" + str(e)[:60]])
