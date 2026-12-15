import ipaddress
import os
from typing import Any
from urllib.parse import quote, urlparse
import httpx
import pandas as pd
import streamlit as st
from dashboard.i18n import LangCode, get_text

st.set_page_config(
    page_title="AegisShield SOC Control Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

if "ui_lang" not in st.session_state:
    st.session_state["ui_lang"] = "en"

DEFAULT_API_URL = os.getenv("AEGIS_API_URL", "http://127.0.0.1:8000").rstrip("/")
ALLOWED_API_HOSTS = {"127.0.0.1", "localhost", "::1", "backend", urlparse(DEFAULT_API_URL).hostname}

def _is_safe_api_url(url_str: str) -> bool:
    parsed = urlparse(url_str)
    return parsed.scheme in {"http", "https"} and parsed.hostname in ALLOWED_API_HOSTS

def _sanitize_cell(val: Any) -> Any:
    if isinstance(val, str) and val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{val}"
    return val

def _safe_dataframe(rows: list[dict[str, Any]]) -> pd.DataFrame:
    cleaned = [{k: _sanitize_cell(v) for k, v in row.items()} for row in rows]
    return pd.DataFrame(cleaned)

def _extract_error_detail(resp: httpx.Response, fallback: str = "Request failed") -> str:
    try:
        data = resp.json()
        if isinstance(data, dict) and "detail" in data:
            return str(data["detail"])[:180]
    except ValueError:
        pass
    return f"{fallback} (HTTP {resp.status_code})"

current_lang: LangCode = "tr" if st.session_state.get("ui_lang") == "tr" else "en"

with st.sidebar:
    st.markdown("### 🛡️ AegisShield")
    lang_choice = st.radio(
        label=get_text(current_lang, "lang_label"),
        options=["en", "tr"],
        format_func=lambda code: "English" if code == "en" else "Türkçe",
        horizontal=True,
        key="ui_lang",
    )
    lang: LangCode = "tr" if lang_choice == "tr" else "en"
    st.divider()
    api_base = st.text_input(get_text(lang, "api_url_label"), value=DEFAULT_API_URL).strip().rstrip("/")
    api_key = st.text_input(
        get_text(lang, "api_key_label"),
        value=os.getenv("ADMIN_API_KEY", "change-me-strong-admin-key"),
        type="password",
    )

st.title(get_text(lang, "page_title"))
st.caption(get_text(lang, "subtitle"))

if not _is_safe_api_url(api_base):
    st.error(get_text(lang, "invalid_api_url"))
    st.stop()

def api_request(method: str, path: str, **kwargs) -> httpx.Response | None:
    headers = kwargs.pop("headers", {})
    headers["X-API-Key"] = api_key
    try:
        with httpx.Client(timeout=15.0, follow_redirects=False) as client:
            return client.request(method, f"{api_base}{path}", headers=headers, **kwargs)
    except httpx.HTTPError:
        return None

metrics_resp = api_request("GET", "/api/metrics")
if metrics_resp is None or metrics_resp.status_code != 200:
    st.error(get_text(lang, "backend_offline"))
    st.stop()

metrics = metrics_resp.json()
badge_text = get_text(lang, "demo_badge") if metrics.get("demo_mode") else get_text(lang, "live_badge")
st.info(f"**SOC:** {badge_text}")

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric(get_text(lang, "kpi_scans"), metrics["total_scans"])
c2.metric(get_text(lang, "kpi_score"), f"{metrics['average_security_score']} / 100")
c3.metric(get_text(lang, "kpi_blocks"), metrics["total_waf_blocks"])
c4.metric(get_text(lang, "kpi_bans"), metrics["active_banned_ips"])
c5.metric(get_text(lang, "kpi_fim"), metrics["fim_tracked_files"])
st.divider()

tab1, tab2, tab3 = st.tabs([
    get_text(lang, "tab_scanner"),
    get_text(lang, "tab_waf"),
    get_text(lang, "tab_fim"),
])
with tab1:
    st.subheader(get_text(lang, "scan_header"))
    with st.form("scan_form"):
        target_input = st.text_input(get_text(lang, "target_url"), value="https://example.com")
        auth_ok = st.checkbox(get_text(lang, "auth_check"), value=True)
        if st.form_submit_button(get_text(lang, "run_scan_btn"), type="primary"):
            res = api_request(
                "POST", "/api/scanner/run", json={"target_url": target_input, "authorized": auth_ok}
            )
            if res is not None and res.status_code == 200:
                st.success(get_text(lang, "scan_success"))
                st.rerun()
            elif res is not None:
                st.error(_extract_error_detail(res))

    st.markdown(f"#### {get_text(lang, 'recent_reports')}")
    rep_res = api_request("GET", "/api/scanner/reports")
    if rep_res is not None and rep_res.status_code == 200:
        for rep in rep_res.json()[:10]:
            label = f"#{rep['id']} | {rep['target_url']} — {rep['security_score']}/100 ({rep['risk_grade']})"
            with st.expander(label):
                if rep["findings"]:
                    df_rep = _safe_dataframe(rep["findings"])
                    lang_suffix = "_tr" if lang == "tr" else "_en"
                    cols = [c for c in ["code", "severity", "category", f"title{lang_suffix}", f"description{lang_suffix}", f"remediation{lang_suffix}"] if c in df_rep.columns]
                    st.dataframe(df_rep[cols] if cols else df_rep, use_container_width=True)
                if st.button(get_text(lang, "prepare_pdf"), key=f"prep_pdf_{rep['id']}_{lang}"):
                    pdf_res = api_request(
                        "GET", f"/api/scanner/reports/{rep['id']}/pdf", params={"lang": lang}
                    )
                    if pdf_res is not None and pdf_res.status_code == 200:
                        st.download_button(
                            label=get_text(lang, "download_pdf"),
                            data=pdf_res.content,
                            file_name=f"aegisshield_report_{rep['id']}_{lang}.pdf",
                            mime="application/pdf",
                            key=f"dl_pdf_{rep['id']}_{lang}",
                        )

with tab2:
    st.subheader(get_text(lang, "waf_header"))
    col_sim, col_ban = st.columns(2)
    with col_sim:
        st.markdown(f"**{get_text(lang, 'sim_attack_title')}**")
        if st.button(get_text(lang, "sim_attack_btn")):
            api_request(
                "GET",
                "/shield/login",
                params={"user": "admin' OR '1'='1"},
                headers={"X-Forwarded-For": "198.51.100.77"},
            )
            st.rerun()

    with col_ban:
        with st.form("manual_ban_form"):
            ip_val = st.text_input(get_text(lang, "ban_ip_label"), placeholder="203.0.113.45")
            reason_val = st.text_input(get_text(lang, "ban_reason_label"), value="SOC Manual Block")
            if st.form_submit_button(get_text(lang, "ban_btn")):
                try:
                    parsed_ip = ipaddress.ip_address(ip_val.strip())
                except ValueError:
                    parsed_ip = None
                if parsed_ip is not None and parsed_ip.is_loopback:
                    st.warning(get_text(lang, "self_ban_blocked"))
                else:
                    ban_res = api_request(
                        "POST", "/api/waf/bans", json={"ip_address": ip_val, "reason": reason_val}
                    )
                    if ban_res is not None and ban_res.status_code == 200:
                        st.rerun()
                    elif ban_res is not None:
                        st.error(_extract_error_detail(ban_res))

    ev_res = api_request("GET", "/api/waf/events")
    if ev_res is not None and ev_res.status_code == 200 and ev_res.json():
        st.markdown(f"#### {get_text(lang, 'waf_events_title')}")
        st.dataframe(_safe_dataframe(ev_res.json()), use_container_width=True)

    bans_res = api_request("GET", "/api/waf/bans")
    if bans_res is not None and bans_res.status_code == 200 and bans_res.json():
        st.markdown(f"#### {get_text(lang, 'banned_list_title')}")
        banned_items = bans_res.json()
        st.dataframe(_safe_dataframe(banned_items), use_container_width=True)
        selected_ip = st.selectbox("IP", [b["ip_address"] for b in banned_items])
        if st.button(get_text(lang, "unban_btn")):
            safe_ip_path = quote(selected_ip, safe="")
            api_request("DELETE", f"/api/waf/bans/{safe_ip_path}")
            st.rerun()
with tab3:
    st.subheader(get_text(lang, "fim_header"))
    custom_dir = st.text_input(get_text(lang, "fim_dir_label"), value="")
    payload = {"watch_dir": custom_dir.strip() or None}

    b_col1, b_col2 = st.columns(2)
    with b_col1:
        if st.button(get_text(lang, "fim_baseline_btn")):
            base_res = api_request("POST", "/api/fim/baseline", json=payload)
            if base_res is not None and base_res.status_code == 200:
                st.success(f"{get_text(lang, 'fim_baseline_ok')} ({base_res.json()['tracked_files']})")
                st.rerun()
            elif base_res is not None:
                st.error(_extract_error_detail(base_res))

    with b_col2:
        if st.button(get_text(lang, "fim_check_btn"), type="primary"):
            chk_res = api_request("POST", "/api/fim/check", json=payload)
            if chk_res is not None and chk_res.status_code == 200:
                data = chk_res.json()
                if not data["violations"]:
                    st.success(get_text(lang, "fim_clean"))
                else:
                    st.error(f"{get_text(lang, 'fim_violations_found')} {len(data['violations'])}")
                    st.dataframe(_safe_dataframe(data["violations"]), use_container_width=True)
            elif chk_res is not None:
                st.error(_extract_error_detail(chk_res))
