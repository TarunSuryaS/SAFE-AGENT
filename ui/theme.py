"""Static styling. CSS is a constant: nothing from a run is ever put into it."""

import streamlit as st

CSS = """<style>
@media (min-width: 768px) {
  [data-testid="stSidebar"][aria-expanded="true"] { min-width: 244px; max-width: 244px; }
}
[data-testid="stSidebar"] { border-right: 1px solid #262626; }
[data-testid="stSidebarUserContent"] [data-testid="stVerticalBlock"] { gap: 0.3rem; }
[data-testid="stMainBlockContainer"] { padding-top: 3.25rem; max-width: 1280px; }
h1 { font-size: 1.6rem !important; font-weight: 650 !important; letter-spacing: -0.01em; }
h2 { font-size: 1.15rem !important; font-weight: 600 !important; }
h3 { font-size: 1.0rem !important; font-weight: 600 !important; }
[class*="st-key-nav_"] button { justify-content: flex-start; border: 0; background: transparent;
  color: #A1A1AA; min-height: 2.1rem; }
[class*="st-key-nav_"] button > div { justify-content: flex-start; }
[class*="st-key-nav_"] button:hover { background: #1C1C1C; color: #FFFFFF; }
[class*="st-key-nav_"] button[kind="primary"] { background: #262626; color: #FFFFFF; }
[data-testid="stMetricValue"] { font-variant-numeric: tabular-nums; font-weight: 600; }
[data-testid="stMetricLabel"] { color: #A1A1AA; }
[class*="st-key-panel-"] { background: #171717; }
[class*="st-key-tl-"] { border-left: 2px solid #3B82F6; padding-left: 0.8rem; gap: 0.25rem; }
[class*="st-key-tl-green-"] { border-left-color: #10B981; }
[class*="st-key-tl-orange-"] { border-left-color: #F59E0B; }
[class*="st-key-tl-red-"] { border-left-color: #EF4444; }
[class*="st-key-card-"] { background: #171717; border-left-width: 3px !important; }
[class*="st-key-card-green-"] { border-left-color: #10B981 !important; }
[class*="st-key-card-orange-"] { border-left-color: #F59E0B !important; }
[class*="st-key-card-red-"] { border-left-color: #EF4444 !important; }
@media (max-width: 640px) {
  [data-testid="stMainBlockContainer"] { padding-left: 0.9rem; padding-right: 0.9rem; }
}
</style>"""


def apply() -> None:
    st.html(CSS)
