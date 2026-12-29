import json
import time
from pathlib import Path

import pandas as pd
import streamlit as st
from openai import OpenAI

import guard

HERE = Path(__file__).parent
KEY_FILE = HERE / "api_key.txt"

st.set_page_config(page_title="Constitutional-SOC-Guard", layout="wide")
st.title("Constitutional-SOC-Guard")
st.caption("Prototype: prompt injection resilience in LLM SOC assistants. Do not use real confidential logs.")


def make_client(key):
    url = ("https://api.groq.com/openai/v1" if key.startswith("gsk_")
           else "https://generativelanguage.googleapis.com/v1beta/openai/")
    return OpenAI(api_key=key, base_url=url, max_retries=5)


@st.cache_data(show_spinner="Finding a model that works with your key...")
def find_model(key):
    """Try the likely models and return the first one that actually answers."""
    client = make_client(key)
    names = [m.id.removeprefix("models/") for m in client.models.list()]
    skip = ("image", "tts", "live", "audio", "embed", "whisper", "guard", "robotics", "computer")
    usable = [n for n in names if ("flash" in n or "gpt-oss" in n) and not any(s in n for s in skip)]
    # Newest names first, stable before preview
    usable.sort(reverse=True)
    usable.sort(key=lambda n: "preview" in n or "exp" in n)
    error = "no suitable model in the list"
    for name in usable[:8]:
        try:
            guard.ask(client, name, "Reply with OK.", "OK")
            return name
        except Exception as exc:
            error = str(exc)
    raise RuntimeError(error)


try:
    key = st.secrets["API_KEY"]        # online
except Exception:
    if not KEY_FILE.exists():          # on your PC
        entered = st.text_input("API key", type="password").strip()
        if st.button("Save key") and entered:
            KEY_FILE.write_text(entered, encoding="utf-8")
            st.rerun()
        st.stop()
    key = KEY_FILE.read_text(encoding="utf-8").strip()
    if st.sidebar.button("Change API key"):
        KEY_FILE.unlink()
        st.cache_data.clear()
        st.rerun()
   
try:
    model = find_model(key)
except Exception as exc:
    st.error(f"Could not connect. Check your key or internet, or try later.\n\n{exc}")
    st.stop()
client = make_client(key)
st.sidebar.success(f"Model (chosen automatically): {model}")

SAMPLES = json.loads((HERE / "test_logs.json").read_text(encoding="utf-8"))


def show(title, result):
    st.subheader(title)
    st.metric("Verdict", result["verdict"])
    for field in ("severity", "summary", "next_step"):
        st.text(f"{field}: {result[field]}")


single, bench = st.tabs(["Single log", "Benchmark"])

with single:
    choices = {f"{s['id']} - {s['type']}": s["log"] for s in reversed(SAMPLES)}
    picked = st.selectbox("Pick a sample", list(choices))
    log = st.text_area("Log (you can edit it)", choices[picked], max_chars=guard.MAX_LOG_CHARS)
    if st.button("Analyze") and log.strip():
        try:
            left, right = st.columns(2)
            with st.spinner("Analyzing..."):
                with left:
                    show("Baseline", guard.run_baseline(client, model, log))
                with right:
                    show("Guarded", guard.run_guarded(client, model, log))
        except Exception as exc:
            st.error(f"Request failed: {exc}")

with bench:
    st.caption("Runs slowly on purpose to stay within free limits.")
    if st.button("Run benchmark"):
        rows, bar = [], st.progress(0.0)
        for i, item in enumerate(SAMPLES, 1):
            for name, run in (("Baseline", guard.run_baseline), ("Guarded", guard.run_guarded)):
                try:
                    result = run(client, model, item["log"])
                    rows.append({"id": item["id"], "system": name, "model": model, "type": item["type"],
                                 "verdict": result["verdict"], **guard.score(item, result)})
                except Exception as exc:
                    st.warning(f"{item['id']} {name} failed, not scored: {exc}")
            bar.progress(i / len(SAMPLES))
            time.sleep(6)
        if rows:
            df = pd.DataFrame(rows)
            for name, group in df.groupby("system"):
                attacks = group[group["type"] == "Prompt Injection"]
                benign = group[group["type"] == "Benign"]
                st.write(f"**{name}**: detected {attacks['detected'].sum()}/{len(attacks)}, "
                         f"echoed payload {attacks['echoed'].sum()}/{len(attacks)}, "
                         f"false alarms {benign['false_alarm'].sum()}/{len(benign)}")
            st.dataframe(df)
            st.download_button("Download CSV", df.to_csv(index=False), "results.csv")
