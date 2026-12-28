#!/usr/bin/env python3
"""Phase-1 flow report generator for cicflowmeter flow CSVs.

Reads one or more flow CSVs produced by ``cicflowmeter -c`` and renders a
single self-contained, interactive HTML report (plotly.js inlined, works
offline) containing:

  * overview cards + per-source-file breakdown
  * top talkers (bar charts) and a client -> server -> service Sankey
  * protocol -> port treemap by volume
  * feature distribution small multiples (curated key features)
  * Spearman correlation heatmap over all numeric columns

Usage:
    uv run --group viz python tools/flow_report.py flows.csv
    uv run --group viz python tools/flow_report.py a.csv b.csv -o all.html

The tool is deliberately independent of the cicflowmeter package: it only
needs pandas + plotly (the ``viz`` dependency group) and can process CSVs
from any CICFlowMeter-compatible source.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.graph_objects as go
from plotly.subplots import make_subplots

# --------------------------------------------------------------------------- #
# Reference data
# --------------------------------------------------------------------------- #

PROTO_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 132: "SCTP"}

PORT_NAMES = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    110: "pop3",
    123: "ntp",
    135: "msrpc",
    137: "netbios",
    138: "netbios",
    139: "netbios",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    587: "smtp-tls",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5060: "sip",
    5353: "mdns",
    5432: "postgres",
    5900: "vnc",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

# Curated feature sets for the distribution grid (subset of what exists is used).
DIST_LINEAR = [
    "tot_fwd_pkts",
    "tot_bwd_pkts",
    "flow_iat_mean",
    "active_mean",
    "idle_mean",
    "down_up_ratio",
]
DIST_LOG = [
    "flow_duration",
    "flow_pkts_s",
    "flow_byts_s",
    "totlen_fwd_pkts",
    "totlen_bwd_pkts",
    "pkt_len_mean",
    "pkt_len_max",
    "pkt_size_avg",
]

# coolwarm-like diverging scale for the correlation heatmap
COOLWARM = [
    [0.0, "#3b4cc0"],
    [0.25, "#81a5f3"],
    [0.5, "#f7f7f7"],
    [0.75, "#f39781"],
    [1.0, "#b40426"],
]

COLOR_CLIENT = "#4c78a8"
COLOR_SERVER = "#54a24b"
COLOR_SERVICE = "#f58518"
COLOR_OTHER = "#9d9a9b"

PLOTLY_CONFIG = {"displaylogo": False, "responsive": True}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def fmt_bytes(n: float) -> str:
    """Human-readable byte size."""
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            return f"{n:,.1f} {unit}"
        n /= 1024.0
    return f"{n:,.1f} PB"


def rgba(hex_color: str, alpha: float) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"rgba({r},{g},{b},{alpha})"


def proto_name(proto) -> str:
    try:
        return PROTO_NAMES.get(int(proto), f"proto {int(proto)}")
    except (TypeError, ValueError):
        return f"proto {proto}"


def service_label(proto, port) -> str:
    """e.g. 'TCP/443 · https' — unique across protocols, readable for humans."""
    p = proto_name(proto)
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return f"{p}/{port}"
    name = PORT_NAMES.get(port_i)
    return f"{p}/{port_i}" + (f" · {name}" if name else "")


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #


def load_flows(paths: list[Path]) -> pd.DataFrame:
    frames = []
    for p in paths:
        if not p.is_file():
            sys.exit(f"error: input file not found: {p}")
        df = pd.read_csv(p)
        df["source_file"] = p.name
        frames.append(df)
    df = frames[0] if len(frames) == 1 else pd.concat(frames, ignore_index=True)
    if len(df) == 0:
        sys.exit("error: no flow rows found in input CSV(s)")
    if "timestamp" in df.columns:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def bytes_column(df: pd.DataFrame) -> str | None:
    """Name of a derived total-bytes column, or None if not computable."""
    fwd, bwd = "totlen_fwd_pkts" in df.columns, "totlen_bwd_pkts" in df.columns
    if fwd and bwd:
        df["bytes"] = df["totlen_fwd_pkts"].fillna(0) + df["totlen_bwd_pkts"].fillna(0)
    elif fwd:
        df["bytes"] = df["totlen_fwd_pkts"].fillna(0)
    elif bwd:
        df["bytes"] = df["totlen_bwd_pkts"].fillna(0)
    else:
        return None
    return "bytes"


# --------------------------------------------------------------------------- #
# Figures
# --------------------------------------------------------------------------- #


def fig_top_talkers(df: pd.DataFrame, bcol: str, top_n: int = 15) -> go.Figure:
    by_src = df.groupby("src_ip")[bcol].sum().sort_values(ascending=False).head(top_n)
    by_dst = df.groupby("dst_ip")[bcol].sum().sort_values(ascending=False).head(top_n)
    fig = make_subplots(
        rows=1, cols=2, subplot_titles=("Top clients (src_ip)", "Top servers (dst_ip)")
    )
    # NOTE: convert numpy/pandas containers with .tolist() before handing them
    # to plotly — numpy inputs are serialized as binary "bdata" objects instead
    # of plain JSON arrays, which makes the report depend on matching js decoder.
    fig.add_trace(
        go.Bar(
            x=by_src.tolist(),
            y=by_src.index.astype(str).tolist(),
            orientation="h",
            marker_color=COLOR_CLIENT,
            hovertemplate="%{y}<br>%{x:,.0f} B<extra></extra>",
            showlegend=False,
        ),
        row=1,
        col=1,
    )
    fig.add_trace(
        go.Bar(
            x=by_dst.tolist(),
            y=by_dst.index.astype(str).tolist(),
            orientation="h",
            marker_color=COLOR_SERVER,
            hovertemplate="%{y}<br>%{x:,.0f} B<extra></extra>",
            showlegend=False,
        ),
        row=1,
        col=2,
    )
    fig.update_layout(
        height=420, margin=dict(l=10, r=10, t=40, b=10), barmode="relative", bargap=0.25
    )
    fig.update_xaxes(title_text="total bytes")
    return fig


def fig_sankey(df: pd.DataFrame, bcol: str, top_n: int = 10) -> go.Figure:
    """Client -> server -> service Sankey, weighted by total bytes.

    Endpoints outside the top ``top_n`` are aggregated into 'other' nodes so
    the diagram stays readable on large captures.
    """
    OTHER_C, OTHER_S, OTHER_V = "… other clients", "… other servers", "… other services"

    src_tot = df.groupby("src_ip")[bcol].sum().sort_values(ascending=False)
    dst_tot = df.groupby("dst_ip")[bcol].sum().sort_values(ascending=False)
    svc_df = df.assign(
        service=[service_label(p, q) for p, q in zip(df.get("protocol", 0), df.get("dst_port", 0))]
    )
    svc_tot = svc_df.groupby("service")[bcol].sum().sort_values(ascending=False)

    keep_src = set(src_tot.head(top_n).index.astype(str))
    keep_dst = set(dst_tot.head(top_n).index.astype(str))
    keep_svc = set(svc_tot.head(top_n).index.astype(str))

    # node registry (ordered: clients, servers, services)
    nodes: list[tuple[str, str]] = []  # (label, kind)
    index: dict[str, int] = {}

    def node(label: str, kind: str) -> int:
        if label not in index:
            index[label] = len(nodes)
            nodes.append((label, kind))
        return index[label]

    for s in src_tot.head(top_n).index.astype(str):
        node(s, "client")
    if len(src_tot) > top_n:
        node(OTHER_C, "other")
    for d in dst_tot.head(top_n).index.astype(str):
        node(d, "server")
    if len(dst_tot) > top_n:
        node(OTHER_S, "other")
    for v in svc_tot.head(top_n).index.astype(str):
        node(v, "service")
    if len(svc_tot) > top_n:
        node(OTHER_V, "other")

    kind_color = {
        "client": COLOR_CLIENT,
        "server": COLOR_SERVER,
        "service": COLOR_SERVICE,
        "other": COLOR_OTHER,
    }
    node_colors = [kind_color[k] for _, k in nodes]

    # per-node stats for hover
    node_bytes = np.zeros(len(nodes))
    node_flows = np.zeros(len(nodes), dtype=int)

    def accumulate(label: str, nbytes: float, nflows: int) -> None:
        i = index[label]
        node_bytes[i] += nbytes
        node_flows[i] += nflows

    # links: clients -> servers
    pair = (
        df.assign(
            c=df["src_ip"].where(df["src_ip"].astype(str).isin(keep_src), OTHER_C),
            s=df["dst_ip"].where(df["dst_ip"].astype(str).isin(keep_dst), OTHER_S),
        )
        .groupby(["c", "s"], as_index=False)
        .agg(value=(bcol, "sum"), flows=(bcol, "size"))
    )
    src_links: list[tuple[int, int, float, str]] = []
    for row in pair.itertuples():
        si, di = index[row.c], index[row.s]
        src_links.append((si, di, float(row.value), f"{row.c} → {row.s}"))
        accumulate(row.c, row.value, row.flows)
        accumulate(row.s, row.value, row.flows)

    # links: servers -> services
    pair2 = (
        svc_df.assign(
            s=svc_df["dst_ip"].where(svc_df["dst_ip"].astype(str).isin(keep_dst), OTHER_S),
            v=svc_df["service"].where(svc_df["service"].isin(keep_svc), OTHER_V),
        )
        .groupby(["s", "v"], as_index=False)
        .agg(value=(bcol, "sum"), flows=(bcol, "size"))
    )
    svc_links: list[tuple[int, int, float, str]] = []
    for row in pair2.itertuples():
        si, vi = index[row.s], index[row.v]
        svc_links.append((si, vi, float(row.value), f"{row.s} → {row.v}"))
        accumulate(row.v, row.value, row.flows)

    links = src_links + svc_links
    source = [e[0] for e in links]
    target = [e[1] for e in links]
    value = [e[2] for e in links]
    custom = [
        f"{lbl}<br>{fmt_bytes(val)} · {cnt} flow{'s' if cnt != 1 else ''}"
        for (_, _, val, lbl), cnt in zip(links, pair["flows"].tolist() + pair2["flows"].tolist())
    ]
    link_colors = [rgba(node_colors[s], 0.35) for s in source]

    node_custom = [
        f"{fmt_bytes(node_bytes[i])} · {node_flows[i]} flow{'s' if node_flows[i] != 1 else ''}"
        for i in range(len(nodes))
    ]

    fig = go.Figure(
        go.Sankey(
            arrangement="snap",
            node=dict(
                pad=14,
                thickness=16,
                label=[lbl for lbl, _ in nodes],
                color=node_colors,
                customdata=node_custom,
                hovertemplate="%{label}<br>%{customdata}<extra></extra>",
                line=dict(color="rgba(0,0,0,0.25)", width=0.5),
            ),
            link=dict(
                source=source,
                target=target,
                value=value,
                color=link_colors,
                customdata=custom,
                hovertemplate="%{customdata}<extra></extra>",
            ),
        )
    )
    fig.update_layout(
        height=max(480, 34 * len(nodes)), margin=dict(l=10, r=10, t=10, b=10), font=dict(size=12)
    )
    return fig


def fig_treemap(df: pd.DataFrame, bcol: str) -> go.Figure:
    g = df.groupby(["protocol", "dst_port"], as_index=False)[bcol].sum()
    proto_color = {6: COLOR_CLIENT, 17: COLOR_SERVICE}

    ids: list[str] = []
    labels: list[str] = []
    parents: list[str] = []
    values: list[float] = []
    colors: list[str] = []
    custom: list[str] = []

    for proto in sorted(g["protocol"].dropna().unique(), key=str):
        sub = g[g["protocol"] == proto]
        pid = f"p|{proto}"
        pcol = proto_color.get(int(proto) if str(proto).isdigit() else proto, COLOR_OTHER)
        ids.append(pid)
        labels.append(proto_name(proto))
        parents.append("")
        values.append(float(sub[bcol].sum()))
        colors.append(pcol)
        custom.append(fmt_bytes(sub[bcol].sum()))
        for row in sub.sort_values(bcol, ascending=False).itertuples():
            lbl = service_label(proto, row.dst_port).split(" · ", 1)[-1]
            ids.append(f"{pid}|{row.dst_port}")
            labels.append(
                f"{int(row.dst_port) if str(row.dst_port).isdigit() else row.dst_port} · {lbl}"
            )
            parents.append(pid)
            values.append(float(getattr(row, bcol)))
            colors.append(rgba(pcol, 0.75))
            custom.append(fmt_bytes(getattr(row, bcol)))

    fig = go.Figure(
        go.Treemap(
            ids=ids,
            labels=labels,
            parents=parents,
            values=values,
            branchvalues="total",
            marker=dict(colors=colors, line=dict(color="#ffffff", width=1)),
            customdata=custom,
            hovertemplate="%{label}<br>%{customdata}<extra></extra>",
        )
    )
    fig.update_layout(height=520, margin=dict(l=10, r=10, t=10, b=10))
    return fig


def fig_distributions(df: pd.DataFrame) -> tuple[go.Figure | None, list[str]]:
    linear = [c for c in DIST_LINEAR if c in df.columns]
    logx = [c for c in DIST_LOG if c in df.columns]
    cols = [(c, False) for c in linear] + [(c, True) for c in logx]
    missing = [c for c in DIST_LINEAR + DIST_LOG if c not in df.columns]
    if not cols:
        return None, missing

    ncols = min(4, len(cols))
    nrows = (len(cols) + ncols - 1) // ncols
    fig = make_subplots(
        rows=nrows, cols=ncols, vertical_spacing=0.09, subplot_titles=[c for c, _ in cols]
    )
    palette = ["#4c78a8", "#f58518", "#54a24b", "#e45756"]
    for i, (c, is_log) in enumerate(cols):
        r, cc = divmod(i, ncols)
        series = pd.to_numeric(df[c], errors="coerce").dropna()
        series = series[series > 0] if is_log else series
        fig.add_trace(
            go.Histogram(
                x=series.tolist(),
                nbinsx=40,
                marker_color=palette[i % len(palette)],
                opacity=0.85,
                showlegend=False,
                hovertemplate=f"{c}: %{{x}}<br>%{{y}} flows<extra></extra>",
            ),
            row=r + 1,
            col=cc + 1,
        )
        if is_log:
            fig.update_xaxes(type="log", row=r + 1, col=cc + 1)
    fig.update_layout(height=260 * nrows, margin=dict(l=40, r=20, t=60, b=30), showlegend=False)
    fig.update_yaxes(title_text="flows")
    return fig, missing


def fig_heatmap(
    df: pd.DataFrame, max_rows: int = 20_000, seed: int = 42
) -> tuple[go.Figure | None, str]:
    num = df.select_dtypes(include="number").drop(columns=["bytes"], errors="ignore")
    num = num.loc[:, num.std(numeric_only=True) > 0]  # drop constant columns
    if num.shape[1] < 2:
        return None, "not enough varying numeric columns"
    sampled = len(num) > max_rows
    if sampled:
        num = num.sample(max_rows, random_state=seed)
    corr = num.corr(method="spearman")
    fig = go.Figure(
        go.Heatmap(
            z=corr.values.tolist(),
            x=[str(c) for c in corr.columns],
            y=[str(c) for c in corr.index],
            colorscale=COOLWARM,
            zmin=-1,
            zmax=1,
            colorbar=dict(title="ρ", thickness=12),
            hovertemplate="%{y} × %{x}<br>ρ = %{z:.2f}<extra></extra>",
        )
    )
    fig.update_layout(
        height=max(760, 14 * len(corr)),
        width=1150,
        margin=dict(l=190, r=20, t=20, b=190),
        xaxis=dict(tickangle=-45, tickfont=dict(size=8)),
        yaxis=dict(autorange="reversed", tickfont=dict(size=8)),
    )
    note = f"Spearman ρ over {len(num):,} flows" + (" (random sample)" if sampled else "")
    return fig, note


# --------------------------------------------------------------------------- #
# HTML assembly
# --------------------------------------------------------------------------- #

CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
       margin: 0; background: #f5f6f8; color: #1c2733; }
header { background: #16202b; color: #fff; padding: 22px 32px; }
header h1 { margin: 0 0 4px; font-size: 22px; font-weight: 650; }
header .meta { color: #9fb0c0; font-size: 13px; }
main { max-width: 1240px; margin: 0 auto; padding: 24px 24px 60px; }
section { background: #fff; border: 1px solid #e3e8ee; border-radius: 10px;
          padding: 18px 22px 22px; margin-bottom: 22px; box-shadow: 0 1px 2px rgba(16,24,40,.04); }
section > h2 { margin: 2px 0 14px; font-size: 17px; font-weight: 650; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }
.card { background: #f8fafc; border: 1px solid #e3e8ee; border-radius: 8px; padding: 12px 14px; }
.card .k { font-size: 12px; color: #5b6b7b; margin-bottom: 4px; }
.card .v { font-size: 19px; font-weight: 650; font-variant-numeric: tabular-nums; }
.card .s { font-size: 11.5px; color: #7a8a99; margin-top: 2px; }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid #e8edf2; }
th { color: #5b6b7b; font-weight: 600; background: #f8fafc; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.note { color: #5b6b7b; font-size: 12.5px; margin-top: 10px; }
footer { text-align: center; color: #7a8a99; font-size: 12px; padding: 10px 0 30px; }
"""


def _cards(items: list[tuple[str, str, str]]) -> str:
    cells = "".join(
        f'<div class="card"><div class="k">{k}</div><div class="v">{v}</div>'
        + (f'<div class="s">{s}</div>' if s else "")
        + "</div>"
        for k, v, s in items
    )
    return f'<div class="cards">{cells}</div>'


def overview_section(df: pd.DataFrame, bcol: str | None) -> str:
    n = len(df)
    items: list[tuple[str, str, str]] = [("flows", f"{n:,}", "")]

    if bcol:
        total = float(df[bcol].sum())
        items.append(("total volume", fmt_bytes(total), ""))
        if "totlen_fwd_pkts" in df.columns:
            items.append(("forward", fmt_bytes(df["totlen_fwd_pkts"].sum()), ""))
        if "totlen_bwd_pkts" in df.columns:
            items.append(("reverse", fmt_bytes(df["totlen_bwd_pkts"].sum()), ""))
    if "src_ip" in df.columns:
        items.append(("unique clients", f"{df['src_ip'].nunique():,}", "src_ip"))
    if "dst_ip" in df.columns:
        items.append(("unique servers", f"{df['dst_ip'].nunique():,}", "dst_ip"))
    if "timestamp" in df.columns and df["timestamp"].notna().any():
        t0, t1 = df["timestamp"].min(), df["timestamp"].max()
        span = t1 - t0
        items.append(("capture span", f"{span}", f"{t0:%Y-%m-%d %H:%M:%S} → {t1:%H:%M:%S}"))
    if "flow_duration" in df.columns:
        d = pd.to_numeric(df["flow_duration"], errors="coerce").dropna()
        if len(d):
            items.append(
                (
                    "flow duration (med)",
                    f"{d.median():,.1f} s",
                    f"mean {d.mean():,.1f} s · max {d.max():,.1f} s",
                )
            )
    if "protocol" in df.columns:
        mix = df["protocol"].value_counts()
        items.append(
            ("protocols", ", ".join(f"{proto_name(p)}: {c:,}" for p, c in mix.head(4).items()), "")
        )

    html = _cards(items)

    if "source_file" in df.columns and df["source_file"].nunique() > 1:
        per = df.groupby("source_file").agg(flows=("source_file", "size"))
        if bcol:
            per["bytes"] = df.groupby("source_file")[bcol].sum()
        if "timestamp" in df.columns:
            span = df.groupby("source_file")["timestamp"].agg(["min", "max"])
            per = per.join(span)
        rows = []
        for name, r in per.iterrows():
            cells = f"<td>{name}</td><td class='num'>{int(r['flows']):,}</td>"
            if bcol:
                cells += f"<td class='num'>{fmt_bytes(r['bytes'])}</td>"
            if "timestamp" in df.columns and pd.notna(r.get("min")):
                cells += f"<td>{r['min']:%Y-%m-%d %H:%M} → {r['max']:%H:%M:%S}</td>"
            rows.append(f"<tr>{cells}</tr>")
        head = "<th>source file</th><th class='num'>flows</th>"
        if bcol:
            head += "<th class='num'>volume</th>"
        if "timestamp" in df.columns:
            head += "<th>span</th>"
        html += f"<table style='margin-top:16px'><tr>{head}</tr>{''.join(rows)}</table>"
    return f"<section><h2>Overview</h2>{html}</section>"


def render_report(
    df: pd.DataFrame, title: str, inputs: list[Path], top_n: int, corr_sample: int
) -> str:
    bcol = bytes_column(df)
    notes: list[str] = []
    figures: list[tuple[str, go.Figure | None]] = []

    if bcol and {"src_ip", "dst_ip"} <= set(df.columns):
        figures.append(("Top talkers by volume", fig_top_talkers(df, bcol, top_n=15)))
        figures.append(
            ("Traffic flow: clients → servers → services", fig_sankey(df, bcol, top_n=top_n))
        )
        if "protocol" in df.columns and "dst_port" in df.columns:
            figures.append(("Protocol → port volume", fig_treemap(df, bcol)))
    else:
        missing_cols = [
            c
            for c in ("totlen_fwd_pkts", "totlen_bwd_pkts", "src_ip", "dst_ip")
            if c not in df.columns
        ]
        notes.append(
            "endpoint/volume sections skipped — missing column(s): " + ", ".join(missing_cols)
        )

    dist_fig, dist_missing = fig_distributions(df)
    if dist_fig is not None:
        figures.append(("Feature distributions", dist_fig))
    if dist_missing:
        notes.append("not in this CSV (e.g. produced with --fields): " + ", ".join(dist_missing))

    heat_fig, heat_note = fig_heatmap(df, max_rows=corr_sample)
    if heat_fig is not None:
        figures.append((f"Feature correlation ({heat_note})", heat_fig))
    else:
        notes.append(f"correlation heatmap skipped — {heat_note}")

    # assemble figure divs; inline plotly.js once (offline-safe), reference-free
    body = [overview_section(df, bcol)]
    for i, (sec_title, fig) in enumerate(figures):
        if fig is None:
            continue
        chart = fig.to_html(full_html=False, include_plotlyjs=(i == 0), config=PLOTLY_CONFIG)
        body.append(f"<section><h2>{sec_title}</h2>{chart}</section>")

    notes_html = ""
    if notes:
        notes_html = (
            "<section><h2>Notes</h2><ul>"
            + "".join(f"<li>{n}</li>" for n in notes)
            + "</ul></section>"
        )

    files = ", ".join(str(p) for p in inputs)
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{title}</title><style>{CSS}</style></head><body>"
        f"<header><h1>{title}</h1><div class='meta'>generated {datetime.now():%Y-%m-%d %H:%M:%S}"
        f" · {len(df):,} flows · inputs: {files}</div></header>"
        f"<main>{''.join(body)}{notes_html}</main>"
        "<footer>cicflowmeter flow report · phase 1</footer>"
        "</body></html>"
    )


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Generate a self-contained HTML report from cicflowmeter flow CSV(s).",
    )
    ap.add_argument("csvs", nargs="+", type=Path, help="flow CSV file(s) from cicflowmeter -c")
    ap.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="output HTML path (default: <first-csv-stem>_report.html)",
    )
    ap.add_argument("--title", default=None, help="report title")
    ap.add_argument(
        "--top-n",
        type=int,
        default=10,
        help="top-N endpoints/services kept in the Sankey (default: 10)",
    )
    ap.add_argument(
        "--corr-sample",
        type=int,
        default=20_000,
        help="max rows used for the correlation heatmap (default: 20000)",
    )
    args = ap.parse_args(argv)

    df = load_flows(args.csvs)
    title = args.title or "Flow report — " + (
        args.csvs[0].stem if len(args.csvs) == 1 else f"{len(args.csvs)} files"
    )

    html = render_report(df, title, args.csvs, top_n=args.top_n, corr_sample=args.corr_sample)

    out = args.output
    if out is None:
        out = (
            (Path.cwd() / "flows_report.html")
            if len(args.csvs) > 1
            else args.csvs[0].with_name(args.csvs[0].stem + "_report.html")
        )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")

    print(f"flows:   {len(df):,}")
    print(f"columns: {df.shape[1]}")
    print(f"report:  {out} ({out.stat().st_size / 1e6:.1f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
