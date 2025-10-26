import dash
from dash import dcc, html, dash_table
from dash.dependencies import Input, Output, State
import plotly.graph_objs as go
import pyshark
import threading
import asyncio
import pandas as pd
from collections import deque
import time

# Initialize Dash app
app = dash.Dash(__name__)
packets_data = []
packet_count = {"incoming": 0, "outgoing": 0}
time_series = deque(maxlen=30)
protocol_counts = {}
packet_sizes = []
packet_no = 0
start_time = time.time()
congestion_control_active = False
congestion_phase_log = deque(maxlen=30)

# Live packet capture
def capture_live_packets():
    global packet_no
    asyncio.set_event_loop(asyncio.new_event_loop())
    capture = pyshark.LiveCapture(interface="Wi-Fi")
    for packet in capture.sniff_continuously():
        try:
            src = packet.ip.src
            dst = packet.ip.dst
            protocol = packet.highest_layer
            length = int(packet.length)
            timestamp = time.time() - start_time

            packet_no += 1
            packets_data.append({
                "Packet No.": packet_no,
                "Timestamp": timestamp,
                "Source IP": src,
                "Destination IP": dst,
                "Protocol": protocol,
                "Length": length
            })

            if "192.168" in src:
                packet_count["outgoing"] += 1
            else:
                packet_count["incoming"] += 1

            time_series.append((timestamp, length))
            protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1
            packet_sizes.append(length)
        except:
            continue

threading.Thread(target=capture_live_packets, daemon=True).start()

app.layout = html.Div([
    html.H1("TCP/IP Packet Analyzer", style={"textAlign": "center"}),
    html.Div([
        html.H3("Live Packet Table"),
        dash_table.DataTable(
            id="packet-table",
            columns=[
                {"name": "Packet No.", "id": "Packet No."},
                {"name": "Timestamp", "id": "Timestamp"},
                {"name": "Source IP", "id": "Source IP"},
                {"name": "Destination IP", "id": "Destination IP"},
                {"name": "Protocol", "id": "Protocol"},
                {"name": "Length", "id": "Length"}
            ],
            style_table={"overflowX": "auto"},
            page_size=10
        )
    ], style={"padding": "10px", "border": "1px solid black"}),

    html.Div([
        html.H3("Live Packet Counts"),
        html.Div(id="packet-count-display", style={"fontSize": "20px", "textAlign": "center"}),
    ], style={"padding": "10px", "border": "1px solid black"}),

    html.Div([
        html.H3("Real-Time Network Throughput"),
        dcc.Graph(id="network-speed-graph"),
        dcc.Interval(id="interval-component", interval=1000, n_intervals=0)
    ], style={"padding": "10px", "border": "1px solid black"}),

    html.Div([
        html.H3("Live Packet Trend"),
        dcc.Graph(id="live-line-graph"),
    ], style={"padding": "10px", "border": "1px solid black"}),

    html.Div([
        html.H3("Protocol Distribution"),
        dcc.Graph(id="protocol-pie-chart"),
    ], style={"padding": "10px", "border": "1px solid black"}),

    html.Div([
        html.H3("Packet Size Distribution"),
        dcc.Graph(id="packet-size-histogram"),
    ], style={"padding": "10px", "border": "1px solid black"}),

    html.Div([
        html.H3("Congestion Detection & Control"),
        html.Div(id="congestion-alert", style={"fontSize": "22px", "textAlign": "center", "fontWeight": "bold"}),
        html.Div([
            html.H4("Real-Time Throughput (kbps)"),
            dcc.Graph(id="congestion-throughput-graph")
        ], style={"padding": "10px", "border": "1px solid black"}),
        html.Div([
            html.H4("Congestion Control Visualization"),
            html.Div(id="congestion-progress-bar-container", style={"width": "100%", "height": "25px", "backgroundColor": "#e0e0e0", "borderRadius": "5px", "overflow": "hidden"}),
            html.Div(id="congestion-progress-bar", style={"height": "100%", "width": "0%", "backgroundColor": "green", "transition": "width 1s"}),
            html.Div(id="congestion-led-display", style={"fontSize": "24px", "textAlign": "center"})
        ], style={"padding": "10px", "border": "1px solid black"})
    ], style={"padding": "10px", "border": "1px solid black", "backgroundColor": "#f9f9f9"})
])

@app.callback(
    [
        Output("packet-table", "data"),
        Output("network-speed-graph", "figure"),
        Output("live-line-graph", "figure"),
        Output("protocol-pie-chart", "figure"),
        Output("packet-size-histogram", "figure"),
        Output("packet-count-display", "children"),
        Output("congestion-alert", "children"),
        Output("congestion-alert", "style"),
        Output("congestion-throughput-graph", "figure"),
        Output("congestion-led-display", "children"),
        Output("congestion-progress-bar", "style")
    ],
    [Input("interval-component", "n_intervals")],
    [State("packet-table", "data")]
)
def update_dashboard(n, table_data):
    global congestion_control_active

    if not packets_data:
        return [], go.Figure(), go.Figure(), go.Figure(), go.Figure(), "Incoming: 0 | Outgoing: 0", "", {}, go.Figure(), "", {"width": "0%"}

    df = pd.DataFrame(packets_data[-10:])
    timestamps, sizes = zip(*time_series) if time_series else ([], [])
    speeds_kbps = [(s * 8) / 1024 for s in sizes]

    throughput_fig = go.Figure()
    throughput_fig.add_trace(go.Scatter(x=timestamps, y=speeds_kbps, mode="lines", name="Throughput"))
    throughput_fig.update_layout(title="Network Throughput", xaxis_title="Time", yaxis_title="kbps", yaxis=dict(range=[0, max(speeds_kbps) if speeds_kbps else 1]))

    line_fig = go.Figure()
    if time_series:
        cumulative = [sum(sizes[:i+1]) for i in range(len(sizes))]
        line_fig.add_trace(go.Scatter(x=timestamps, y=cumulative, mode="lines+markers"))
    line_fig.update_layout(title="Packet Trend", xaxis_title="Time", yaxis_title="Total Packets")

    protocol_fig = go.Figure()
    if protocol_counts:
        protocol_fig.add_trace(go.Pie(labels=list(protocol_counts.keys()), values=list(protocol_counts.values()), hole=0.3))
    protocol_fig.update_layout(title="Protocol Distribution")

    packet_size_fig = go.Figure()
    if packet_sizes:
        packet_size_fig.add_trace(go.Histogram(x=packet_sizes, nbinsx=20))
    packet_size_fig.update_layout(title="Packet Size Distribution", xaxis_title="Size", yaxis_title="Count")

    packet_count_text = f"Incoming: {packet_count['incoming']} | Outgoing: {packet_count['outgoing']}"

    avg_packet_rate = len(sizes) / (timestamps[-1] - timestamps[0]) if len(sizes) > 1 else 0
    avg_packet_size = sum(sizes) / len(sizes) if sizes else 0
    avg_speed = sum(speeds_kbps[-5:]) / 5 if len(speeds_kbps) >= 5 else (sum(speeds_kbps) / len(speeds_kbps)) if speeds_kbps else 0

    if avg_packet_rate < 5 and avg_packet_size < 1400 and avg_speed < 90:
        alert = "🟢 Normal Traffic"
        style = {"color": "green"}
        led_display = "✅ No Congestion"
        congestion_level = 0
        progress_bar_style = {"width": "0%", "backgroundColor": "green"}
        congestion_phase_log.append(("green", timestamps[-1]))
        congestion_control_active = False
    elif 5 <= avg_packet_rate < 7 or 1400 <= avg_packet_size < 1800 or 90 <= avg_speed < 120:
        alert = "🟡 Moderate Congestion"
        style = {"color": "orange"}
        led_display = "⚠️ Moderate Congestion"
        congestion_level = 50
        progress_bar_style = {"width": "50%", "backgroundColor": "orange"}
        congestion_phase_log.append(("orange", timestamps[-1]))
        congestion_control_active = False
    else:
        alert = "🔴 High Congestion - Throttling Active!"
        style = {"color": "red"}
        led_display = "❌ High Congestion - Throttling"
        congestion_level = 100
        progress_bar_style = {"width": "100%", "backgroundColor": "red"}
        congestion_phase_log.append(("red", timestamps[-1]))
        congestion_control_active = True

    colors = {"green": "green", "orange": "orange", "red": "red"}
    congestion_throughput_fig = go.Figure()

    for i in range(1, len(congestion_phase_log)):
        prev_color, prev_time = congestion_phase_log[i-1]
        curr_color, curr_time = congestion_phase_log[i]
        relevant_speeds = [speed for t, speed in zip(timestamps, speeds_kbps) if prev_time <= t <= curr_time]
        relevant_times = [t for t in timestamps if prev_time <= t <= curr_time]
        if relevant_times and relevant_speeds:
            congestion_throughput_fig.add_trace(go.Scatter(
                x=relevant_times,
                y=relevant_speeds[:len(relevant_times)],
                mode="lines+markers",
                line=dict(color=colors.get(prev_color, "gray")),
                name=f"{prev_color.upper()} Phase"
            ))

    congestion_throughput_fig.update_layout(title="Congestion Build-up & Control", xaxis_title="Time", yaxis_title="Throughput (kbps)", yaxis=dict(range=[0, max(speeds_kbps) if speeds_kbps else 1]))

    return df.to_dict("records"), throughput_fig, line_fig, protocol_fig, packet_size_fig, packet_count_text, alert, style, congestion_throughput_fig, led_display, progress_bar_style

if __name__ == "__main__":
    app.run_server(debug=True)
