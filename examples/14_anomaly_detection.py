"""Statistical anomaly detection on run history: robust z-score, IQR, EWMA and change points."""

from wisen_sparkforensics.anomalies import change_points, detect, ewma_anomalies

durations_s = [610, 598, 605, 620, 601, 597, 612, 608, 603, 615]
for label, value in (("today", 1340), ("normal day", 618)):
    anomaly = detect("duration_s", durations_s, value)
    print(f"{label}: {anomaly.explanation if anomaly else 'no anomaly'}")

shuffle_gb = [12.0] * 12 + [31.0] * 8
print("change points:", [(c.index, round(c.before_mean, 1), round(c.after_mean, 1)) for c in change_points(shuffle_gb)])
print("EWMA outliers:", [a.index for a in ewma_anomalies("gc_ratio", [0.05] * 15 + [0.4] + [0.05] * 3)])
