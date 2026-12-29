"""Verify a bounded sample of the existing CICIDS2017 records with the saved detector."""

import json
from datetime import datetime, timezone
from pathlib import Path

from cf_v2.monitoring import ReplaySource, cicids_records, flow_detector
from chainforensics.model import load_detector


def main():
    model = Path("models/detector_v20260930_094917_79a45588df.joblib")
    filename = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
    matches = list(Path("data/raw").glob(f"**/{filename}"))
    if len(matches) != 1:
        raise SystemExit(f"Missing unique input {filename} under data/raw")
    csv, = matches
    detect = flow_detector(load_detector(model))
    records = list(cicids_records(csv, ReplaySource("cicids2017", csv.name), limit=64,
                                  start=datetime(2017, 7, 7, tzinfo=timezone.utc)))
    first = [event.model_dump(mode="json") for record in records for event in detect(record)]
    second = [event.model_dump(mode="json") for record in records for event in detect(record)]
    if first != second:
        raise SystemExit("Repeated predictions differed")
    print(json.dumps({"source": str(csv), "model": str(model), "rows": len(records),
                      "detections": len(first), "repeated_predictions_equal": True,
                      "kind": "CICIDS2017 compatibility smoke, not accuracy evaluation"}, indent=2))


if __name__ == "__main__":
    main()
