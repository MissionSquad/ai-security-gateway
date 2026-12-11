"""Send one synthetic failed sign-in and a count to the Collector over OTLP/HTTP."""
import json
import time
import urllib.error
import urllib.request
import uuid


def export(signal, group, records, items):
    resource = {"attributes": [{"key": "service.name", "value": {"stringValue": "example-auth"}}]}
    payload = {"resource" + group: [{"resource": resource, "scope" + group: [{records: items}]}]}
    request = urllib.request.Request(
        "http://otel-gateway:4318/v1/" + signal,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    for attempt in range(30):
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                print(signal, response.status, flush=True)
                return
        except (urllib.error.URLError, TimeoutError):
            if attempt == 29:
                raise
            time.sleep(2)


now = time.time_ns()
ids = {"traceId": uuid.uuid4().hex, "spanId": uuid.uuid4().hex[:16]}
export("logs", "Logs", "logRecords", [{
    **ids, "timeUnixNano": str(now), "severityNumber": 17, "severityText": "ERROR",
    "body": {"stringValue": "Example sign-in denied"},
}])
export("traces", "Spans", "spans", [{
    **ids, "name": "example.sign_in", "startTimeUnixNano": str(now - 1000000),
    "endTimeUnixNano": str(now), "status": {"code": 2, "message": "Sign-in denied"},
}])
export("metrics", "Metrics", "metrics", [{
    "name": "example.sign_in.denied", "gauge": {"dataPoints": [{"timeUnixNano": str(now), "asInt": "1"}]},
}])
