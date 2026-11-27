# Adding a check

Every check follows the same three steps. Here's one end to end: "AWS Config recorder is on".

## 1. Write the decision as a pure function

Keep the logic free of API calls so it can be tested with plain data.

```python
# evidence_collector/collectors/aws.py
def config_recorders_off(recorders: list[dict], statuses: list[dict]) -> list[str]:
    recording = {s["name"] for s in statuses if s.get("recording")}
    return [r["name"] for r in recorders if r["name"] not in recording]
```

## 2. Call the API and return `Evidence`

```python
cfg = sess.client("config")
off = config_recorders_off(cfg.describe_configuration_recorders()["ConfigurationRecorders"],
                           cfg.describe_configuration_recorder_status()["ConfigurationRecordersStatus"])
ev.append(Evidence("aws.config.recording", "AWS Config is recording", "aws", scope,
                   FAIL if off else PASS, f"{len(off)} recorder(s) not recording.",
                   {"not_recording": off}, off))
```

Use `UNKNOWN` when the credential can't see the data, and never `PASS`.

## 3. Map it to controls and test it

```python
# evidence_collector/core.py
CONTROL_MAP["aws.config.recording"] = {"SOC 2": ["CC7.1"], "ISO 27001": ["A.8.9"]}
```

```python
# tests/test_evaluators.py
def test_config_recorders_off(self):
    self.assertEqual(aws.config_recorders_off([{"name": "default"}], []), ["default"])
```

Then add the required IAM action to [permissions.md](permissions.md) and a row to [checks.md](checks.md).
