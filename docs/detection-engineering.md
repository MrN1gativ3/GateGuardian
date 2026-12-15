# Writing detections with GGR

GateGuardian Rule Language (GGR) uses `.ggr` files. Each file starts with
`version 1;`. Give every rule a unique name and metadata ID. Start with an
`alert` action, then test the intended behavior and routine activity that
should stay quiet.

## Write your first file detection

Save this as `rules/custom/demo-write.ggr`, or enter it in the dashboard
**Rules → New rule** editor.

```ggr
version 1;

rule DEMO_FILE_WRITE {
    Metadata {
        id "GGR-LOCAL-0001";
        author "Local administrator";
        severity info;
        confidence high;
        mitre [];
    }
    Match file {
        operation = "write";
        file.path = "/var/tmp/gateguardian-rule-demo.txt";
        file.name = "gateguardian-rule-demo.txt";
    }
    Action { alert; }
}
```

A file write match can represent a permission check. Inspect the alert
outcome before drawing conclusions about whether the write completed.

## Choose useful predicates

| Sensor | Example predicates | What to check |
| --- | --- | --- |
| File | `operation = "rename";` and `file.path = "/var/tmp/example-*";` | Use both a relevant path and a filename when they identify the object more precisely. |
| Process | `operation = "exec";` and `process.path = "/tmp/example-tool";` | A process name alone can match routine administrative activity. |
| Network | `operation = "connect";` and `network.destination_port = 9443;` | Add process context or a known destination where possible. A port alone is often shared. |

Different fields in a block are joined with AND. A list such as
`operation = ["create", "write"];` matches either operation. The `*`
wildcard matches zero or more characters and can span path separators.
Fields that the sensor could not capture cannot satisfy a predicate.

An `Exclude` block uses the same field syntax. Add a narrowly scoped
exclusion when you can identify expected activity precisely. An ordered
`Next` block adds a required stage. For example, follow a file write with a
process execution against the same staged executable, then a network
connection observed from that execution. GateGuardian uses internal file
and process identity to join the stages. See the
[language reference](rule-language.md) for syntax, fields, and operation sets.

## Validate, sign, and check live

1. Use **Validate and save** in the Rules editor. From a source checkout, use
   `agent/rules/ggrcheck rules/custom/demo-write.ggr`. In a release bundle,
   the validator is `agent/ggrcheck`.
2. Enable the intended rules, then use **Sign enabled**. Download the pack
   and public key from **Signing history**. The enabled selection controls
   what is included in the pack.
3. Verify and install the signed pack on a test endpoint using the
   [signed pack guide](rule-packs.md).
4. For the file example, create a new file with
   `(set -C; printf 'GateGuardian test\n' > /var/tmp/gateguardian-rule-demo.txt)`.
   Verify `GGR-LOCAL-0001` appears in **Alerts**. Use a different filename
   for the negative check and confirm it produces no match for this rule.
   Remove the test file after the run.
5. Use the alert details to inspect captured evidence and the reported pack
   revision. Use **Investigate in Hunt** for related telemetry when available.

Use [shipped rules](../rules/builtin/) and [examples](../rules/examples/) as a
starting point. Keep blocking rules scoped to cases the compiler can enforce.
