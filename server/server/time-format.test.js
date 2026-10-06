import assert from "node:assert/strict";
import test from "node:test";

import {
  formatSinceBoot,
  offsetFrom,
  wallClockAt,
} from "../src/api.js";

// The sensors stamp events with CLOCK_MONOTONIC: nanoseconds since boot. The
// dashboard used to print that number verbatim (301401776793204), which nobody
// can read, so the conversions have to be exact and have to survive counters
// larger than Number.MAX_SAFE_INTEGER (~104 days of uptime).

test("a monotonic counter renders as time since boot", () => {
  assert.equal(formatSinceBoot("301401776793204"), "3d 11h 43m 21.776s");
  // Values below a day drop the unused leading units.
  assert.equal(formatSinceBoot("5000000000"), "5.000s");
  assert.equal(formatSinceBoot("65432100000"), "1m 5.432s");
  // Numbers arrive as strings from SQLite and as numbers from the API.
  assert.equal(formatSinceBoot(5000000000), "5.000s");
});

test("counters past Number.MAX_SAFE_INTEGER keep their precision", () => {
  // Parsed through Number this would land on a rounded value and report
  // ~115740740 days instead of 115740 days.
  assert.equal(
    formatSinceBoot("9999999999999999999"),
    "115740d 17h 46m 39.999s",
  );
});

test("values that are not monotonic readings are rejected", () => {
  assert.equal(formatSinceBoot(""), null);
  assert.equal(formatSinceBoot(undefined), null);
  assert.equal(formatSinceBoot(null), null);
  assert.equal(formatSinceBoot("not-a-number"), null);
  assert.equal(formatSinceBoot("-1000000"), null);
});

test("a monotonic reading maps back onto wall clock", () => {
  const alert = { ts: 1700000000000, monotonic_ns: "300000000000" };
  // 2.4s before the event: shift the monotonic delta onto the wall timestamp.
  assert.equal(wallClockAt(alert, "297600000000"), 1699999997600);
  // The event itself maps to its own wall time.
  assert.equal(wallClockAt(alert, alert.monotonic_ns), alert.ts);
});

test("wall clock mapping refuses incomplete inputs", () => {
  assert.equal(wallClockAt(null, "1000"), null);
  assert.equal(wallClockAt({}, "1000"), null);
  assert.equal(wallClockAt({ ts: 1, monotonic_ns: "abc" }, "1000"), null);
  assert.equal(wallClockAt({ ts: NaN, monotonic_ns: "1" }, "1"), null);
});

test("timeline offsets read as distances from the match", () => {
  const alert = { ts: 1700000000000, monotonic_ns: "300000000000" };
  assert.equal(offsetFrom(alert, "297596000000"), "2.404s before match");
  assert.equal(offsetFrom(alert, "302000000000"), "2.000s after match");
  assert.equal(offsetFrom(alert, "300000000000"), "at match");
  // Sub-millisecond skew still reads as "at match" rather than noise.
  assert.equal(offsetFrom(alert, "300000400000"), "at match");
  assert.equal(offsetFrom(alert, "garbage"), null);
});
