// Keep batch acknowledgements intact so retried uploads remain idempotent.
export function startHuntRetention(app, db, configured = process.env.GG_HUNT_RETENTION_DAYS ?? "7",
                                  recordLimit = process.env.GG_HUNT_MAX_RECORDS ?? "100000") {
  const days = Number(configured);
  const maxRecords = Number(recordLimit);
  if (!/^\d+$/.test(String(configured)) || !Number.isSafeInteger(days) || days < 0 || days > 3650) {
    throw new Error("GG_HUNT_RETENTION_DAYS must be an integer from 0 to 3650");
  }
  if (!/^\d+$/.test(String(recordLimit)) || !Number.isSafeInteger(maxRecords) ||
      maxRecords < 1 || maxRecords > 10_000_000) {
    throw new Error("GG_HUNT_MAX_RECORDS must be an integer from 1 to 10000000");
  }
  const prune = db.prepare(
    `DELETE FROM agent_events WHERE id IN (
       SELECT id FROM agent_events WHERE record_class='event' AND received_at < ?
       ORDER BY received_at, id LIMIT 5000
     )`
  );
  const cap = db.prepare(
    `DELETE FROM agent_events
     WHERE record_class='event' AND id <= (
       SELECT id FROM agent_events WHERE record_class='event'
       ORDER BY id DESC LIMIT 1 OFFSET ?
     )`
  );
  function sweep() {
    try {
      const expired = days ? prune.run(Date.now() - days * 86_400_000).changes : 0;
      const overflow = cap.run(maxRecords).changes;
      if (expired || overflow) app.log.info({ expired, overflow }, "Hunt retention applied");
    } catch (err) {
      app.log.error({ err }, "Could not expire Hunt events");
    }
  }
  sweep();
  const timer = setInterval(sweep, 60_000);
  timer.unref();
  app.addHook("onClose", async () => clearInterval(timer));
}
