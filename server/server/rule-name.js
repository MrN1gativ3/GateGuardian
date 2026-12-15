const STEM = /^[A-Za-z0-9][A-Za-z0-9._-]{0,123}$/;

export function normalizeRuleName(name) {
  if (typeof name !== "string") return "";
  const stem = name.trim().replace(/\.ggr$/i, "");
  return STEM.test(stem) && !/\.ggr$/i.test(stem) ? `${stem}.ggr` : "";
}
