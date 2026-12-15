import schema from "../ggr-schema.json" with { type: "json" };

export function completionsAt(source, offset) {
  const before = source.slice(0, offset);
  const stack = [];
  let start = 0;
  for (const token of before.matchAll(/#[^\n]*|"(?:\\.|[^"\\])*"?|[{};]/g)) {
    if (token[0] === "{") {
      stack.push(before.slice(start, token.index).replace(/#[^\n]*/g, "").trim());
      start = token.index + 1;
    } else if (token[0] === "}") {
      stack.pop();
      start = token.index + 1;
    } else if (token[0] === ";") {
      start = token.index + 1;
    }
  }
  const statement = before.slice(start).replace(/^(?:\s|#[^\n]*\n)*/, "");
  const block = stack.at(-1) || "";
  const event = /^(?:Match|Exclude|Next)\s+(\w+)$/.exec(block)?.[1];
  const predicate = /^(\w+(?:\.\w+)?)\s*=\s*(.*)$/.exec(statement);
  let options = [];
  let prefix = statement;
  if (event && schema[event]) {
    const { fields, operations } = schema[event];
    if (!predicate) options = Object.keys(fields);
    else {
      const [, field, value] = predicate;
      prefix = value.match(/(?:"?[\w.-]*)$/)[0];
      if (field === "operation") {
        options = operations.map((name) => `"${name}"`);
        if (!value && !block.startsWith("Exclude ") && operations.length > 1) {
          options.push(`["${operations[0]}" && "${operations[1]}"]`);
        }
      }
      else if (fields[field] === "BOOL") options = ["true", "false"];
      else if (fields[field] === "INTEGER") options = ["0"];
      else if (fields[field]) options = ['""'];
    }
  } else if (block === "Metadata") {
    const value = /^(severity|confidence|mitre)\s+(.*)$/.exec(statement);
    if (value) {
      prefix = value[2];
      options = value[1] === "mitre" ? ['["T1059"]'] :
        value[1] === "severity" ? ["info", "low", "medium", "high", "critical"] :
          ["low", "medium", "high"];
    } else {
      const metadata = before.slice(before.lastIndexOf("{", offset) + 1, start);
      options = ["id", "author", "severity", "confidence", "mitre"].filter(
        (key) => !new RegExp(`(?:^|;)\\s*${key}\\s`).test(metadata)
      );
    }
  } else if (block === "Action") options = ["alert", "block"];
  else if (/^(Match|Exclude|Next)\s/.test(statement)) {
    prefix = statement.replace(/^\w+\s+/, "");
    options = Object.keys(schema);
  } else options = stack.length ? ["Metadata", "Match", "Exclude", "Next", "Action"] : ["version", "rule"];
  const suffix = source.slice(offset).match(/^[\w.-]*/)[0];
  const closingQuote = prefix.startsWith('"') && source[offset + suffix.length] === '"';
  return {
    items: options.filter((item) => item.startsWith(prefix) || item.replace(/^"/, "").startsWith(prefix)),
    replaceStart: offset - prefix.length,
    replaceEnd: offset + suffix.length + Number(closingQuote),
  };
}
