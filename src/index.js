// Audit YAML-handling text — code, configs, fixtures — for the patterns
// that become arbitrary code execution via deserialization.
//
// YAML fails in boring, repeatable ways: an unguarded load() that builds
// whatever tags the document names, language-specific object tags
// (!!python/object, !ruby/object), a js-yaml load with the default schema,
// Go unmarshal into interface{}, PHP parse with no flags, and anchor/alias
// bombs that expand a small file into gigabytes.
//
// It reads text with line-scoped regexes — no parser, no construction, no
// network. A safe loader (SafeLoader, safe_load, SAFE_SCHEMA, permitted
// classes) or an exempt marker suppresses the finding. The README says so
// plainly: a clean report means "no obvious unsafe shape", not "loading
// is safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /yamlcheck:ignore|intentional|exempt/i.test(line);
const safeVocab = (text) => /safe_?load|SafeLoader|SafeConstructor|permitted_?classes|SAFE_SCHEMA|FAILSAFE_SCHEMA|CoreSchema|-DisallowUnknownFields|KnownFields\s*\(\s*true\s*\)|PARSE_EXCEPTION_ON_INVALID_TYPE/i.test(text);

export const RULES = [
  {
    id: "Y001",
    severity: "high",
    title: "Unguarded Python yaml.load",
    test(ctx) {
      if (safeVocab(ctx.text)) return null;
      const lines = linesWith(ctx.text, /yaml\s*\.\s*load\s*\(/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use yaml.safe_load() or yaml.load(..., Loader=yaml.SafeLoader); never call yaml.load() with the default full Loader on untrusted input.",
  },
  {
    id: "Y002",
    severity: "high",
    title: "Language-specific object tag",
    test(ctx) {
      const lines = linesWith(ctx.text, /!!?python\/(object|module|name)|!ruby\/object|!php\/object|!perl\/object/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Strip language-specific tags from untrusted YAML; only the safe schema scalars/sequences/maps should ever load.",
  },
  {
    id: "Y003",
    severity: "high",
    title: "Unsafe Ruby YAML/Psych load",
    test(ctx) {
      if (/safe_?load|safe:\s*true|permitted_?classes/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /(YAML|Psych)\s*\.\s*load\s*\(/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use YAML.safe_load with permitted_classes / permitted_symbols; plain YAML.load deserializes arbitrary Ruby objects.",
  },
  {
    id: "Y004",
    severity: "medium",
    title: "js-yaml load with default schema",
    test(ctx) {
      if (!/js-?yaml|from\s+['"]yaml['"]|require\s*\(\s*['"]js-yaml['"]\)/i.test(ctx.text)) return null;
      if (/SAFE_SCHEMA|FAILSAFE_SCHEMA|CORE_SCHEMA|schema\s*:/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /(yaml|yml|jsyaml)\s*\.\s*load\s*\(/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")} (js-yaml load with no safe schema)` : null;
    },
    fix: "Pass { schema: yaml.SAFE_SCHEMA } (or FAILSAFE_SCHEMA) to js-yaml load; the default schema builds custom types.",
  },
  {
    id: "Y005",
    severity: "medium",
    title: "Go yaml.Unmarshal into untyped shape",
    test(ctx) {
      if (!/yaml\s*\.\s*Unmarshal/i.test(ctx.text)) return null;
      if (/KnownFields\s*\(\s*true\s*\)|Strict\s*\(\s*\)|UnmarshalStrict/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /interface\s*\{\s*\}|map\s*\[\s*interface/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")} (unmarshal target is untyped)` : null;
    },
    fix: "Unmarshal into a typed struct (and Decoder.KnownFields(true)); interface{}/map[interface{}] accepts whatever the document declares.",
  },
  {
    id: "Y006",
    severity: "medium",
    title: "PHP YAML parse",
    test(ctx) {
      const lines = linesWith(ctx.text, /yaml_parse\s*\(|Yaml\s*::\s*parse\s*\(/);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !/PARSE_EXCEPTION|ND_PARSE|PARSE_OBJECT_FOR_MAP/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")} (PHP YAML parse)` : null;
    },
    fix: "Parse with Yaml::PARSE_EXCEPTION_ON_INVALID_TYPE and object support off; audit any !php/object tags out of the input.",
  },
  {
    id: "Y007",
    severity: "low",
    title: "Anchor/alias expansion shape",
    test(ctx) {
      const anchors = linesWith(ctx.text, /&\w+/);
      const aliases = linesWith(ctx.text, /\*\w+/);
      if (anchors.length < 1 || aliases.length < 3) return null;
      const real = aliases.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length >= 3 ? `anchor(s) line(s) ${anchors.slice(0, 3).join(", ")} reused by alias line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Cap anchor expansion (or reject aliases) for untrusted YAML; repeated aliases turn kilobytes into gigabytes (billion-laughs for YAML).",
  },
  {
    id: "Y008",
    severity: "low",
    title: "Example marker suggests fixture, not live parsing",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (YAML|PAYLOAD)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "yamlcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `yamlcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
