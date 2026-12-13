import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `import yaml
data = yaml.safe_load(open("config.yaml"))`;

test("a safe loader produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("Y001 flags unguarded yaml.load", () => {
  assert.equal(hit(`data = yaml.load(open("config.yaml"))`, "Y001"), 1);
  assert.equal(hit(clean(), "Y001"), 0);
});

test("Y002 flags python object tags", () => {
  assert.equal(hit(`value: !!python/object:os.system [x]`, "Y002"), 1);
  assert.equal(hit(clean(), "Y002"), 0);
});

test("Y003 flags Ruby unsafe load", () => {
  assert.equal(hit(`data = YAML.load(File.read("a.yml"))`, "Y003"), 1);
  assert.equal(hit(`data = YAML.safe_load(File.read("a.yml"), permitted_classes: [])`, "Y003"), 0);
});

test("Y004 flags js-yaml default load", () => {
  assert.equal(hit(`import yaml from 'js-yaml'\nconst doc = yaml.load(src)`, "Y004"), 1);
  assert.equal(hit(clean(), "Y004"), 0);
});

test("Y005 flags Go unmarshal into interface", () => {
  assert.equal(hit(`var v interface{}\nyaml.Unmarshal(data, &v)`, "Y005"), 1);
  assert.equal(hit(clean(), "Y005"), 0);
});

test("Y006 flags PHP parse", () => {
  assert.equal(hit(`$data = Yaml::parse($input);`, "Y006"), 1);
  assert.equal(hit(clean(), "Y006"), 0);
});

test("Y007 flags anchor/alias bombs", () => {
  assert.equal(hit(`a: &x [1]\nb: *x\nc: *x\nd: *x`, "Y007"), 1);
  assert.equal(hit(clean(), "Y007"), 0);
});

test("Y008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "Y008"), 1);
  assert.equal(hit(clean(), "Y008"), 0);
});

test("commented lines stay silent", () => {
  assert.equal(hit(`# data = yaml.load(open("x"))`, "Y001"), 0);
  assert.equal(hit(`// $d = Yaml::parse($i);`, "Y006"), 0);
});

test("one file can raise several findings", () => {
  const bad = `data = yaml.load(open("c.yaml"))\nvalue: !!python/object:os.system [x]\n# EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("Y001"));
  assert.ok(rules.includes("Y002"));
  assert.ok(rules.includes("Y008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`data = yaml.load(open("c.yaml"))`));
  assert.match(text, /Y001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["Y001", "Y002", "Y003", "Y004", "Y005", "Y006", "Y007", "Y008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
