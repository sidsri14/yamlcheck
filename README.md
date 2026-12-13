# yamlcheck

Audit YAML-handling text for the shapes that become unsafe deserialization:
unguarded `yaml.load`, `!!python/object` tags, Ruby `YAML.load`, js-yaml
default-schema loads, Go `Unmarshal` into `interface{}`, PHP `Yaml::parse`,
anchor/alias bombs, and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/yamlcheck.js check <file>
node bin/yamlcheck.js check <file> --json --fail-on-high
node bin/yamlcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| Y001 | high | Python `yaml.load(` with no safe loader vocabulary |
| Y002 | high | `!!python/object`, `!ruby/object`, `!php/object` tags |
| Y003 | high | Ruby `YAML.load(` / `Psych.load(` with no `safe_load` / permitted classes |
| Y004 | medium | js-yaml `yaml.load(` with no `SAFE_SCHEMA` / schema option |
| Y005 | medium | Go `yaml.Unmarshal` into `interface{}` / `map[interface...]` |
| Y006 | medium | PHP `yaml_parse(` / `Yaml::parse(` |
| Y007 | low | anchor plus 3+ aliases (expansion shape) |
| Y008 | low | file declares itself an example |

A `#` or `//` comment, or `yamlcheck:ignore`, exempts line-scoped rules;
safe-loader vocabulary (`safe_load`, `SafeLoader`, `SAFE_SCHEMA`,
`permitted_classes`, `KnownFields(true)`) exempts the file-scoped ones.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/yamlcheck.js check examples/sloppy.yaml
score=78 high=2 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (safe loaders stay
silent, commented lines stay silent), multi-finding aggregation, scoring
and formatting.

## Limits

- Reads text with line-scoped regexes — no parser, no construction, no network.
- Cannot know what a gateway, WAF, or hardened library default already
  blocks upstream.
- A clean report means no obvious unsafe shape, not "loading is safe".

## License

MIT
