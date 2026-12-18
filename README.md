# Sentinel Web Audit

Owner-authorized security-header review and offline defensive reporting.

**Python 3.10+ · No runtime dependencies · Offline-first · JSON / CSV / Markdown / HTML**

## Why use it?

Run an offline security-header policy evaluation on saved responses; export findings with severity and remediation. The separate verified-origin auditor performs only a challenge request and HEAD request. The local lab demonstrates parameterized SQL, frame policy and rate-limit concepts.

## Quick start

```bash
git clone https://github.com/Madi007234/sentinel-web-audit.git
cd sentinel-web-audit
python app.py examples/sample.json
python app.py examples/sample.json --format html --output report.html
```

Open `report.html` in any browser. The report includes summary metrics and a searchable table; it requires no server or JavaScript libraries.

## Example input

```json
{
  "origin": "https://example.test",
  "headers": {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin"
  }
}
```

## CLI reference

| Option | Purpose |
| --- | --- |
| `FILE` | JSON input with the structure shown above |
| `--format json\|csv\|markdown\|html` | Select format (default JSON) |
| `--output PATH` | Write locally instead of printing |
| `--strict` | Exit 2 when actionable findings exist; invalid input exits 1 |

## Architecture

```mermaid
flowchart LR
    A[JSON input] --> B[Domain validation]
    B --> C[Analysis engine]
    C --> D[Structured result]
    D --> E[JSON / CSV / Markdown / HTML]
```

`app.py` handles arguments, `sentinel_web_audit/engine.py` owns domain rules, `reporting.py` renders results, and `tests/` exercises correctness and failure cases.

## Example report

[Open the generated demonstration report](examples/demo.html) (download and open locally). All example data is synthetic.

## Development

```bash
python -m unittest discover -s tests -v
```

## Assumptions and limitations

Not an exploit engine or comprehensive vulnerability scanner. The live mode only checks a public HTTPS origin after verifying a challenge token; no crawling, authentication attempts, destructive tests or payload delivery. The local laboratory is illustrative, not proof of live protection.

## Contributing

Open an issue describing a reproducible example, expected result, and actual result. Add a test for domain changes; never include credentials or private data.

## Project status

Version 0.2.0 is an educational, AI-assisted portfolio prototype. It is not a certified or production-grade product. Test on representative inputs before use.

## Verified origin and local lab

Run only on domains you administer. Generate a token, publish it at the well-known path, and supply it to the auditor. Remove the token afterward.

```bash
python verified_origin.py challenge
python verified_origin.py audit https://your-site.example TOKEN
python verified_origin.py lab
```

The remote mode is limited to two requests and rejects private IPs and redirects.


## Local summary / Сводка

Counts high-severity review items in saved headers. The offline test reads a local fixture and does not contact any host.

Показывает число важных замечаний в сохранённых заголовках. Тест читает локальный файл без сетевых запросов.

Install Python 3.10 or newer and open a terminal from the repository directory.
Установи Python 3.10 или новее и открой терминал в папке репозитория.

**Windows (PowerShell):**

```powershell
py -3 app.py examples/sample.json --format html --output report.html
py -3 -m unittest discover -s tests -p test_passive_report.py -v
```

**Linux and macOS:**

```bash
python3 app.py examples/sample.json --format html --output report.html
python3 -m unittest discover -s tests -p test_passive_report.py -v
```

Open report.html in a browser. Открой report.html в браузере. Если Windows не узнаёт команду py, попробуй python.
