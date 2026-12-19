# PhishGuard ML

A local-first phishing URL **research and education** toolkit based on the project **Enhancing Cybersecurity Through Machine Learning for Threat Prediction and Detection**. It uses machine learning to compare URL patterns without visiting sites, resolving domains, or executing remote content.

> **Do not use this as a security gateway or definitive verdict.** The automatically generated dataset is synthetic, uses reserved fictional `.test` domains, and has no real-world threat coverage. A benign-like prediction never means a link is safe.

## What it does

- Compares Logistic Regression, Linear SVM, Gradient Boosting and a hard-voting ensemble.
- Uses character n-gram and structural URL features.
- Keeps URL credentials, query values and fragments out of text features.
- Displays model votes and independent structural warning signs; neither is a calibrated probability.
- Uses grouped holdouts to keep a hostname (or an explicitly supplied group) from appearing in train and test.
- Provides a responsive dashboard, up to 100 URL batch analysis, and JSON report export.
- Never sends submitted URLs to external services or stores a scan history.

## Quick start (VS Code / PowerShell)

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe train.py
.venv\Scripts\python.exe app.py
```

Open **http://127.0.0.1:8001**, click **Use fictional example**, then **Analyze URL**.

On macOS/Linux:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python train.py
python app.py
```

## API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | /api/health | Model availability |
| POST | /api/scan | Analyze one URL without opening it |
| POST | /api/batch | Analyze up to 100 URLs |
| GET | /api/metrics | Evaluation report |

Example with a fictional address (the API parses the string locally):

```bash
curl -X POST http://127.0.0.1:8001/api/scan -H "Content-Type: application/json" -d '{"url":"https://docs.example.test/guide"}'
```

Training creates `data/demo_urls.csv` if missing; generated data stays outside version control. The interactive API explorer is at `/docs`. Reports intentionally do not echo submitted URLs. No external API keys are needed.

## Evaluation

The default generated demo contains 720 fictional labeled URLs across 120 hostname groups. The deterministic holdout has 180 URLs across 30 groups, with zero group overlap. The model's results only reflect synthetic patterns, not deployed security effectiveness. See [model card](docs/MODEL_CARD.md) and [measured output](docs/evaluation.json).

## Bring your own dataset

Use a permissioned and privacy-reviewed CSV with columns `url,type`, where labels are `benign` or `phishing`. An optional `group` column should group related domains or campaigns using a reliable method. The default grouping is exact hostname, not registrable domain. Keep confidential URLs or production logs outside the repository.

```bash
python train.py --dataset path/to/clean.csv --dataset-kind user-supplied
```

A production study requires recent external holdouts, related-domain/campaign grouping, temporal evaluation, false positive analysis and ongoing monitoring. The project never retrieves webpages and will miss threats hidden in page content, redirects, or newly registered domains.

## Tests and Docker

```bash
python train.py
python -m unittest discover -s tests -v
docker build -t phishguard-ml .
docker run --rm -p 127.0.0.1:8001:8001 phishguard-ml
```

The GitHub Actions workflow trains the fictional demo and runs the automated API tests. Docker configuration is supplied but not tested here. Load only trusted locally generated model artifacts.

## Structure

- `features.py` — validated URL parsing and privacy-conscious lexical features.
- `train.py` — demo generator, grouped split, classifiers, evaluation.
- `app.py` — FastAPI defensive inference without network requests.
- `static/` — dashboard, batch analysis and reporting.
- `tests/` — automated parsing, privacy and API checks.
- `docs/` — model card, data limitations, evaluation.

The original Django project was reconstructed as a small standalone service from its saved code description/extract rather than copying the original login and admin system. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).
