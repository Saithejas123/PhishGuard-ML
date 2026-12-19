# Model card — PhishGuard ML 1.0.0

**Intended use:** defensive education, offline inspection of URL strings and experimentation with machine learning. **Not intended:** production allow/block decisions, malware detection, or a definitive URL-safety judgment.

## Demo data and method

The generator creates 720 fictional URLs from 120 reserved `.test` hostnames, with deliberately overlapping feature and path distributions for the two synthetic labels. No real phishing sites, victims or private URLs are included. The positive class is `phishing`; the negative class is `benign`. Labels are assigned by simulation, not verified observations.

The API compares text-n-gram/lexical Logistic Regression and Linear SVM, lexical Gradient Boosting, and hard voting. The model uses group-aware holdout by exact hostname or explicit supplied group and never performs external lookups. Text features omit query values, userinfo and fragments. The URL path is still processed in memory; do not submit sensitive links.

## Limitations

- Synthetic evaluation demonstrates software behavior only and cannot estimate real phishing detection accuracy.
- Model votes are not probabilities or calibrated confidence. No score proves a URL is safe.
- Domain-level grouping alone may not prevent campaign or registered-domain leakage; pass appropriate explicit groups when evaluating real data.
- Models may not recognize unfamiliar phishing techniques, redirects, page content, live certificate reputation or domain impersonation. They may flag benign pages.
- Structural warnings are independent observations, not explanations of a model decision; legitimate URLs can have these properties.
- No storage is implemented beyond local trained model artifacts; hosting infrastructure and proxies may log traffic. Keep the service local unless an operator implements access control, logging controls, TLS, rate limits and monitoring.
