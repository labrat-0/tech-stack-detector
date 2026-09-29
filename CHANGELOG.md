# Changelog

## 0.1 (update)

- Faster analysis of large pages: each page is parsed once, and fingerprints that cannot match are skipped before their pattern runs.
- Websites that answer a plain request with a block (such as HTTP 403 or 429) or no answer are retried once with a browser-like connection.
- The same website entered in different forms (`stripe.com`, `https://www.Stripe.com/`) is analyzed and charged once.
- Websites can also be given as `url`, `domains`, `websites`, `startUrls` or `targetUrls`, as a list or one comma-separated string.
- Failed rows now include `domain` and, when the site answered, `httpStatus`.
- New `sslIssuer` and `sslValidUntil` columns from the site's certificate; certificate authorities are detected as technologies.
- New inputs: `onlyCategories` to keep chosen categories, `timeoutSecs`, and `scanScriptFiles` to also read the site's JavaScript files.

## 0.1

First release: 6,000+ technology fingerprints (webappanalyzer), DNS checks with MX-based email provider, static signatures for popular browser-only tools, grouped columns, evidence and versions, failed sites not charged.
