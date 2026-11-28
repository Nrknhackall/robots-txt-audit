# robots.txt Audit

Offline syntax checker for local robots exclusion files. It validates `User-agent`, `Allow`, and `Disallow` group structure and checks `Sitemap` declarations without requesting them. It does not fetch or crawl a site. Python 3.11+; standard library only.

## Usage

```powershell
python robots_txt_audit.py .\robots.txt
python -m unittest discover -s tests -v
```

The parser follows RFC 9309 group and core path-pattern syntax. Empty `Allow`/`Disallow` values are accepted. Extension directives such as `Crawl-delay` are left to crawler-specific implementations. Findings contain only line numbers and issue codes. The Robots Exclusion Protocol is a crawler request mechanism, not access authorization.

Exit codes: `0` no findings, `1` syntax findings, `2` input read/encoding error.

## License

MIT. See [LICENSE](LICENSE).
