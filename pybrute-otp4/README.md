# pybrute-otp4 🔧

Simple 4-digit OTP bruteforce utility using raw HTTP/1.1 requests.

## Summary

- Generates 0000..9999 payloads and sends each OTP in the place indicated by your raw HTTP request template.
- Lightweight, thread-based workers with configurable retries, intervals, and CSV logging.
- Designed for authorized security testing only. Always get permission before testing targets.

## Requirements

- Python 3.8+
- Optional: `brotli` Python package for `br` (Brotli) response decompression

Install optional dependency:

```bash
pip install brotli
```

## Files

- `pybruteotp4.py` — main script
- `request_tmpl.txt` — your raw HTTP request template (create/edit as needed)
- `request_tmpl.example.txt` — an example template (in this repo)

## Request template format

The tool reads a raw HTTP request with headers and body. Mark the OTP position using either:

- A pair of `§` characters around the placeholder, e.g. `otp=§0000§`
- Or the literal `$otp` string (fallback)

The script normalizes newlines to CRLF (`\r\n`) and will ensure `Connection: close` and `Content-Length` are present/updated. Your template **must** include a `Host:` header (including `:443` if HTTPS is intended).

Example (in `request_tmpl.example.txt`):

```
POST /login HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded
Connection: close

otp=§0000§
```

If `Host` header contains `:443`, the script will enable SSL unless overridden by `--ssl`.

## Usage

Basic usage:

```bash
python pybruteotp4.py --request-tmpl request_tmpl.txt --confirm-authorized
```

Important options:

- `--request-tmpl PATH` — path to the raw request template (default `request_tmpl.txt`)
- `--threads N` — number of worker threads (default 200)
- `--interval S` — seconds between requests per thread (default 1.0)
- `--stop-on-success` — stop all workers when a successful response is detected
- `--continue-on-success` — log successes but continue bruteforcing remaining payloads
- `--failure-phrase STR` — phrase that indicates failure (default: `OTP Salah. Coba lagi.`). If this phrase is NOT found in response the attempt is considered a success when `--stop-on-success` is enabled
- `--retries N` and `--retry-delay S` — retry on zero-length responses
- `--follow-redirects` / `--max-redirects N` — follow HTTP redirects (supports cookie jar and Referer)
- `--preview N` — print first N generated requests and exit (no network)
- `--simulate N` — write N simulated CSV rows locally (no network)
- `--limit N` — limit total payloads tried (0 = all 10000)
- `--output FILE` — set CSV output filename
- `--no-csv` — disable CSV logging
- `--ssl` — force SSL/TLS (connect to port 443)
- `--confirm-authorized` — required to run (safety confirmation)

Run a quick preview:

```bash
python pybruteotp4.py --preview 5 --request-tmpl request_tmpl.txt
```

Simulate 100 attempts and write CSV (no network):

```bash
python pybruteotp4.py --simulate 100 --output demo.csv
```

Example: stop on first success, 100 threads, 0.5s interval:

```bash
python pybruteotp4.py --confirm-authorized --threads 100 --interval 0.5 --stop-on-success
```

## CSV output

Log columns (Burp-like CSV):

- Request — request preview (first 2000 characters)
- Payload — the OTP tried
- Status Code — HTTP status code if present
- Response Received — response preview / full response for successes
- Error — exception text on failure
- Timeout — `1` if timed out
- Length — response length in bytes
- Comment — auxiliary info (e.g., attempts)

Default filename: `YYYYMMDDhhmm.csv` (timestamped)

## Security & Legal Notes ⚠️

- This tool can generate many requests and may be disruptive. Only test systems you are explicitly authorized to test.
- Use `--confirm-authorized` to acknowledge authorization before the script runs.

## Troubleshooting

- `ValueError: No Host header found in template` — add a `Host:` header to the request template.
- Zero-length responses — tune `--retries` and `--retry-delay`, or increase `--interval`/reduce `--threads`.
- If responses use Brotli compression, install the `brotli` package to enable decompression.

## Contributing / License

See project repo for license details; open issues or PRs for improvements.

---

Happy testing — responsibly! ✅

## Footnote
This is one of the method to use this code:
-See the request_tmpl.txt and copy paste http request from burpsuite into that file, make sure OTP numbers are between § mark in that file
-Run the code as below:
 python pybruteotp4.py --request-tmpl request_tmpl.txt --confirm-authorized --continue-on-success --preserve-method-on-redirects --follow-redirects
-This will consume lots of data so consider not doing it using metered connection
-Command will result in CSV file of bruteforced OTP number generated
-Check the CSV file and find unique value in "Length" column, everything will be 10181 except the correct OTP which will have different length as response