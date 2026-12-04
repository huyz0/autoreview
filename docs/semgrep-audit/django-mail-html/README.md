# Django HTML email from request text

Run the native replay with a built AutoReview CLI and the pinned Semgrep rules
checkout.

```sh
python3 docs/semgrep-audit/django-mail-html/replay.py \
  target/debug/autoreview /path/to/semgrep-rules
```

The replay compares the raw upstream fixtures with independent static source
controls. It verifies exact send, request read, and HTML subtype locations.
The native detector follows typed Django request text to the HTML argument of
the stock mail function or to the effective HTML body of a stock message sent
from the same function. Plain text, escaping, and a later literal body
replacement stay quiet.

The upstream positive examples obtain request values from unannotated view
parameters and use nested request-method branches. The native analysis
requires an explicit request binding and a proved local delivery sequence.
Indirect renderers and other contexts still require evidence, so both
mappings remain partial.

[Exact findings and fixture hashes](candidate.json)
