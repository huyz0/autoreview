# Go HTML response replay

Replay the native automatic detector against five pinned Go response-writing
rules and independent controls.

```sh
python3 docs/semgrep-audit/go-html-response/replay.py \
  target/debug/autoreview /path/to/semgrep-rules \
  --output /tmp/go-html-response.json
```

The detector requires a bound stock `http.ResponseWriter`, an effective
literal `text/html` header in the same statement scope, and a first body write
that receives a request-derived string without recognized escaping. The
supplemental controls cover `Write([]byte(value))`, a `Sprintf` result passed
to `Write`, direct `Fprintf`, and `io.WriteString`. Each finding records the
request read and the HTML content type. Plain text, prior response commits,
unrecognized writers, escaped values, contextual templates, and hex-encoded
values stay quiet.

| Pinned rule | Positive lines without native coverage | Reason |
| --- | --- | --- |
| `no-direct-write-to-responsewriter` | 43, 64, 70 | The quote comes from a local helper, the request-derived URL crosses a multi-result binding and an implicit content type, and the pointer receiver's caller and media type are unresolved. |
| `no-printf-in-responsewriter` | 38, 59 | The quote has no demonstrated request origin. The URL example has a multi-result binding and relies on implicit HTML detection. |
| `no-fprintf-to-responsewriter` | 20, 48 | The token is rendered in a conditional without an explicit HTML media type. The listing writes through a loop and includes filesystem-derived names. |
| `no-io-writestring-to-responsewriter` | 20 | The token is rendered conditionally with `%q` and no explicit HTML media type. |
| `raw-html-format` | 64, 85, 106, 119 | Lines 64 and 106 rely on implicit HTML detection and multi-result request data flow. Line 85 converts the two return values of Printf into bytes, and line 119 declares a constant using a runtime value. Both constructs are invalid Go. |

All seven pinned clean markers stay quiet. The original fixture content and
expectations remain visible in the replay receipt. Implicit content sniffing,
indirect receiver ownership, additional formatting directives, and filesystem
data provenance remain open.
