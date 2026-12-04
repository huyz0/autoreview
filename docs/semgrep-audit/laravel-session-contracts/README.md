# Laravel session cookie runtime contracts

This fixture-only batch compares five pinned definitions under `php/laravel/security/` at Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. It uses the archived offline test-built CLI from `d325497e81517c9d2446851ac2e6eb6a63c921e4`, executable SHA-256 `1c8d2d646e9fee3aa6c42fd5c2c00a0adae58e714eb85bbd44c9541ef5cf50b3`.

The runner keeps the raw pin, one-array-per-project normalized variants, and authored controls in separate temporary Git repositories. Every comparison uses static diff review with the exact native rule ID `php-laravel-session-cookie-disables-http-only`. The other settings have no mapped native ID in this checkpoint. The PHP files are never executed and no dependencies are installed. Authored Composer manifests declare Laravel 12 and Symfony HttpFoundation 7.3. The optional deployment context files are fixture oracles for the proposed conditions. They are not AutoReview configuration.

```sh
python3 replay.py /path/to/autoreview /path/to/semgrep-rules \
  d325497e81517c9d2446851ac2e6eb6a63c921e4 --receipt baseline.json
```

## Pinned definitions

Each definition is paired with the same stem and suffix `.session.php`. Upstream annotations often point to the `cookie` key as the match rather than to the relevant option. The raw files contain repeated top-level returns in a path that the native detector does not recognize. Normalization preserves each return array independently, adds a PHP opening tag, and puts it at `config/session.php` alongside a Laravel Composer manifest.

| Definition and rule | Raw positive and clean anchors | Exact baseline and remaining difference |
| --- | --- | --- |
| `laravel-cookie-http-only.yaml` · `laravel-cookie-http-only` | Positive 126, 520. Clean 323, 716. | Normalized array 1 reports explicit false at 180, raw option 181. Array 3 omits `http_only`; omission alone does not prove disabled HttpOnly. Laravel session middleware defaults an absent or null setting to true when constructing this cookie. Array 2 uses an environment default, while array 4 explicitly uses true. Both stay quiet. |
| `laravel-cookie-secure-set.yaml` · `laravel-cookie-secure-set` | Positive 323, 717. Clean 126, 520. | No mapped ID. Array 2 explicitly sets false at normalized 167, raw 365. Array 4 omits Secure. This is distinct from a proven false value because framework defaults and request handling can affect it. An HTTPS-only application can explicitly require Secure; a local HTTP fixture does not meet that policy. |
| `laravel-cookie-same-site.yaml` · `laravel-cookie-same-site` | Positive 126, 323. Clean 517, 713, 910. | No mapped ID. Array 1 gives null at normalized 195, raw 196, and array 2 omits the setting. The provider supports lax, strict, none and null. A compatible cross-site cookie using `None` with explicit Secure should stay quiet under the browser contract. A repository policy can separately require lax or strict. |
| `laravel-cookie-null-domain.yaml` · `laravel-cookie-null-domain` | Positive 324, 521. Clean 126, 715. | No mapped ID. Array 2 has a domain at normalized 154, raw 353, and array 3 omits the key. A domain can intentionally share cookies across subdomains. A host-only rule needs a selected host-only policy and known effective non-null Domain. The absence of a key does not prove a broad domain. |
| `laravel-cookie-long-timeout.yaml` · `laravel-cookie-long-timeout` | Positive 33. Clean 230, 426. | No mapped ID. Normalized array 1 contains a 40-minute lifetime at 32. Such a lifetime exceeds the pinned 30-minute threshold, but the stock environment-backed Laravel application default is 120. A persistent-cookie budget should be explicit and distinguish `expire_on_close` from server-side session retention. |

No raw file hits the exact native ID. Four additional normalized arrays report HttpOnly at 180 because they contain independent explicit false settings. Those hits belong to the HttpOnly behavior even when the pinned input originated from the lifetime, domain, or SameSite definition.

## Authored controls and narrow shared capability

- The baseline reports `http-only-false` at 8 and `later-literal-false` at 12. It keeps explicit true, omission, a literal final true, environment-dependent values, non-Laravel applications, development-only dependency declarations and noncanonical paths quiet. A later unknown spread remains unknown.
- `later-known-spread` and `later-known-unsafe-spread` expose missed effective false values at 8 and 12. `later-known-safe-spread` must stay quiet because the nested final key is true. `later-computed-key` isolates a concatenation of two literal string fragments that names `http_only`; the candidate replay anchors the setting at 12. Pass `--candidate-literal-keys` to require only these three proposed baseline changes.
- `cross-site-insecure` sets explicit `same_site='none'` and `secure=false`. Browsers require Secure with an explicitly cross-site SameSite setting. `cross-site-secure` verifies a case-insensitive `None` spelling with Secure true, while `cross-site-lax` verifies a supported value that can conflict with an explicit cross-site requirement. `same-site-invalid` sets a literal unsupported by Symfony HttpFoundation Cookie; that value can fail cookie construction when active, independently of a policy requiring lax or strict.
- `production-secure-false`, `local-http`, `production-secure-null`, and `environment-unknown` distinguish explicit false under an HTTPS-only policy from local HTTP, request-context defaults and unresolved environment override values. HttpFoundation uses its Secure default when the constructor receives null. Response preparation can set that default for a request it recognizes as secure; explicit false takes precedence over the default.
- `unexpected-shared-domain` and `shared-domain` hold the same effective Domain while changing the stated deployment intent. `lifetime-excess`, `lifetime-boundary`, `close-with-server-ttl` and `lifetime-unconfigured` distinguish a persistent cookie over a selected limit, equality with the limit, browser-session cookie expiry, and an unscoped longer lifetime. A browser-session cookie and server-side expiry are separate contracts.

Reuse the current Laravel file and Composer proof. Resolve each requested key in right-to-left array order to its effective literal, known absence, or unknown. Recognize simple literal keys, bounded literal-only concatenation, and literal-array unpacking as supported by the project's PHP version. An unknown later key or spread must prevent claims about an earlier assignment. This proof can serve all five options while keeping value validators and policy requirements explicit.

Start with deterministic invalid-option and incompatible-option combinations supported by the declared framework version. Detect an invalid SameSite literal or `None` with explicit false Secure before building optional policies for lifetime, host-only scope or HTTPS-only deployment. Treat framework fallback, configuration cache, selected deployment inputs and runtime overrides as separate evidence. The analyzer should not infer production settings from a nearby `.env.example` or emit policy findings based on environment defaults when the active values are unknown.

## Provider references

- Laravel publishes the session defaults and its middleware passes effective domain, Secure, HttpOnly and SameSite options into HttpFoundation Cookie. Its `expire_on_close` produces a browser-session cookie even while server-side lifetime calculation still uses minutes. [Laravel 12 session configuration](https://github.com/laravel/laravel/blob/12.x/config/session.php) · [Laravel 12 StartSession](https://github.com/laravel/framework/blob/12.x/src/Illuminate/Session/Middleware/StartSession.php)
- Symfony normalizes recognized SameSite strings and can reject an invalid option. A null Secure setting defers to the request-context default. [Symfony 7.3 Cookie](https://github.com/symfony/http-foundation/blob/7.3/Cookie.php) · [Symfony 7.3 Response](https://github.com/symfony/http-foundation/blob/7.3/Response.php)
- The web cookie contract distinguishes host-only cookies from explicit Domain, and requires Secure for SameSite None. [Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie)
- PHP uses the last value of a duplicate array key, and string-key unpacking requires PHP 8.1 or later. Laravel documents environment sources and configuration caching as deployment inputs. [PHP arrays](https://www.php.net/manual/en/language.types.array.php) · [Laravel configuration caching](https://laravel.com/docs/12.x/configuration#configuration-caching)

## Candidate replay

Use `--candidate-policy` with the test-built CLI. Candidate `e2140d9c`
preserves all five normalized HttpOnly anchors and adds three authored
literal-key and spread cases. The two authored incompatible SameSite
controls report with repository policy disabled. Enabling the selected
policy reports five normalized and five authored settings across the
four policy IDs. The unrelated deployment-oracle files provide expected
policy inputs for the replay and have no engine role on their own.
