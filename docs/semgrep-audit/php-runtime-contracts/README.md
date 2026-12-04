# PHP FTP, mcrypt, and Laravel debug runtime contracts

The fixture checkout starts at `9a2bbe02371b66298088e15eb9361cbb6f7344ad`. The test-built archive `main-reconciliation-focused-aa5562c4` comes from `aa5562c4d3af099f89951b751400adec3de25458`. The replay verifies that the two PHP native rule files have identical bytes at those commits and stages the exact definitions and companion sources from Semgrep `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. It checks the native rule catalog, staged commits, and exact locations under static changed-line review. No PHP code, application, connection attempt, or extension was run.

| Pinned rule | Archived exact result |
| --- | --- |
| `php/lang/security/ftp-use.yaml` · `ftp-use` | `php-cleartext-ftp-connection` reports :4. The pinned operation at :7 and SSH control at :10 stay quiet. |
| `php/lang/security/mcrypt-use.yaml` · `mcrypt-use` | `php-legacy-mcrypt` reports all three marked positives at :4, :7, and :10. The Sodium and OpenSSL controls at :13 and :16 stay quiet. |
| `php/laravel/security/laravel-active-debug-code.yaml` · `laravel-active-debug-code` | The archive has no native Laravel debug rule. The exact replay has no findings in this fixture. |

## PHP stock function ownership

The FTP decision is at `ftp_connect`, which selects plain FTP. `ftp_login` operates on an existing connection and can run after either constructor. PHP's explicit FTPS constructor may postpone SSL negotiation until login, with login failing if the server cannot negotiate it. Its certificate verification limitations are separate from the plain-FTP contract. Keep the existing FTPS and unknown-handle controls quiet. [PHP ftp_connect](https://www.php.net/manual/en/function.ftp-connect.php) · [PHP ftp_ssl_connect](https://www.php.net/manual/en/function.ftp-ssl-connect.php)

The existing FTP rule detects the global unqualified call at `controls/ftp_global.php:3`, the explicit global call with spread arguments at :23, the case-insensitive qualified call at `controls/ftp_namespaces.php:8`, and the explicit global call despite a local declaration at `controls/ftp_shadow.php:13`. The mcrypt rule likewise recognizes explicit global calls at `controls/mcrypt_calls.php:8,12`. It enumerates a stock legacy function set. PHP deprecated the extension in 7.1 and stopped bundling it in 7.2. It remains a separate PECL extension, so its availability depends on deployment. [PHP mcrypt documentation](https://www.php.net/manual/en/book.mcrypt.php)

The exact stock `use function` aliases at `controls/ftp_namespaces.php:12` and `controls/mcrypt_calls.php:16` are actionable gaps. A bounded PHP function-origin proof can reuse each rule's existing stock target names and resolve these explicit imports. Preserve quiet results for aliases of application functions, method calls, dynamic callables, custom mcrypt-prefixed functions, and first-class callable creation. Unqualified names in a namespace may fall back to stock PHP functions or resolve to an application definition loaded elsewhere. The fixtures retain that ambiguity. [PHP namespace imports](https://www.php.net/manual/en/language.namespaces.importing.php) · [PHP namespace fallback](https://www.php.net/manual/en/language.namespaces.fallback.php) · [PHP first-class callables](https://www.php.net/manual/en/functions.first_class_callable_syntax.php)

## Laravel effective debug configuration

The authored project pins Laravel 12.0.0 in Composer and maps `routes/web.php` through a stock bootstrap. Within a route whose branch tests Laravel's live production environment, `\config(['app.debug' => true])` at :8 and the imported stock Config facade setter at :15 write the active configuration repository. The facade value is the string `'false'`. Laravel's debug predicate uses a PHP Boolean cast, where the strings `'true'` and `'false'` are both truthy. The pinned :12 control labeled clean would therefore enable debug if executed through the stock Laravel helper. [Laravel v12.0.0 config helper](https://github.com/laravel/framework/blob/v12.0.0/src/Illuminate/Foundation/helpers.php#L241-L260) · [Laravel v12.0.0 debug predicate](https://github.com/laravel/framework/blob/v12.0.0/src/Illuminate/Foundation/Application.php#L790-L797) · [PHP Boolean conversion](https://www.php.net/manual/en/language.types.boolean.php#language.types.boolean.casting)

A narrow candidate can anchor the two production-guarded writes at :8 and :15 after proving the stock Laravel application and helper or facade identity. The Boolean false and string zero values at :22–23 disable debug. The local/testing guard at :30 and configuration getters at :42–43 stay quiet. The standalone application's helper also stays quiet. Runtime environment writes at :36–37 do not establish a change to the loaded configuration repository. Evaluation order, configuration caching, and environment-source wiring matter separately for pre-bootstrap settings. [Laravel debug mode](https://laravel.com/docs/12.x/configuration#debug-mode) · [Laravel configuration caching](https://laravel.com/docs/12.x/configuration#configuration-caching) · [Laravel v12.0.0 configuration bootstrap](https://github.com/laravel/framework/blob/v12.0.0/src/Illuminate/Foundation/Bootstrap/LoadConfiguration.php)

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/php-runtime-contracts/replay.py \
  /workspace/audit-runtime/verified-clis/main-reconciliation-focused-aa5562c4 /workspace/semgrep-rules \
  --expected docs/semgrep-audit/php-runtime-contracts/baseline.json
```

## Laravel candidate

The candidate replay expects `php-laravel-production-route-enables-debug` at `laravel/routes/web.php:8,15,49`. Each finding relates to its production guard at :7, :14, or :48, respectively. The last case appends an explicit stock helper write with string `'true'`, preserving all archived source markers. Selected controls cover missing Composer evidence, missing or unrelated bootstrap routing, imported custom helpers and facades, an unresolved facade, statements outside the production branch, and a duplicate array entry whose last value is Boolean false.

The candidate checks all ten FTP and mcrypt findings against the archive receipt, preserving the quiet alias cases. The expanded fixture sources were also replayed separately against the archived CLI and reproduced those ten findings with zero skipped checks. Candidate mode records the supplied build commit after checking that the full SHA resolves and computes the candidate binary's SHA-256.

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/php-runtime-contracts/replay.py \
  "$TEST_BUILT_CLI" /workspace/semgrep-rules \
  --candidate --candidate-source "$LARAVEL_BUILD_COMMIT"
```
