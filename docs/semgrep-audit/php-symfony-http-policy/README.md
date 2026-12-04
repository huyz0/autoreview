# Symfony HTTP options and response ownership

The fixture worktree starts at `0de360f4d1dfd4944232a13b7468ef44e3efd4df`. The verified archive is `8907ac6244a424b12628b6ee2db5d8cb556243d1`, SHA-256 `8e34b3d29cb295524233e819a4f568c343b2d2a1c7e1160dc8c79de6979de60e`. Its PHP framework detectors are byte-identical to those at the audit base. The only shared framework registry difference adds an unrelated Java rule. Semgrep pin `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2` fixture hashes and exact results are recorded in `baseline.json`. Composer and PHP are staged as text and inspected by archived static review. PHP code, controllers, form handling and template rendering never run.

| Pinned definition | Positive markers | Clean markers | Exact archived result |
| --- | --- | --- | --- |
| `php/symfony/security/audit/symfony-csrf-protection-disabled.yaml` | 17, 23, 30, 55, 58, 62, 65, 86, 92, 98 | 35, 40, 45, 68, 71, 74, 77, 103, 106 | Gap. No equivalent Symfony rule ID. |
| `php/symfony/security/audit/symfony-permissive-cors.yaml` | 7, 10, 13, 16, 21, 25 | 31, 34, 37, 40, 43, 46 | Gap. No equivalent Symfony rule ID. |
| `php/lang/security/php-permissive-cors.yaml` | 5, 8, 11 | 14, 17 | `php-permissive-cors-wildcard-origin` matched all three positives and the authored fully qualified builtin at `stdlib/headers.php:4`. |

## Form configuration scope

Symfony enables CSRF protection for ordinary managed forms by default. Read-only GET forms can disable it, and an application can verify a token independently. Require the actual form or framework service identity and effective option that reaches a selected production or session-backed browser scope. The raw pin's repeated defaults calls and differing framework options demonstrate syntax but do not establish the active final configuration. The latest stock value and actual environment role matter. [Symfony 6.4 form and custom token guidance](https://symfony.com/doc/6.4/security/csrf.html) · [Symfony 6.4 framework configuration source](https://github.com/symfony/symfony/blob/v6.4.0/src/Symfony/Bundle/FrameworkBundle/DependencyInjection/Configuration.php)

- `symfony/config/packages/prod/framework.php:6` is a candidate under a selected session-backed production config. The base setting at `config/packages/framework.php:6` is true. The test-only setting at `config/packages/test/framework.php:7` belongs to a separate runtime role.
- `symfony/src/Controller/AccountController.php:15` is the candidate per-form setting. Related lines include the bound route, actual createForm use :16, form handling :17 and the session mutation :19. The read-only GET fake-positive counterpart and locally verified token control should stay quiet.
- `symfony/src/Form/PreferenceType.php:12` proves the stock form option and type. Whether this definition is used in a state-changing browser form requires route or explicit application selection. The repeated and superseding literal defaults in `RestoredType.php` are clean once effective options are proved.

## Response configuration scope

The native CORS rule only proves literal PHP `header()`. An equivalent Symfony check should require an effective wildcard on a proven `HttpFoundation\Response` from a selected endpoint or source path. Wildcard origins are valid for deliberately public, noncredentialed resources. The browser's wildcard behavior does not permit a credentialed cross-origin response. `HeaderBag` normalizes case, treats underscores as hyphens, and replaces an existing value by default. It does not strip leading or trailing field-name whitespace. The padded field name in raw :25 is outside a precise effective-header proof. [Symfony 6.4 HeaderBag source](https://github.com/symfony/symfony/blob/v6.4.0/src/Symfony/Component/HttpFoundation/HeaderBag.php) · [Fetch Standard CORS protocol](https://fetch.spec.whatwg.org/#http-cors-protocol)

- With `symfony/src/PrivateResponse.php` in explicit protected-response scope, candidate sites are :8, :13 with related consumer :14, and :20 with related return :21. The stable response receives a wildcard via a direct constructor option, an aliased array, or its own header bag.
- The intentional public wildcard in `symfony/src/PublicResponse.php:8`, later replacement, case-normalized duplicate key, unused metadata and a project-local `Response` class are clean. A later unknown spread leaves the effective header unresolved.

## Shared proof

Reuse snapshot-safe Composer dependency ownership and the `php_laravel` right-to-left effective literal entry walker. Generalize the latter only where options actually share PHP array semantics and the relevant runtime supports string-key unpacking. Consumers still need framework-specific key rules. Symfony form options use exact PHP keys. HeaderBag uses normalized header keys and can replace constructor entries at later proven writes. Add bounded PHP `use` alias and namespace binding, stable local option arrays and scalar aliases, exact framework class or receiver identity, and concrete related locations for the entry and consuming operation. Treat branch changes, unknown spreads, replaced receivers and middleware after the return as outside a first proof. A Composer requirement shows dependency ownership. It supplies no proof that the application deploys the same environment or that an endpoint's response is private.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/php-symfony-http-policy/replay.py \
  /workspace/audit-runtime/verified-clis/permissions-go-azure-8907ac62 /workspace/semgrep-rules
```
