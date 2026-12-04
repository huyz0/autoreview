# SQLAlchemy query, filter and statement ownership

The archived baseline starts at `8fa137b4082abc79f752406b7613080dd7752e59`. The verified test-built archive is `express-ai-scala-8fa137b4`, SHA-256 `ab993a60d020d51ad5e94547796ec15070b8882eebcf27c730b4087face58335`. The Semgrep definitions and companion source are unmodified bytes from `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`. Static review used exact rule IDs and checked staged base and head hashes. No Python fixture, Flask application, SQLAlchemy operation or database ran.

| Upstream rule | Raw positive and clean markers | Exact native finding |
| --- | --- | --- |
| `python/sqlalchemy/correctness/bad-operator-in-filter.yaml` · `bad-operator-in-filter` | Positive :3, :7, :11, :15, :19, :23, :27, :31, :35. Clean :40. | `python-sqlalchemy-python-operator-in-filter` reports only the stock authored control at :9 and :12. The raw `Model` remains unbound. |
| `python/sqlalchemy/correctness/delete-where.yaml` · `delete-where-no-execute` | Positive :3. | `python-sqlalchemy-discards-delete-statement` reports only the two stock naked builders in the authored control at :21 and :22. The raw assigned statement has no table ownership and its ultimate use is unknown. |
| `python/sqlalchemy/performance/performance-improvements.yaml` · `len-all-count` | Positive :6. | `python-sqlalchemy-count-materializes-query` reports only stock authored `controls/stock.py:13` and `controls/orm.py:25`. The raw `persons` has no bound Query origin. |

The shared performance fixture also includes a separate batch-loading definition. This tranche does not evaluate replacement of instance `Session.add` operations or their unit-of-work side effects. The exact receipt reproduces all six archived findings and their related locations, which are on the same lines as the reports. There are no skipped checks.

## Decision memo

**Predicate mapping.** Keep the bound legacy detections and extend the smallest proved stock shape. The documented Python and SQL expression operators have different dispatch. Python `is`, `in`, `and`, `or` and `not` can collapse or truth-test column expressions before they reach a SQL predicate. The positive stock legacy controls at `controls/stock.py:9,12` build against actual `Table.c` columns and stock `Session.query`. `.in_()`, SQLAlchemy `and_()` and `.is_(None)` controls at :10, :11 and :47 stay quiet. Extend to a proven stock `select(...).where(...)` and already understood table columns first, using :44. Prove mapped-column declarations before covering `controls/orm.py:28,32`. The Flask-SQLAlchemy `Event.query` boundary at `controls/flask_models.py:11` additionally needs stock extension constructor and mapped owner provenance. Arbitrary `.filter()` methods and Python truth tests on an actual result instance are outside scope. [SQLAlchemy operators](https://docs.sqlalchemy.org/en/20/core/operators.html) · [Flask-SQLAlchemy querying](https://flask-sqlalchemy.palletsprojects.com/en/stable/queries/)

**DELETE mapping.** A DELETE SQL construct can be validly configured before a Session or Connection executes it. For a bound stock builder, `controls/stock.py:25` shows an assigned result with no reads and :29 shows a naked result with an additional stock builder step. These are narrow opportunities. Use a bounded local use proof with whole-scope escape and control-flow checks. Leave a returned builder :32, delegated builder :35 and executed statement :40–41 quiet. Expression shape cannot establish transaction ownership, whether a caller will execute a returned statement, or whether a transaction commits. Do not automatically replace Core DML with ORM `Query.delete()`; their execution and relationship semantics differ. [SQLAlchemy DELETE execution](https://docs.sqlalchemy.org/en/20/orm/queryguide/dml.html#orm-update-and-delete-with-custom-where-criteria)

**Cardinality mapping.** `len(query.all())` materializes a known result for a count. An ordinary legacy scalar query and single entity query hit at :13 and :25 in their respective authored controls. The stock modern scalar path `controls/stock.py:51` and a default `sessionmaker` at :58 have equivalent materialization intent and no existing match. The joined legacy entity at `controls/orm.py:20` and modern `unique()` result at :37 leave SQL row versus ORM identity cardinality unresolved. A new recommendation needs to preserve duplicate handling, query limits and projection. Keep bound count usage, custom `query_cls`, and unrelated `.all()` controls quiet. [SQLAlchemy Query count and entity deduplication](https://docs.sqlalchemy.org/en/20/orm/queryguide/query.html#sqlalchemy.orm.Query.count)

**Shared proof.** Extend the exact SQLAlchemy owner resolver first, carrying verified imports, default Session or sessionmaker, constructor and aliases, Select/legacy Query role, and actual projection or mapped column facts. A stock Session factory at `controls/stock.py:57,58` can unlock two existing diagnostics without inventing new IDs. Keep the filter, result, and discarded-statement consumers responsible for their separate behavior. Include provenance declarations at distinct related locations so their edits qualify under changed-line review. Repository guarantees about uniqueness, external executor responsibilities, and framework or driver wrappers remain unresolved.

```bash
source /workspace/audit-runtime/conformance-env.sh
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/sqlalchemy-query-ownership/replay.py \
  /workspace/audit-runtime/verified-clis/express-ai-scala-8fa137b4 \
  /workspace/semgrep-rules
```

## Candidate replay

Pass both switches for a test-built CLI containing both improvements. The switches check the exact primary and related lines in addition to the archived cases.

```bash
python3 /workspace/audit-runtime/supervise.py --timeout 60 -- \
  python3 docs/semgrep-audit/sqlalchemy-query-ownership/replay.py \
  /path/to/test-built/autoreview /workspace/semgrep-rules \
  --candidate-sessionmaker --candidate-chained-delete
```

| Existing native rule | Additional expected locations |
| --- | --- |
| `python-sqlalchemy-python-operator-in-filter` | `controls/stock.py:57`, `controls/session_factory.py:11` |
| `python-sqlalchemy-count-materializes-query` | `controls/stock.py:58`, `controls/session_factory.py:12` |
| `python-sqlalchemy-discards-delete-statement` | `controls/stock.py:29` |

The factory proof permits an inline stock factory or the first invocation of a same-suite local binding with bounded aliases and no previous use. Legacy `Session.query` requires the default Query class. Custom Session classes, unknown options, factory configuration or escape, loop-carried changes, and unrelated constructors stay quiet. The DELETE proof accepts a stock `where(...).returning(...)` chain discarded as a bare statement. Returned, assigned, delegated, executed, and lookalike chains stay quiet. All added primary and related locations are on the same lines in these fixtures.

## Modern query and statement replay

Add `--candidate-modern` to the two candidate switches above. The replay
checks stock `Select.where` and `Select.filter` against verified table columns
and local declarative mapped columns. It also checks `len(...all())` on stock
Session queries, including `Session.scalars(Select)` and results returned by
`Session.execute(Select)`. Explicit `unique()` and opaque result chains stay
quiet. A changed-lines case verifies a finding when only the line creating
the `Select` changes.

A DELETE builder assigned to a local with no other references reports.
Statements passed to a consumer, returned, executed, captured, exposed
through local introspection, or assigned through a global remain quiet.
The pinned predicate and count examples still lack resolved owners, and
the pinned DELETE assignment is at module scope. The ledger retains
partial coverage for all three definitions.
