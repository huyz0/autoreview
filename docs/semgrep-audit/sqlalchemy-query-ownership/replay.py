"""Static-only replay of SQLAlchemy query, predicate, and DML ownership controls."""

import argparse
import ast
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PIN = "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"
ARCHIVE = "8fa137b4082abc79f752406b7613080dd7752e59"
ARCHIVE_HASH = "ab993a60d020d51ad5e94547796ec15070b8882eebcf27c730b4087face58335"
OPERATOR = "python-sqlalchemy-python-operator-in-filter"
DELETE = "python-sqlalchemy-discards-delete-statement"
COUNT = "python-sqlalchemy-count-materializes-query"
RULES = {OPERATOR, DELETE, COUNT}
PINS = {
    "bad-operator-in-filter": "correctness/bad-operator-in-filter",
    "delete-where-no-execute": "correctness/delete-where",
    "len-all-count": "performance/performance-improvements",
}
SOURCES = {
    "controls/stock.py": """from sqlalchemy import Column, Integer, MetaData, Table, and_, delete, select
from sqlalchemy.orm import Session, sessionmaker

events = Table("events", MetaData(), Column("id", Integer), Column("status", Integer))

def legacy(engine, session_id):
    with Session(bind=engine) as session:
        query = session.query(events.c.id)
        query.filter(events.c.id is None).first()  # native operator
        query.filter(events.c.id.in_([session_id])).first()
        query.filter(and_(events.c.id == session_id, events.c.status != 1)).first()
        query.filter(events.c.id == session_id and events.c.status != 1).first()  # native operator
        return len(query.all())  # native count

def legacy_replacement(engine):
    with Session(bind=engine) as session:
        query = session.query(events.c.id)
        return query.count()

def delete_naked(event_id):
    events.delete().where(events.c.id == event_id)  # native delete
    delete(events).where(events.c.id == event_id)  # native delete

def delete_unused(event_id):
    statement = delete(events).where(events.c.id == event_id)
    return "Pending"

def delete_appended_builder(event_id):
    delete(events).where(events.c.id == event_id).returning(events.c.id)

def delete_returned(event_id):
    return delete(events).where(events.c.id == event_id)

def delete_delegated(handler, event_id):
    statement = delete(events).where(events.c.id == event_id)
    return handler(statement)

def delete_executed(engine, event_id):
    with Session(bind=engine) as session:
        statement = delete(events).where(events.c.id == event_id)
        session.execute(statement)

def modern_select():
    return select(events.c.id).where(events.c.id is None)

def modern_sql():
    return select(events.c.id).where(events.c.id.is_(None))

def modern_count(engine):
    with Session(bind=engine) as session:
        return len(session.scalars(select(events.c.id)).all())

def factory_count(engine):
    factory = sessionmaker(bind=engine)
    with factory() as session:
        query = session.query(events.c.id)
        query.filter(events.c.id is None).first()
        return len(query.all())

def custom_session(engine, custom_query):
    with Session(bind=engine, query_cls=custom_query) as session:
        return len(session.query(events.c.id).all())

def unrelated(table, query):
    table.delete().where(table.id > 0)
    query.filter(table.id is None)
    return len(query.all())

def collection_count():
    class Data:
        def all(self):
            return [1, 2, 3]
    return len(Data().all())
""",
    "controls/orm.py": """from sqlalchemy import ForeignKey, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

class Base(DeclarativeBase):
    pass

class Event(Base):
    __tablename__ = "event"
    id: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[int | None] = mapped_column()

class Signal(Base):
    __tablename__ = "signal"
    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int] = mapped_column(ForeignKey(Event.id))

def joined_entity_count(engine):
    with Session(bind=engine) as session:
        result = session.query(Event).join(Signal, Signal.event_id == Event.id)
        return len(result.all())

def ordinary_entity_count(engine):
    with Session(bind=engine) as session:
        result = session.query(Event)
        return len(result.all())  # native count

def modern_filtered():
    return select(Event).where(Event.status is None)

def legacy_filtered(engine):
    with Session(bind=engine) as session:
        return session.query(Event).filter(Event.status is None).first()

def modern_unique_count(engine):
    with Session(bind=engine) as session:
        result = session.scalars(select(Event).join(Signal, Signal.event_id == Event.id)).unique()
        return len(result.all())
""",
    "controls/flask_models.py": """from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import Mapped, mapped_column

db = SQLAlchemy()

class Event(db.Model):
    id: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[int | None] = mapped_column()

def legacy_web_filtered():
    return Event.query.filter(Event.status is None).first()

def legacy_web_count():
    return len(Event.query.all())

def modern_web_count():
    statement = db.select(Event.id)
    return len(db.session.scalars(statement).all())
""",
}
FACTORY_CONTROLS = {
    "controls/session_factory.py": """from sqlalchemy import Column, Integer, MetaData, Table
from sqlalchemy.orm import sessionmaker as make_sessions

events = Table("events", MetaData(), Column("id", Integer))

def aliased_local_factory(engine):
    original = make_sessions(engine, query_cls=None)
    factory = original
    with factory() as session:
        query = session.query(events.c.id)
        query.filter(events.c.id is None).first()  # native operator
        return len(query.all())  # native count

def configured_factory(engine, custom_query):
    factory = make_sessions(bind=engine)
    factory.configure(query_cls=custom_query)
    with factory() as session:
        query = session.query(events.c.id)
        query.filter(events.c.id is None).first()
        return len(query.all())

def escaped_factory(engine, configure):
    factory = make_sessions(bind=engine)
    configure(factory)
    with factory() as session:
        return len(session.query(events.c.id).all())

def custom_factory(engine, session_type):
    factory = make_sessions(bind=engine, class_=session_type)
    with factory() as session:
        return len(session.query(events.c.id).all())

def custom_default_query(engine, query_type):
    factory = make_sessions(bind=engine, query_cls=query_type)
    with factory() as session:
        return len(session.query(events.c.id).all())

def customized_invocation(engine, options):
    factory = make_sessions(bind=engine)
    with factory(**options) as session:
        return len(session.query(events.c.id).all())

def unknown_factory_options(engine, options):
    factory = make_sessions(bind=engine, **options)
    with factory() as session:
        return len(session.query(events.c.id).all())

def unrelated_factory(engine, make_sessions):
    factory = make_sessions(bind=engine)
    with factory() as session:
        return len(session.query(events.c.id).all())

def repeated_factory(engine, pools, custom_query):
    factory = make_sessions(bind=engine)
    for pool in pools:
        with factory() as session:
            pool.append(len(session.query(events.c.id).all()))
        factory.configure(query_cls=custom_query)
""",
}
DELETE_CONTROLS = {
    "controls/delete_continuation.py": """from sqlalchemy import Column, Integer, MetaData, Table, delete

events = Table("events", MetaData(), Column("id", Integer))

def returned(event_id):
    return delete(events).where(events.c.id == event_id).returning(events.c.id)

def delegated(handler, event_id):
    statement = delete(events).where(events.c.id == event_id).returning(events.c.id)
    return handler(statement)

def executed(session, event_id):
    session.execute(delete(events).where(events.c.id == event_id).returning(events.c.id))

def unrelated(delete, event_id):
    delete(events).where(events.c.id == event_id).returning(events.c.id)
""",
}

MODERN_CONTROLS = {
    "controls/modern.py": """from sqlalchemy import Column, Integer, MetaData, Table, delete, select as make_select
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column, sessionmaker

events = Table("events", MetaData(), Column("id", Integer))

def stock_select():
    statement = make_select(events.c.id).order_by(events.c.id)
    return statement.filter(events.c.id is None)  # native operator

def custom_select(make_select):
    return make_select(events.c.id).where(events.c.id is None)

def stock_results(engine):
    factory = sessionmaker(bind=engine)
    with factory() as session:
        statement = make_select(events.c.id).limit(10)
        as_rows = len(session.execute(statement).all())  # native count
        as_scalars = len(session.execute(statement).scalars().all())  # native count
        return as_rows, as_scalars

def unique_results(engine):
    with Session(bind=engine) as session:
        return len(session.scalars(make_select(events.c.id)).unique().all())

def opaque_results(session):
    return len(session.execute(make_select(events.c.id)).all())

def unused_returning(event_id):
    statement = delete(events).where(events.c.id == event_id).returning(events.c.id)  # native delete
    return "Pending"

def reflection(event_id):
    statement = delete(events).where(events.c.id == event_id)
    return locals()

def deferred(event_id):
    statement = delete(events).where(events.c.id == event_id)
    return lambda connection: connection.execute(statement)

def conditional(event_id, limit_scope):
    if limit_scope:
        statement = delete(events).where(events.c.id == event_id)

def module_assignment():
    global statement
    statement = delete(events).where(events.c.id == 1)

class Unmapped:
    status = mapped_column(Integer)

class Base(DeclarativeBase):
    pass

class Changed(Base):
    __tablename__ = "changed"
    id = mapped_column(Integer, primary_key=True)
    status = mapped_column(Integer)

Changed.status = False

def custom_class_fields():
    make_select(events.c.id).where(Unmapped.status is None)
    make_select(events.c.id).where(Changed.status is None)
""",
}


EDITED_SELECT = """from sqlalchemy import Column, Integer, MetaData, Table, select

events = Table("events", MetaData(), Column("id", Integer))

def by_status(factory):
    statement = factory(events.c.id)
    return statement.where(events.c.id is None)
"""


def safe_environment():
    env = dict(os.environ)
    start = int(env.get("GIT_CONFIG_COUNT", "0"))
    for i, (key, value) in enumerate((("maintenance.auto", "false"), ("gc.auto", "0")), start):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    env["GIT_CONFIG_COUNT"] = str(start + 2)
    return env


def git(repo, env, *args):
    return subprocess.run(
        ["git", "-C", repo, "-c", "user.name=Fixture Replay",
         "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", *args],
        env=env, capture_output=True, check=True, timeout=15,
    ).stdout


def put(repo, path, content):
    target = repo / path
    target.parent.mkdir(parents=True, exist_ok=True)
    source = content.encode() if isinstance(content, str) else content
    if target.suffix == ".py":
        ast.parse(source, filename=path)
    target.write_bytes(source)


def commit(repo, env, title):
    git(repo, env, "add", "--all")
    git(repo, env, "commit", "-qm", title)
    return git(repo, env, "rev-parse", "HEAD").decode().strip()


def stage_pins(repo, upstream, env):
    evidence = {}
    for rule, path in PINS.items():
        stem = f"python/sqlalchemy/{path}"
        definition = git(upstream, env, "show", f"{PIN}:{stem}.yaml")
        source = git(upstream, env, "show", f"{PIN}:{stem}.py")
        all_ids = {name.decode() for name in re.findall(rb"^\s*- id: (.+)$", definition, re.MULTILINE)}
        assert rule in all_ids
        staged = f"pins/{path.split('/')[-1]}.py"
        put(repo, staged, source)
        markers = {"ruleid": [], "ok": []}
        for line, value in enumerate(source.decode().splitlines(), 1):
            if match := re.fullmatch(rf"\s*#\s*(ruleid|ok):\s*{rule}\s*", value):
                markers[match[1]].append(line + 1)
        evidence[rule] = {"definition": f"{stem}.yaml", "source": f"{stem}.py", "staged_path": staged,
                          "source_sha256": sha256(source).hexdigest(), "definition_sha256": sha256(definition).hexdigest(),
                          "markers": markers}
    return evidence


def expected_sites(sources, candidate_sessionmaker, candidate_chained_delete, candidate_modern):
    labels = {"operator": OPERATOR, "count": COUNT, "delete": DELETE}
    sites = [
        [labels[text.rsplit(" ", 1)[-1]], path, line, [[path, line]]]
        for path, source in sources.items()
        for line, text in enumerate(source.splitlines(), 1)
        if "  # native " in text
    ]
    stock = "controls/stock.py"
    if candidate_sessionmaker:
        sites.extend([[OPERATOR, stock, 57, [[stock, 57]]], [COUNT, stock, 58, [[stock, 58]]]])
    if candidate_chained_delete:
        sites.append([DELETE, stock, 29, [[stock, 29]]])
    if candidate_modern:
        sites.extend([[DELETE, stock, 25, [[stock, 25]]],
                      [OPERATOR, stock, 44, [[stock, 44]]],
                      [COUNT, stock, 51, [[stock, 51]]]])
        orm = "controls/orm.py"
        sites.extend([[OPERATOR, orm, 28, [[orm, 28]]], [OPERATOR, orm, 32, [[orm, 32]]]])
        for _, path, primary, related in sites:
            origin = {8: 7, 17: 16, 18: 16}.get(primary)
            if path == "controls/modern.py" and origin is not None:
                related.insert(0, [path, origin])
    return sorted(sites)


def observe(cli, repo, receipt, env, base, head, expected, changed_lines=False):
    env = dict(env, AUTOREVIEW_FIXTURE_RULE_IDS=",".join(sorted(RULES)),
               XDG_CACHE_HOME=str(receipt.parent / "cache"))
    command = [cli, "diff", "--static-only", "--base", base, "--head", head,
               "--expected-head", head, "--report-json", receipt]
    if changed_lines:
        command.append("--changed-lines")
    process = subprocess.run(
        command,
        cwd=repo, env=env, capture_output=True, timeout=55,
    )
    assert receipt.is_file(), process.stderr.decode()
    result = json.loads(receipt.read_bytes())
    assert result["target"]["commits"] == {"base": base, "head": head}
    coverage = result.get("analysisCoverage", [])
    assert process.returncode == 0 and not coverage, (coverage, process.stderr.decode())
    hits = []
    for item in result["findings"]:
        rule = item["source"].get("ruleId")
        if rule not in RULES:
            continue
        loc = item["location"]
        hits.append([rule, loc["path"], loc["range"]["startLine"], sorted(
            [other["path"], other["range"]["startLine"]] for other in item.get("relatedLocations") or []
        )])
    hits.sort()
    assert hits == expected, hits
    return hits, coverage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("upstream", type=lambda path: Path(path).resolve(strict=True))
    parser.add_argument("--candidate-sessionmaker", action="store_true")
    parser.add_argument("--candidate-chained-delete", action="store_true")
    parser.add_argument("--candidate-modern", action="store_true")
    args = parser.parse_args()
    with args.cli.open("rb") as archive:
        checksum = file_digest(archive, "sha256").hexdigest()
    sources = dict(SOURCES)
    features = []
    if args.candidate_sessionmaker:
        features.append("sessionmaker")
        sources.update(FACTORY_CONTROLS)
    if args.candidate_chained_delete:
        features.append("chained-delete")
        sources.update(DELETE_CONTROLS)
    if args.candidate_modern:
        features.append("modern")
        sources.update(MODERN_CONTROLS)
    identity = {"candidate_features": features, "candidate_sha256": checksum}
    if not features:
        assert checksum == ARCHIVE_HASH, checksum
        identity = {"archive_commit": ARCHIVE, "archive_sha256": checksum}
    env = safe_environment()
    with tempfile.TemporaryDirectory(prefix="autoreview-sqlalchemy-ownership-") as folder:
        stage = Path(folder)
        repo = stage / "repo"
        repo.mkdir()
        git(repo, env, "init", "-q")
        put(repo, "README.md", "Static SQLAlchemy ownership and semantics\n")
        base = commit(repo, env, "Empty fixture baseline")
        pins = stage_pins(repo, args.upstream, env)
        for path, source in sources.items():
            put(repo, path, source)
        head = commit(repo, env, "Add stable SQLAlchemy and web-framework controls")
        expected = expected_sites(sources, args.candidate_sessionmaker,
                                  args.candidate_chained_delete, args.candidate_modern)
        findings, coverage = observe(args.cli, repo, stage / "report.json", env, base, head, expected)
        if args.candidate_modern:
            path = "controls/edited-select.py"
            put(repo, path, EDITED_SELECT)
            before = commit(repo, env, "Add unresolved query")
            put(repo, path, EDITED_SELECT.replace("factory(events.c.id)", "select(events.c.id)"))
            after = commit(repo, env, "Resolve the Select constructor only")
            changed, _ = observe(
                args.cli, repo, stage / "changed.json", env, before, after,
                [[OPERATOR, path, 7, [[path, 6], [path, 7]]]], changed_lines=True,
            )
            identity["changed_lines"] = {"base": before, "head": after, "exact_findings": changed}
    print(json.dumps({**identity, "semgrep_pin": PIN,
                      "base": base, "head": head, "pins": pins,
                      "source_sha256": {p: sha256(s.encode()).hexdigest() for p, s in sources.items()},
                      "exact_findings": findings, "analysis_coverage": coverage}, indent=2))


if __name__ == "__main__":
    main()
