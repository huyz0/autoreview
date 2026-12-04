"""Non-executed, bounded Flask handler applicability controls."""

from textwrap import dedent

SESSION = "flask-class-method-get-side-effects"
JSON = "use-jsonify"
CACHE = "flask-cache-query-string"
BODY = "avoid-accessing-request-in-wrong-handler"
DEPRECATED = "flask-deprecated-apis"

FACTORY = '''from flask import Flask
app = Flask(__name__)
'''
CLASS_FACTORY = '''from flask import Flask, session
from flask.views import MethodView
app = Flask(__name__)
'''
CACHE_FACTORY = '''from flask import Flask, request
from flask_caching import Cache
app = Flask(__name__)
cache = Cache(app, config={"CACHE_TYPE": "SimpleCache"})
'''


def fixture(family, name, disposition, body, imports=""):
    return family, f"controls/{name}.py", disposition, imports + dedent(body).lstrip("\n")


PROBES = (
    fixture(SESSION, "get_bound_session", "hit", '''
        class Profile(MethodView):
            def get(self):
                session["profile_view"] = True  # check
                return "profile"
        app.add_url_rule("/profile", view_func=Profile.as_view("profile"))
    ''', CLASS_FACTORY),
    fixture(SESSION, "post_bound_session", "quiet", '''
        class Profile(MethodView):
            def get(self):
                return "profile"
            def post(self):
                session["profile_view"] = True  # check
                return "profile"
        app.add_url_rule("/profile", view_func=Profile.as_view("profile"))
    ''', CLASS_FACTORY),
    fixture(SESSION, "get_unregistered_view", "quiet", '''
        class Profile(MethodView):
            def get(self):
                session["profile_view"] = True  # check
                return "profile"
    ''', CLASS_FACTORY),
    fixture(SESSION, "get_plain_accessor", "quiet", '''
        def update_label(name):
            return name.strip()
        class Settings:
            def get(self):
                return update_label("default")  # check
    '''),
    fixture(SESSION, "get_shadowed_session", "quiet", '''
        class Profile(MethodView):
            def get(self):
                session = {}
                session["profile_view"] = True  # check
                return session
        app.add_url_rule("/profile", view_func=Profile.as_view("profile"))
    ''', CLASS_FACTORY),
    fixture(SESSION, "get_reads_session", "quiet", '''
        class Profile(MethodView):
            def get(self):
                return session.get("theme", "light")  # check
        app.add_url_rule("/profile", view_func=Profile.as_view("profile"))
    ''', CLASS_FACTORY),
    fixture(SESSION, "get_blueprint_session", "scope_gap", '''
        from flask import Blueprint
        pages = Blueprint("pages", __name__)
        class Profile(MethodView):
            def get(self):
                session["profile_view"] = True  # check
                return "profile"
        pages.add_url_rule("/profile", view_func=Profile.as_view("profile"))
        app.register_blueprint(pages)
    ''', CLASS_FACTORY),
    fixture(SESSION, "get_function_session", "scope_gap", '''
        @app.get("/profile")
        def profile():
            session["profile_view"] = True  # check
            return "profile"
    ''', CLASS_FACTORY),
    fixture(JSON, "json_direct", "hit", '''
        import json
        @app.route("/report")
        def report():
            return json.dumps({"ready": True})  # check
    ''', FACTORY),
    fixture(JSON, "json_import_alias", "hit", '''
        from json import dumps as encode
        @app.get("/report")
        def report():
            body = encode({"ready": True})  # check
            return body
    ''', FACTORY),
    fixture(JSON, "json_outside_route", "quiet", '''
        import json
        def report():
            return json.dumps({"ready": True})  # check
    ''', FACTORY),
    fixture(JSON, "json_explicit_mime", "quiet", '''
        import json
        from flask import Response
        @app.get("/report")
        def report():
            return Response(json.dumps({"ready": True}), mimetype="application/json")  # check
    ''', FACTORY),
    fixture(JSON, "json_explicit_header", "quiet", '''
        import json
        @app.get("/report")
        def report():
            return json.dumps({"ready": True}), 200, {"Content-Type": "application/json"}  # check
    ''', FACTORY),
    fixture(JSON, "json_automatic_dict", "quiet", '''
        @app.get("/report")
        def report():
            return {"ready": True}  # check
    ''', FACTORY),
    fixture(JSON, "json_local_serializer", "quiet", '''
        from json import dumps
        def custom(data):
            return "ready"
        @app.get("/report")
        def report():
            dumps = custom
            return dumps({"ready": True})  # check
    ''', FACTORY),
    fixture(JSON, "json_registered_blueprint", "hit_if_bound", '''
        import json
        from flask import Blueprint
        pages = Blueprint("pages", __name__)
        @pages.get("/report")
        def report():
            return json.dumps({"ready": True})  # check
        app.register_blueprint(pages)
    ''', FACTORY),
    fixture(JSON, "json_flask_provider", "scope_gap", '''
        @app.get("/report")
        def report():
            return app.json.dumps({"ready": True})  # check
    ''', FACTORY),
    fixture(CACHE, "cache_path_key", "hit", '''
        @app.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return request.args.get("view", "daily")
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_query_key", "quiet", '''
        @app.get("/report")
        @cache.cached(timeout=30, query_string=True)  # check
        def report():
            return request.args.get("view", "daily")
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_query_alias", "hit", '''
        @app.route("/report", methods=["GET"])
        @cache.cached(timeout=30, query_string=False)  # check
        def report():
            view = request.args.get("view", "daily")
            return view
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_constant_response", "quiet", '''
        @app.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return "daily"
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_query_not_in_response", "quiet", '''
        @app.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            request.args.get("view", "daily")
            return "daily"
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_different_app", "quiet", '''
        other = Flask("other")
        @other.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return request.args.get("view", "daily")
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_custom_key", "quiet", '''
        def key():
            return request.full_path
        @app.get("/report")
        @cache.cached(timeout=30, make_cache_key=key)  # check
        def report():
            return request.args.get("view", "daily")
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_lazy_initialized", "scope_gap", '''
        from flask import Flask, request
        from flask_caching import Cache
        app = Flask(__name__)
        cache = Cache(config={"CACHE_TYPE": "SimpleCache"})
        cache.init_app(app)
        @app.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return request.args.get("view", "daily")
    '''),
    fixture(CACHE, "cache_post", "separate_verb_policy", '''
        @app.post("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return "accepted"
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_path_parameters", "scope_gap", '''
        @app.route("/report/<team>")
        @cache.cached(timeout=30)  # check
        def report(team):
            return request.args.get("view", team)
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_bound_blueprint", "scope_gap", '''
        from flask import Blueprint
        dashboard = Blueprint("dashboard", __name__)
        @dashboard.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return request.args.get("view", "daily")
        app.register_blueprint(dashboard)
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_unrelated_feature_name", "scope_gap", '''
        def example_request_class_name():
            return "default Flask request"
        @app.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return request.args.get("view", "daily")
    ''', CACHE_FACTORY),
    fixture(BODY, "get_json_strict", "context_required", '''
        from flask import request
        @app.route("/report", methods=["GET"])
        def report():
            return request.json  # check
    ''', FACTORY),
    fixture(BODY, "get_json_explicit_media", "quiet", '''
        from flask import abort, request
        @app.get("/report")
        def report():
            if not request.is_json:
                abort(415)
            return request.get_json()  # check
    ''', FACTORY),
    fixture(BODY, "get_json_proven_non_json", "context_required", '''
        from flask import request
        @app.get("/report")
        def report():
            if not request.is_json:
                return request.json  # check
            return {"ready": True}
    ''', FACTORY),
    fixture(BODY, "get_json_silent", "quiet", '''
        from flask import request
        @app.get("/report")
        def report():
            return request.get_json(silent=True) or {}  # check
    ''', FACTORY),
    fixture(BODY, "get_form_and_raw_data", "quiet", '''
        from flask import request
        @app.get("/report")
        def report():
            return str((len(request.form), len(request.data)))  # check
    ''', FACTORY),
    fixture(BODY, "post_json", "quiet", '''
        from flask import request
        @app.post("/report")
        def report():
            return request.json  # check
    ''', FACTORY),
    fixture(BODY, "get_query", "quiet", '''
        from flask import request
        @app.get("/report")
        def report():
            return request.args.get("view", "daily")  # check
    ''', FACTORY),
    fixture(DEPRECATED, "removed_application_session", "version_required", '''
        from flask import request
        def restore():
            return app.open_session(request)  # check
    ''', FACTORY),
    fixture(DEPRECATED, "current_session_interface", "quiet", '''
        from flask import request
        def restore():
            return app.session_interface.open_session(app, request)  # check
    ''', FACTORY),
    fixture(DEPRECATED, "removed_test_builder", "version_required", '''
        from flask.testing import make_test_environ_builder as builder
        def create():
            return builder(app, path="/report")  # check
    ''', FACTORY),
    fixture(DEPRECATED, "current_test_builder", "quiet", '''
        from flask.testing import EnvironBuilder
        def create():
            return EnvironBuilder(app, path="/report")  # check
    ''', FACTORY),
    fixture(DEPRECATED, "removed_request_module", "version_required", '''
        from flask import request
        @app.get("/report")
        def report():
            return request.module  # check
    ''', FACTORY),
    fixture(DEPRECATED, "current_request_blueprint", "quiet", '''
        from flask import request
        @app.get("/report")
        def report():
            return request.blueprint or "default"  # check
    ''', FACTORY),
    fixture(DEPRECATED, "removed_config_from_json", "version_required", '''
        app.config.from_json("settings.json")  # check
    ''', FACTORY),
    fixture(DEPRECATED, "current_config_from_file", "quiet", '''
        import json
        app.config.from_file("settings.json", load=json.load)  # check
    ''', FACTORY),
    fixture(DEPRECATED, "unowned_similarly_named_method", "quiet", '''
        def restore(session_store, request):
            return session_store.open_session(request)  # check
    '''),
)

PROBES += (
    fixture(CACHE, "cache_bound_app_hook", "quiet", '''
        @app.before_request
        def reject_query():
            if request.args:
                return "invalid"
        @app.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return request.args.get("view", "daily")
    ''', CACHE_FACTORY),
    fixture(CACHE, "cache_blueprint_bound_to_other_app", "quiet", '''
        from flask import Blueprint
        other = Flask("other")
        dashboard = Blueprint("dashboard", __name__)
        @dashboard.get("/report")
        @cache.cached(timeout=30)  # check
        def report():
            return request.args.get("view", "daily")
        other.register_blueprint(dashboard)
    ''', CACHE_FACTORY),
    fixture(SESSION, "get_unbound_blueprint", "quiet", '''
        from flask import Blueprint
        pages = Blueprint("pages", __name__)
        @pages.get("/profile")
        def profile():
            session["profile_view"] = True  # check
            return "profile"
    ''', CLASS_FACTORY),
    fixture(JSON, "json_custom_provider", "quiet", '''
        class Serializer:
            def dumps(self, data):
                return "ready"
        app.json = Serializer()
        @app.get("/report")
        def report():
            return app.json.dumps({"ready": True})  # check
    ''', FACTORY),
)
