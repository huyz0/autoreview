"""Version-declared Flask fixtures for legacy API and strict media-type behavior."""

from textwrap import dedent


PROFILES = {
    "legacy": {
        "requirements": "Flask==1.1.4\nWerkzeug==1.0.1\nJinja2==2.11.3\nMarkupSafe==2.0.1\nitsdangerous==1.1.0\nclick==7.1.2\n",
        "flask": "1.1.4", "werkzeug": "1.0.1", "wrong_media": "none",
        "json_available": "deprecated", "builder": "deprecated", "config": "supported",
    },
    "flask_20_werkzeug_20": {
        "requirements": "Flask==2.0.3\nWerkzeug==2.0.3\n",
        "flask": "2.0.3", "werkzeug": "2.0.3", "wrong_media": "none",
        "json_available": "removed", "builder": "removed", "config": "deprecated",
    },
    "flask_20_werkzeug_21": {
        "requirements": "Flask==2.0.3\nWerkzeug==2.1.0\n",
        "flask": "2.0.3", "werkzeug": "2.1.0", "wrong_media": "400_bad_request",
        "json_available": "removed", "builder": "removed", "config": "deprecated",
    },
    "flask_21_werkzeug_21": {
        "requirements": "Flask==2.1.0\nWerkzeug==2.1.0\n",
        "flask": "2.1.0", "werkzeug": "2.1.0", "wrong_media": "400_bad_request",
        "json_available": "removed", "builder": "removed", "config": "removed",
    },
    "flask_23_werkzeug_23": {
        "requirements": "Flask==2.3.0\nWerkzeug==2.3.0\n",
        "flask": "2.3.0", "werkzeug": "2.3.0", "wrong_media": "415_unsupported_media_type",
        "json_available": "removed", "builder": "removed", "config": "removed",
    },
    "range_straddles_behavior_change": {
        "requirements": "Flask>=1.1,<2.3\nWerkzeug>=1,<2.3\n",
        "flask": None, "werkzeug": None, "wrong_media": "unresolved",
        "json_available": "unresolved", "builder": "unresolved", "config": "unresolved",
    },
    "unversioned": {
        "requirements": None,
        "flask": None, "werkzeug": None, "wrong_media": "unresolved",
        "json_available": "unresolved", "builder": "unresolved", "config": "unresolved",
    },
}


def control(name, group, disposition, source):
    return f"probes/{name}.py", group, disposition, dedent(source).strip("\n") + "\n"


PROBES = (
    control("flask_json_available_import_alias", "json_available", "version_dependent", '''
        from flask import json_available as capable  # target

        def supported():
            return bool(capable)
    '''),
    control("flask_json_available_bound_attribute", "json_available", "version_dependent", '''
        import flask as web

        def supported():
            return bool(web.json_available)  # target
    '''),
    control("same_attribute_local_object", "json_available", "quiet", '''
        import flask

        def supported(flask):
            return flask.json_available  # target
    '''),
    control("legacy_import_with_compatible_fallback", "json_available", "handles_removed_import", '''
        try:
            from flask import json_available as capable  # target
        except ImportError:
            capable = True

        def supported():
            return bool(capable)
    '''),
    control("flask_removed_builder", "builder", "version_dependent", '''
        from flask import Flask, testing as helpers

        app = Flask(__name__)

        def build():
            return helpers.make_test_environ_builder(app, path="/status")  # target
    '''),
    control("flask_removed_builder_import", "builder", "version_dependent", '''
        from flask.testing import make_test_environ_builder as build_old  # target

        def build(app):
            return build_old(app, path="/status")
    '''),
    control("flask_supported_test_builder", "builder", "quiet", '''
        from flask import Flask
        from flask.testing import EnvironBuilder

        app = Flask(__name__)

        def build():
            return EnvironBuilder(app, path="/status")  # target
    '''),
    control("builder_unresolved_receiver", "builder", "quiet", '''
        def build(test_helpers, app):
            return test_helpers.make_test_environ_builder(app, path="/status")  # target
    '''),
    control("builder_module_shadow", "builder", "quiet", '''
        from flask import testing

        def build(testing, app):
            return testing.make_test_environ_builder(app, path="/status")  # target
    '''),
    control("flask_config_from_json", "config", "version_dependent", '''
        from flask import Flask as make_application

        app = make_application(__name__)
        app.config.from_json("settings.json")  # target
    '''),
    control("flask_config_from_json_alias", "config", "version_dependent", '''
        from flask import Flask

        def setup():
            app = Flask(__name__)
            settings = app.config
            return settings.from_json("settings.json")  # target
    '''),
    control("flask_config_independent_instance", "config", "version_dependent", '''
        from flask.config import Config as FlaskConfig

        def setup(root):
            settings = FlaskConfig(root)
            return settings.from_json("settings.json")  # target
    '''),
    control("flask_config_local_lookalike", "config", "quiet", '''
        class Settings:
            def from_json(self, path):
                return path

        def setup():
            return Settings().from_json("settings.json")  # target
    '''),
    control("flask_config_shadowed_app", "config", "quiet", '''
        from flask import Flask

        app = Flask(__name__)

        def setup(app):
            return app.config.from_json("settings.json")  # target
    '''),
    control("flask_config_from_file", "config", "modern_replacement", '''
        import json
        from flask import Flask

        app = Flask(__name__)
        app.config.from_file("settings.json", load=json.load)  # target
    '''),
    control("strict_json_wrong_media_property", "json_parsing", "wrong_media_branch", '''
        from flask import Flask, jsonify, request

        app = Flask(__name__)

        @app.route("/status", methods=["GET"])
        def status():
            if not request.is_json:
                return jsonify(request.json)  # target
            return jsonify({"ready": True})
    '''),
    control("strict_json_wrong_media_call_post", "json_parsing", "wrong_media_branch", '''
        from flask import Flask, jsonify, request as incoming

        app = Flask(__name__)

        @app.route("/status", methods=["POST"])
        def status():
            if not incoming.is_json:
                return jsonify(incoming.get_json())  # target
            return jsonify({"ready": True})
    '''),
    control("strict_json_wrong_media_bad_request_handler", "json_parsing", "wrong_media_catches_400_only", '''
        from flask import Flask, jsonify, request
        from werkzeug.exceptions import BadRequest

        app = Flask(__name__)

        @app.route("/status", methods=["GET"])
        def status():
            if not request.is_json:
                try:
                    result = request.get_json()  # target
                except BadRequest:
                    return jsonify({"ready": False}), 400
                return jsonify(result)
            return jsonify({"ready": True})
    '''),
    control("strict_json_media_unknown", "json_parsing", "quiet", '''
        from flask import Flask, jsonify, request

        app = Flask(__name__)

        @app.route("/status", methods=["GET"])
        def status():
            return jsonify(request.json)  # target
    '''),
    control("strict_json_correct_media", "json_parsing", "quiet", '''
        from flask import Flask, jsonify, request

        app = Flask(__name__)

        @app.route("/status", methods=["GET"])
        def status():
            if not request.is_json:
                return jsonify({"ready": False}), 415
            return jsonify(request.get_json())  # target
    '''),
    control("silent_json_wrong_media", "json_parsing", "quiet", '''
        from flask import Flask, jsonify, request

        app = Flask(__name__)

        @app.route("/status", methods=["GET"])
        def status():
            if not request.is_json:
                return jsonify(request.get_json(silent=True))  # target
            return jsonify({"ready": True})
    '''),
    control("forced_json_wrong_media", "json_parsing", "quiet_for_media_type_only", '''
        from flask import Flask, jsonify, request

        app = Flask(__name__)

        @app.route("/status", methods=["POST"])
        def status():
            if not request.is_json:
                return jsonify(request.get_json(force=True))  # target
            return jsonify({"ready": True})
    '''),
    control("strict_json_shadowed_receiver", "json_parsing", "quiet", '''
        from flask import request

        def status(request):
            if not request.is_json:
                return request.get_json()  # target
            return {"ready": True}
    '''),
    control("strict_json_request_class_override", "json_parsing", "quiet_without_class_proof", '''
        from flask import Flask, Request, jsonify, request

        class ExampleRequest(Request):
            def on_json_loading_failed(self, failure):
                return {"ready": False}

        app = Flask(__name__)
        app.request_class = ExampleRequest

        @app.route("/status", methods=["GET"])
        def status():
            if not request.is_json:
                return jsonify(request.get_json())  # target
            return jsonify({"ready": True})
    '''),
)
