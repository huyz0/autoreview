"""Static controls for FastAPI and Starlette CORS registration."""

from textwrap import dedent


CONTROLS = {
    "cors/add_middleware.py": '''
        from fastapi import FastAPI
        from fastapi.middleware.cors import CORSMiddleware
        from starlette.applications import Starlette

        api = FastAPI()
        sidebar = Starlette()
        static = FastAPI()
        public = FastAPI()
        api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)  # native cors
        sidebar.add_middleware(CORSMiddleware, allow_origins=("*",))  # native cors
        static.add_middleware(CORSMiddleware, allow_origins=["https://ui.example.invalid"])  # quiet finite origins
        public.add_middleware(CORSMiddleware, allow_origins=(), allow_headers=["*"])  # quiet wildcard in other setting
    ''',
    "cors/wrappers.py": '''
        from fastapi import FastAPI
        from starlette.applications import Starlette
        from starlette.middleware import Middleware
        from starlette.middleware.cors import CORSMiddleware

        api = FastAPI()
        app = CORSMiddleware(api, allow_origins=["*"])  # extended cors
        sidebar = Starlette(middleware=[Middleware(CORSMiddleware, allow_origins=["*"])])  # extended cors
        configured = FastAPI(middleware=[Middleware(CORSMiddleware, allow_origins=["*"])])  # extended cors
        nested_tuple = Starlette(middleware=((Middleware(CORSMiddleware, allow_origins=("*",))),))  # extended cors
        positional = CORSMiddleware(Starlette(), ("*",))  # extended cors
        pattern = FastAPI()
        pattern.add_middleware(CORSMiddleware, allow_origin_regex=".*")  # quiet regex policy
        restricted = CORSMiddleware(api, allow_origins=["https://ui.example.invalid"])  # quiet finite outer wrapper
        finite = FastAPI(middleware=[Middleware(CORSMiddleware, allow_origins=["https://ui.example.invalid"])])  # quiet finite constructor
        unattached = Middleware(CORSMiddleware, allow_origins=["*"])  # quiet unused declaration
        wrapped_later = [Middleware(CORSMiddleware, allow_origins=["*"])]
        dynamic = FastAPI(middleware=wrapped_later)  # unresolved constructor collection
    ''',
    "cors/unresolved.py": '''
        from fastapi import FastAPI
        from starlette.middleware import Middleware
        from starlette.middleware.cors import CORSMiddleware

        stable = FastAPI()
        origins = ["*"]
        origins.clear()
        stable.add_middleware(CORSMiddleware, allow_origins=origins)  # quiet mutated origins

        class LocalMiddleware:
            pass

        alternate = FastAPI()
        alternate.add_middleware(LocalMiddleware, allow_origins=["*"])  # quiet unrelated middleware

        def configure(owner, get_origins):
            owner.add_middleware(CORSMiddleware, allow_origins=["*"])  # quiet unproved owner
            stable.add_middleware(CORSMiddleware, allow_origins=get_origins())  # quiet computed origins
            return CORSMiddleware(owner, allow_origins=["*"])  # quiet unproved wrapped owner

        def custom_app(*, middleware):
            return middleware

        unrelated = custom_app(middleware=[Middleware(CORSMiddleware, allow_origins=["*"])])  # quiet unrelated constructor
    ''',
}


def source(path):
    return dedent(CONTROLS[path]).lstrip("\n")
