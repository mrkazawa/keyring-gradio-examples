import gradio as gr
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from sign_in import SignedIn, add_sign_in, signed_in

web = FastAPI()
add_sign_in(web)


@web.get("/", response_class=HTMLResponse)
def home(request: Request):
    if "user" not in request.session:
        return '<a href="/auth/login">Sign in</a>'
    return '<a href="/demo">Demo</a> <form method="post" action="/auth/logout"><button>Sign out</button></form>'


@web.get("/me")
def me(user: SignedIn):
    return user


def greet(text: str, request: gr.Request) -> str:
    # What user_id returned: the user's `sub`.
    return f"{text}, {request.username}"


def user_id(request: Request) -> str:
    return signed_in(request)["sub"]


demo = gr.Interface(greet, inputs="text", outputs="text")
app = gr.mount_gradio_app(web, demo, path="/demo", auth_dependency=user_id)
